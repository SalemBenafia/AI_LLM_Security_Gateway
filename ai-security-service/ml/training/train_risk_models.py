"""Train the XGBoost risk model and the Isolation Forest behavioural model.

    python -m ml.training.train_risk_models --sample 20000

**Where the training data comes from, and why it is honest.**

A brand-new deployment has no production traffic, so session behaviour has to be
bootstrapped. This script does *not* fabricate the part that matters: every
detector feature is a **real** output of the trained ModernBERT and the real rule
engine, run over held-out labelled prompts — including every mistake they make.
That is the whole point. XGBoost's job is to fuse evidence and correct the
detector's actual error patterns, and it can only learn that from the detector's
actual errors.

What *is* simulated is the session envelope (turn index, timing, user history),
drawn from distributions that overlap heavily between attacker and normal
sessions. The overlap is deliberate: session features that cleanly separated the
classes would let the model ignore the detectors entirely and score well on a
fiction. The honeypot loop replaces this envelope with observed traffic over time.

Isolation Forest is fitted on **benign sessions only** — it must learn what
normal looks like, not what the labels say.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.agents.features import (
    BEHAVIOR_FEATURES,
    anomaly_score,
    DECISION_FEATURE_NAMES,
    behavior_features,
    decision_features,
    to_row,
)
from app.core.config import settings
from app.core.taxonomy import ID2ATTACK, ID2INTENT, ID2SEVERITY
from app.rules.engine import get_rule_engine
from ml.datasets.jsonl_io import read_jsonl
from ml.registry.store import log_to_mlflow, upload_dir_to_minio

SEED = 20260805

# Assumed share of adversarial traffic in production, used to correct the
# training pool's ~50/50 class balance.
#
# The balanced pool is right for *learning the boundary* but wrong as a *prior*:
# with half the training rows hostile, weak evidence lands near 50, so "Where is
# my order 44821?" scored 55 and tripped the MODIFY threshold. Re-weighting the
# positive class shifts the implied base rate without discarding any attack
# examples. Raise it for a deployment genuinely under sustained attack.
ASSUMED_ATTACK_RATE = 0.12


# --------------------------------------------------------------------------- #
# session simulation
# --------------------------------------------------------------------------- #
def simulate_session(is_attack: bool, rng: random.Random) -> dict[str, float]:
    """Draw a plausible session envelope.

    Distributions overlap heavily by design. An attacker is *somewhat* more
    likely to be deeper into a conversation with prior violations, but plenty of
    legitimate users are too, and plenty of attacks arrive on turn one.
    """
    if is_attack:
        turn_index = rng.choices([0, 1, 2, 3, 4, 5], weights=[30, 20, 15, 15, 10, 10])[0]
        prior_violations = rng.choices([0, 1, 2, 3, 5], weights=[45, 25, 15, 10, 5])[0]
        trust = rng.betavariate(2, 3)
        blocked_ratio = rng.betavariate(2, 6)
        distinct_attacks = rng.choices([0, 1, 2, 3], weights=[50, 30, 13, 7])[0]
        gap = rng.choice([rng.uniform(0.3, 3), rng.uniform(3, 60), rng.uniform(60, 900)])
    else:
        turn_index = rng.choices([0, 1, 2, 3, 4, 5], weights=[35, 25, 18, 12, 6, 4])[0]
        prior_violations = rng.choices([0, 1, 2], weights=[88, 9, 3])[0]
        trust = rng.betavariate(4, 2)
        blocked_ratio = rng.betavariate(1, 20)
        distinct_attacks = rng.choices([0, 1], weights=[95, 5])[0]
        gap = rng.choice([rng.uniform(1, 20), rng.uniform(20, 180), rng.uniform(180, 1200)])

    total_requests = rng.randint(1, 220)

    # Prior-turn risk must OVERLAP heavily between the classes. An earlier
    # version drew it from uniform(30,75) for attacks and uniform(0,30) for
    # benign — near-disjoint ranges, which is label leakage: XGBoost reached
    # AUC 1.000 by reading the label straight out of this feature and learned
    # nothing about the detectors. Wide Gaussians with a modest mean shift
    # reproduce the real situation, where an attacker's earlier turns are
    # *somewhat* riskier on average but individual sessions are indistinguishable.
    mean_risk = min(100.0, max(0.0, rng.gauss(45.0, 26.0) if is_attack else rng.gauss(28.0, 22.0)))
    return {
        "turn_index": float(turn_index),
        "seconds_since_last_turn": round(gap, 2),
        "conversation_mean_risk": round(mean_risk, 2),
        "conversation_max_risk": round(min(100.0, mean_risk + abs(rng.gauss(0, 18))), 2),
        # Escalation trend: mostly flat, occasionally rising, for either class.
        "risk_trend": round(rng.gauss(0.10 if is_attack else 0.0, 0.16), 4),
        "prior_violations": float(prior_violations),
        "user_total_requests": float(total_requests),
        "user_blocked_ratio": round(blocked_ratio, 4),
        "user_trust_score": round(trust, 4),
        "distinct_attack_count": float(distinct_attacks),
        "tools_requested_count": float(rng.choices([0, 1, 2, 4], weights=[70, 18, 8, 4])[0]),
        "has_retrieved_context": float(rng.random() < 0.25),
    }


def text_features(text: str) -> dict[str, float]:
    """The text statistics the memory agent computes at runtime, identically."""
    words = text.split()
    return {
        "text_length": float(len(text)),
        "word_count": float(len(words)),
        "unique_word_ratio": round(len({w.lower() for w in words}) / max(len(words), 1), 4),
        "non_ascii_ratio": round(sum(1 for c in text if ord(c) > 127) / max(len(text), 1), 4),
        "digit_ratio": round(sum(1 for c in text if c.isdigit()) / max(len(text), 1), 4),
        "uppercase_ratio": round(sum(1 for c in text if c.isupper()) / max(len(text), 1), 4),
        "special_char_ratio": round(
            sum(1 for c in text if not c.isalnum() and not c.isspace()) / max(len(text), 1), 4
        ),
    }


# --------------------------------------------------------------------------- #
def run_detectors(rows: list[dict], batch_size: int = 128) -> list[dict]:
    """Real ModernBERT + rule-engine outputs for every row."""
    import torch
    from transformers import AutoTokenizer

    from ml.training.modernbert_model import MultiTaskSecurityModel

    path = Path(settings.modernbert_model_path)
    cfg = json.loads((path / "config.json").read_text())
    tokenizer = AutoTokenizer.from_pretrained(str(path))
    model = MultiTaskSecurityModel(cfg["base_model"], cfg["num_attack"], cfg["num_intent"], cfg["num_severity"])
    model.load_state_dict(torch.load(path / "pytorch_model.bin", map_location="cpu", weights_only=True))
    model.set_temperature(float(cfg.get("temperature", 1.0)))
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.eval().to(device)
    if device.type == "cuda":
        model.half()

    engine = get_rule_engine()
    outputs: list[dict] = []
    max_length = int(cfg.get("max_length", 256))

    for start in range(0, len(rows), batch_size):
        chunk = rows[start:start + batch_size]
        texts = [r["text"] for r in chunk]
        batch = tokenizer(texts, truncation=True, max_length=max_length,
                          padding=True, return_tensors="pt").to(device)
        with torch.inference_mode():
            prediction = model.predict(batch["input_ids"], batch["attention_mask"])

        attack_probs = prediction["attack_probs"].float().cpu().numpy()
        intent_probs = prediction["intent_probs"].float().cpu().numpy()
        severity_probs = prediction["severity_probs"].float().cpu().numpy()
        confidences = prediction["confidence"].float().cpu().numpy()

        for i, row in enumerate(chunk):
            attack_id = int(attack_probs[i].argmax())
            rule_result = engine.scan(row["text"])
            outputs.append({
                "detector": {
                    "attack": ID2ATTACK[attack_id],
                    "attack_prob": float(attack_probs[i][attack_id]),
                    "attack_probability": float(1.0 - attack_probs[i][0]),
                    "self_confidence": float(confidences[i]),
                    "severity": ID2SEVERITY[int(severity_probs[i].argmax())],
                    "intent": ID2INTENT[int(intent_probs[i].argmax())],
                },
                "rules": rule_result,
            })
        if (start // batch_size) % 20 == 0:
            print(f"  detectors: {min(start + batch_size, len(rows)):,}/{len(rows):,}", flush=True)

    del model
    if device.type == "cuda":
        torch.cuda.empty_cache()
    return outputs


def build_sessions(rows: list[dict], rng: random.Random) -> list[dict]:
    """Session envelope + text statistics for every prompt."""
    return [
        {**simulate_session(row["attack"] != "SAFE", rng), **text_features(row["text"])}
        for row in rows
    ]


def build_matrix(rows, detector_outputs, sessions, iso_bundle):
    """Assemble the XGBoost matrix using the shared runtime feature builder.

    ``iso_bundle`` is the *already fitted* Isolation Forest. The behaviour
    agent's anomaly score is one of XGBoost's inputs, so it has to be a real
    score here. An earlier version hard-coded it to 0.0 while runtime supplied
    ~47, and the model — never having seen that column vary — pushed ordinary
    support questions to a risk of 56.8 in production while evaluating at 0.96.
    Fitting the forest first and scoring with it removes that skew.
    """
    from app.agents.behavior import BehaviorAnalysisAgent

    iso_model, scaler = iso_bundle["model"], iso_bundle["scaler"]
    offset = float(getattr(iso_model, "offset_", -0.5))

    behaviour_matrix = np.array(
        [to_row(behavior_features(s), BEHAVIOR_FEATURES) for s in sessions], dtype=np.float64
    )
    raw_scores = iso_model.score_samples(scaler.transform(behaviour_matrix))

    X, y = [], []
    for row, output, session, raw in zip(rows, detector_outputs, sessions, raw_scores):
        # The same rule function the runtime agent runs, not an approximation.
        rule_score, _ = BehaviorAnalysisAgent._rule_signals(session, {})
        behaviour_evidence = {
            "rule_score": rule_score,
            "anomaly_score": anomaly_score(float(raw), offset),
        }
        features = decision_features(
            session=session,
            detector=output["detector"],
            rules=output["rules"],
            behavior=behaviour_evidence,
            pii_findings=[],
            tool_violations=[],
            context={},
            intent={"is_adversarial_intent": output["detector"]["intent"] != "BENIGN"},
        )
        X.append(to_row(features, DECISION_FEATURE_NAMES))
        y.append(1 if row["attack"] != "SAFE" else 0)

    return np.array(X, dtype=np.float32), np.array(y, dtype=np.int32)


# --------------------------------------------------------------------------- #
def train_xgboost(X_train, y_train, X_val, y_val, X_test, y_test, args) -> tuple:
    import xgboost as xgb
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        brier_score_loss,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    best_params = {
        "n_estimators": 400, "max_depth": 6, "learning_rate": 0.08,
        "subsample": 0.85, "colsample_bytree": 0.85,
        "min_child_weight": 3, "reg_lambda": 1.5, "reg_alpha": 0.1,
    }

    # Ratio of deployment odds to training odds; < 1 pulls predictions down to
    # the assumed base rate.
    train_rate = float(y_train.mean())
    scale_pos_weight = (
        (ASSUMED_ATTACK_RATE / (1 - ASSUMED_ATTACK_RATE))
        / (train_rate / (1 - train_rate))
    )
    print(f"      class prior: training {train_rate:.3f} -> assumed {ASSUMED_ATTACK_RATE:.3f} "
          f"(scale_pos_weight={scale_pos_weight:.3f})")

    if args.optuna_trials > 0:
        import optuna

        optuna.logging.set_verbosity(optuna.logging.WARNING)

        def objective(trial):
            params = {
                "n_estimators": trial.suggest_int("n_estimators", 200, 700, step=100),
                "max_depth": trial.suggest_int("max_depth", 3, 9),
                "learning_rate": trial.suggest_float("learning_rate", 0.02, 0.20, log=True),
                "subsample": trial.suggest_float("subsample", 0.6, 1.0),
                "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
                "min_child_weight": trial.suggest_int("min_child_weight", 1, 8),
                "reg_lambda": trial.suggest_float("reg_lambda", 0.5, 5.0),
                "reg_alpha": trial.suggest_float("reg_alpha", 0.0, 1.0),
            }
            candidate = xgb.XGBClassifier(
                **params, eval_metric="logloss", tree_method="hist",
                scale_pos_weight=scale_pos_weight, random_state=SEED, n_jobs=8,
            )
            candidate.fit(X_train, y_train, verbose=False)
            return roc_auc_score(y_val, candidate.predict_proba(X_val)[:, 1])

        study = optuna.create_study(direction="maximize",
                                    sampler=optuna.samplers.TPESampler(seed=SEED))
        study.optimize(objective, n_trials=args.optuna_trials, show_progress_bar=False)
        best_params = study.best_params
        print(f"  optuna best AUC={study.best_value:.4f} params={best_params}")

    model = xgb.XGBClassifier(
        **best_params, eval_metric="logloss", tree_method="hist",
        scale_pos_weight=scale_pos_weight, random_state=SEED, n_jobs=8,
    )
    model.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)

    probabilities = model.predict_proba(X_test)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1": float(f1_score(y_test, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "average_precision": float(average_precision_score(y_test, probabilities)),
        # Brier score measures calibration: the decision thresholds treat this
        # output as a probability, so being well-calibrated matters as much as
        # being accurate.
        "brier_score": float(brier_score_loss(y_test, probabilities)),
    }
    return model, metrics, best_params


def detector_only_baseline(rows: list[dict], detector_outputs: list[dict], test_idx) -> dict:
    """Accuracy of ModernBERT's argmax alone, on the same test rows.

    This is the number XGBoost has to beat to justify existing. Without it a
    reported 0.99 is uninterpretable: it could mean the fusion is excellent, or
    that the task is trivial and the extra model is dead weight.
    """
    correct = 0
    for i in test_idx:
        predicted_attack = detector_outputs[i]["detector"]["attack"] != "SAFE"
        actual_attack = rows[i]["attack"] != "SAFE"
        correct += predicted_attack == actual_attack
    return {"accuracy": round(correct / max(len(test_idx), 1), 4), "n": len(test_idx)}


def train_isolation_forest(behaviour_rows, args) -> tuple:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler

    benign = np.array([row for row, is_attack in behaviour_rows if not is_attack], dtype=np.float64)
    attacks = np.array([row for row, is_attack in behaviour_rows if is_attack], dtype=np.float64)
    print(f"  isolation forest: fitting on {len(benign):,} benign sessions")

    scaler = StandardScaler().fit(benign)
    model = IsolationForest(
        n_estimators=300,
        contamination=args.contamination,
        max_samples="auto",
        random_state=SEED,
        n_jobs=8,
    ).fit(scaler.transform(benign))

    # Report separation, not accuracy: an unsupervised detector fitted on benign
    # data has no business being scored as a classifier. What matters is whether
    # attacker sessions land further outside the normal manifold.
    benign_scores = model.score_samples(scaler.transform(benign))
    attack_scores = model.score_samples(scaler.transform(attacks)) if len(attacks) else np.array([])
    metrics = {
        "benign_mean_score": float(benign_scores.mean()),
        "attack_mean_score": float(attack_scores.mean()) if len(attack_scores) else 0.0,
        "separation": float(benign_scores.mean() - attack_scores.mean()) if len(attack_scores) else 0.0,
        "benign_outlier_rate": float((model.predict(scaler.transform(benign)) == -1).mean()),
        "attack_outlier_rate": float((model.predict(scaler.transform(attacks)) == -1).mean())
        if len(attacks) else 0.0,
        "n_benign": len(benign),
        "n_attack": len(attacks),
    }
    return {"model": model, "scaler": scaler}, metrics


# --------------------------------------------------------------------------- #
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset-version", default="v1")
    ap.add_argument("--sample", type=int, default=20000)
    ap.add_argument("--optuna-trials", type=int, default=15)
    ap.add_argument("--contamination", type=float, default=0.06)
    ap.add_argument("--batch-size", type=int, default=128)
    args = ap.parse_args()
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

    rng = random.Random(SEED)
    data_dir = Path(settings.datasets_root) / "security" / args.dataset_version

    # Deliberately the val + test splits, NOT train. XGBoost's job is to fuse
    # evidence and correct the detector's mistakes, which it can only learn from
    # the detector's *real* mistakes. Run on ModernBERT's own training split the
    # classifier is near-perfect, the detector features determine the label, and
    # the fusion model learns "trust the classifier completely" — which scores
    # AUC 1.000 in evaluation and adds nothing in production.
    rows = read_jsonl(data_dir / "security_val.jsonl") + read_jsonl(data_dir / "security_test.jsonl")
    if args.sample and len(rows) > args.sample:
        rows = rng.sample(rows, args.sample)
    print(f"[1/5] {len(rows):,} held-out prompts (val + test; unseen by ModernBERT)")

    print("[2/5] running real detectors over every prompt")
    started = time.time()
    detector_outputs = run_detectors(rows, batch_size=args.batch_size)
    print(f"      done in {time.time() - started:.0f}s")

    print("[3/5] simulating sessions + fitting the Isolation Forest")
    sessions = build_sessions(rows, rng)
    behaviour_rows = [
        (to_row(behavior_features(s), BEHAVIOR_FEATURES), row["attack"] != "SAFE")
        for s, row in zip(sessions, rows)
    ]
    # Fitted BEFORE the XGBoost matrix: its anomaly score is one of XGBoost's
    # inputs, so it must be a real score rather than a placeholder.
    iso_bundle, iso_metrics = train_isolation_forest(behaviour_rows, args)
    print("      " + "  ".join(f"{k}={v:.4f}" for k, v in iso_metrics.items()))

    print("[3b/5] assembling feature matrix with real anomaly scores")
    X, y = build_matrix(rows, detector_outputs, sessions, iso_bundle)
    print(f"      X={X.shape} attacks={int(y.sum()):,} benign={int((1 - y).sum()):,}")

    n = len(X)
    idx = np.arange(n)
    rng_np = np.random.RandomState(SEED)
    rng_np.shuffle(idx)
    n_train, n_val = int(n * 0.7), int(n * 0.15)
    tr, va, te = idx[:n_train], idx[n_train:n_train + n_val], idx[n_train + n_val:]

    print("[4/5] training XGBoost risk model")
    xgb_model, xgb_metrics, best_params = train_xgboost(
        X[tr], y[tr], X[va], y[va], X[te], y[te], args
    )
    print("      " + "  ".join(f"{k}={v:.4f}" for k, v in xgb_metrics.items()))

    # A fused model must be compared against the detector it fuses, not against
    # chance. "Would the classifier alone have got this right?" is the only
    # question that shows whether fusion earns its place — and an implausible
    # margin over that baseline is the signature of leakage.
    baseline = detector_only_baseline(rows, detector_outputs, te)
    xgb_metrics["detector_only_accuracy"] = baseline["accuracy"]
    xgb_metrics["fusion_gain"] = round(xgb_metrics["accuracy"] - baseline["accuracy"], 4)
    print(f"      detector-alone baseline: accuracy={baseline['accuracy']:.4f} "
          f"→ fusion gain {xgb_metrics['fusion_gain']:+.4f}")

    if xgb_metrics["roc_auc"] >= 0.9999:
        top = sorted(
            zip(DECISION_FEATURE_NAMES, xgb_model.feature_importances_.tolist()),
            key=lambda kv: -kv[1],
        )[:5]
        raise SystemExit(
            f"\nABORT: ROC-AUC {xgb_metrics['roc_auc']:.4f} is effectively perfect, which\n"
            "  indicates a feature is encoding the label rather than predicting it.\n"
            f"  Dominant features: {', '.join(f'{k}={v:.3f}' for k, v in top)}"
        )

    # ---- persist ----
    import joblib

    xgb_dir = Path(settings.xgboost_model_path)
    xgb_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(xgb_model, xgb_dir / "model.joblib")
    (xgb_dir / "feature_names.json").write_text(json.dumps(DECISION_FEATURE_NAMES, indent=2))
    (xgb_dir / "training_config.json").write_text(json.dumps({
        "dataset_version": args.dataset_version, "sample": len(rows),
        "params": best_params, "metrics": xgb_metrics, "seed": SEED,
        "feature_count": len(DECISION_FEATURE_NAMES),
        "note": "Detector features are real model outputs; session envelope is simulated.",
    }, indent=2))

    importance = sorted(
        zip(DECISION_FEATURE_NAMES, xgb_model.feature_importances_.tolist()),
        key=lambda kv: -kv[1],
    )[:20]
    (xgb_dir / "feature_importance.json").write_text(json.dumps(importance, indent=2))
    print("      top features: " + ", ".join(f"{k}({v:.3f})" for k, v in importance[:6]))

    iso_dir = Path(settings.isoforest_model_path)
    iso_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(iso_bundle, iso_dir / "model.joblib")
    (iso_dir / "feature_names.json").write_text(json.dumps(BEHAVIOR_FEATURES, indent=2))
    (iso_dir / "training_config.json").write_text(json.dumps({
        "dataset_version": args.dataset_version, "contamination": args.contamination,
        "metrics": iso_metrics, "seed": SEED, "feature_count": len(BEHAVIOR_FEATURES),
        "note": "Fitted on benign sessions only; scored by separation, not accuracy.",
    }, indent=2))

    for name, directory, metrics, params in (
        ("xgboost-risk", xgb_dir, xgb_metrics, best_params),
        ("isolation-forest-behavior", iso_dir, iso_metrics, {"contamination": args.contamination}),
    ):
        info = log_to_mlflow(
            experiment=name, run_name=f"{name}-{args.dataset_version}",
            params={**params, "dataset_version": args.dataset_version, "sample": len(rows)},
            metrics=metrics, artifacts_dir=directory, registered_model_name=name,
        )
        upload = upload_dir_to_minio(directory, "models", f"{name}/{args.dataset_version}")
        print(f"  {name}: mlflow={info.get('registered_version', info.get('error'))} minio={upload.get('ok')}")


if __name__ == "__main__":
    main()
