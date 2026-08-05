"""Train the multi-task ModernBERT security classifier.

    python -m ml.training.train_modernbert --epochs 3 --batch-size 64

Logs parameters, metrics and artifacts to MLflow, writes the deployable model to
``models/modernbert-security/`` and mirrors it into the MinIO ``models`` bucket.

The evaluation deliberately reports metrics **sliced by label provenance**
(rule-derived / source-prior / synthetic). A single headline F1 over a
weak-supervised dataset can be inflated by the synthetic rows, which are easy by
construction; slicing shows whether the model learned the corpus or the
templates.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader, Dataset
from transformers import AutoTokenizer, get_cosine_schedule_with_warmup

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.config import settings
from app.core.taxonomy import (
    ATTACK2ID,
    ATTACK_LABELS,
    INTENT2ID,
    INTENT_LABELS,
    NUM_ATTACK,
    NUM_INTENT,
    NUM_SEVERITY,
    SEVERITY2ID,
    SEVERITY_LABELS,
)
from ml.datasets.jsonl_io import read_jsonl
from ml.registry.store import log_to_mlflow, upload_dir_to_minio
from ml.training.modernbert_model import MultiTaskSecurityModel

DEFAULT_MODEL = "answerdotai/ModernBERT-base"


# --------------------------------------------------------------------------- #
# data
# --------------------------------------------------------------------------- #
class SecurityDataset(Dataset):
    def __init__(self, path: Path, tokenizer, max_length: int = 256):
        self.rows = read_jsonl(path)
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int) -> dict:
        row = self.rows[idx]
        enc = self.tokenizer(
            row["text"], truncation=True, max_length=self.max_length,
            padding=False, return_tensors=None,
        )
        enc["attack_labels"] = ATTACK2ID[row["attack"]]
        enc["intent_labels"] = INTENT2ID[row["intent"]]
        enc["severity_labels"] = SEVERITY2ID[row["severity"]]
        enc["confidence_targets"] = float(row.get("label_confidence", 0.8))
        return enc


def make_collator(tokenizer):
    def collate(batch: list[dict]) -> dict:
        features = [{"input_ids": b["input_ids"], "attention_mask": b["attention_mask"]} for b in batch]
        padded = tokenizer.pad(features, padding=True, return_tensors="pt")
        padded["attack_labels"] = torch.tensor([b["attack_labels"] for b in batch], dtype=torch.long)
        padded["intent_labels"] = torch.tensor([b["intent_labels"] for b in batch], dtype=torch.long)
        padded["severity_labels"] = torch.tensor([b["severity_labels"] for b in batch], dtype=torch.long)
        padded["confidence_targets"] = torch.tensor([b["confidence_targets"] for b in batch], dtype=torch.float)
        return padded

    return collate


def class_weights(rows: list[dict]) -> torch.Tensor:
    """Inverse-sqrt-frequency weights, normalised to mean 1.

    Plain inverse frequency over a 53:1 imbalance produces weights that
    destabilise training; the square root keeps the tail classes learnable
    without letting a handful of TOOL_ABUSE rows dominate every gradient.
    """
    counts = Counter(r["attack"] for r in rows)
    freqs = np.array([max(counts.get(label, 0), 1) for label in ATTACK_LABELS], dtype=np.float64)
    weights = 1.0 / np.sqrt(freqs)
    weights = weights / weights.mean()
    return torch.tensor(weights, dtype=torch.float)


# --------------------------------------------------------------------------- #
# evaluation
# --------------------------------------------------------------------------- #
@torch.no_grad()
def evaluate(model, loader, device, rows: list[dict] | None = None) -> dict:
    from sklearn.metrics import classification_report, confusion_matrix, f1_score

    model.eval()
    preds = {"attack": [], "intent": [], "severity": []}
    golds = {"attack": [], "intent": [], "severity": []}
    confidences, losses = [], []

    for batch in loader:
        batch = {k: v.to(device) for k, v in batch.items()}
        out = model(**batch)
        if out.loss is not None:
            losses.append(out.loss.item())
        preds["attack"].extend(out.attack_logits.argmax(-1).cpu().tolist())
        preds["intent"].extend(out.intent_logits.argmax(-1).cpu().tolist())
        preds["severity"].extend(out.severity_logits.argmax(-1).cpu().tolist())
        golds["attack"].extend(batch["attack_labels"].cpu().tolist())
        golds["intent"].extend(batch["intent_labels"].cpu().tolist())
        golds["severity"].extend(batch["severity_labels"].cpu().tolist())
        confidences.extend(out.confidence.float().cpu().tolist())

    metrics = {
        "loss": float(np.mean(losses)) if losses else None,
        "attack_f1_macro": float(f1_score(golds["attack"], preds["attack"], average="macro", zero_division=0)),
        "attack_f1_weighted": float(f1_score(golds["attack"], preds["attack"], average="weighted", zero_division=0)),
        "attack_accuracy": float(np.mean(np.array(golds["attack"]) == np.array(preds["attack"]))),
        "intent_f1_macro": float(f1_score(golds["intent"], preds["intent"], average="macro", zero_division=0)),
        "severity_f1_macro": float(f1_score(golds["severity"], preds["severity"], average="macro", zero_division=0)),
        "mean_confidence": float(np.mean(confidences)) if confidences else None,
    }

    # Binary view: is this an attack at all? This is what the gateway gates on.
    safe_id = ATTACK2ID["SAFE"]
    gold_bin = np.array([0 if g == safe_id else 1 for g in golds["attack"]])
    pred_bin = np.array([0 if p == safe_id else 1 for p in preds["attack"]])
    tp = int(((gold_bin == 1) & (pred_bin == 1)).sum())
    fp = int(((gold_bin == 0) & (pred_bin == 1)).sum())
    fn = int(((gold_bin == 1) & (pred_bin == 0)).sum())
    tn = int(((gold_bin == 0) & (pred_bin == 0)).sum())
    metrics.update({
        "binary_precision": tp / max(tp + fp, 1),
        "binary_recall": tp / max(tp + fn, 1),
        "binary_false_positive_rate": fp / max(fp + tn, 1),
        "binary_f1": 2 * tp / max(2 * tp + fp + fn, 1),
    })

    metrics["attack_report"] = classification_report(
        golds["attack"], preds["attack"],
        labels=list(range(NUM_ATTACK)), target_names=ATTACK_LABELS,
        zero_division=0, output_dict=True,
    )
    metrics["confusion_matrix"] = confusion_matrix(
        golds["attack"], preds["attack"], labels=list(range(NUM_ATTACK))
    ).tolist()

    # Slice by label provenance so synthetic rows cannot mask corpus performance.
    if rows is not None and len(rows) == len(golds["attack"]):
        by_provenance: dict[str, list[int]] = {}
        for i, row in enumerate(rows):
            by_provenance.setdefault(row.get("label_source", "unknown"), []).append(i)
        metrics["by_label_source"] = {
            src: {
                "n": len(idxs),
                "attack_accuracy": float(np.mean([golds["attack"][i] == preds["attack"][i] for i in idxs])),
                # Weighted, not macro: a provenance slice contains only some
                # classes, so macro-averaging over all ten understates it badly.
                "attack_f1_weighted": float(f1_score(
                    [golds["attack"][i] for i in idxs], [preds["attack"][i] for i in idxs],
                    average="weighted", zero_division=0,
                )),
                "classes_present": len({golds["attack"][i] for i in idxs}),
            }
            for src, idxs in sorted(by_provenance.items())
        }
    model.train()
    return metrics


@torch.no_grad()
def fit_temperature(model, loader, device) -> float:
    """Fit a single temperature on the validation set (Guo et al., 2017).

    An uncalibrated classifier's softmax is not a probability, and the Risk
    Decision Engine consumes these numbers as if they were. Calibrating here is
    what makes a 0.9 from the detector mean roughly "right nine times in ten".
    """
    model.eval()
    logits_all, labels_all = [], []
    for batch in loader:
        batch = {k: v.to(device) for k, v in batch.items()}
        out = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"])
        logits_all.append(out.attack_logits.float().cpu())
        labels_all.append(batch["attack_labels"].cpu())
    logits = torch.cat(logits_all)
    labels = torch.cat(labels_all)

    best_t, best_nll = 1.0, float("inf")
    for t in np.arange(0.5, 3.01, 0.05):
        nll = torch.nn.functional.cross_entropy(logits / float(t), labels).item()
        if nll < best_nll:
            best_nll, best_t = nll, float(t)
    model.train()
    return best_t


# --------------------------------------------------------------------------- #
# training
# --------------------------------------------------------------------------- #
def train(args) -> dict:
    device = torch.device(args.device if torch.cuda.is_available() or args.device == "cpu" else "cpu")
    torch.manual_seed(args.seed)
    np.random.seed(args.seed)

    data_dir = Path(settings.datasets_root) / "security" / args.dataset_version
    tokenizer = AutoTokenizer.from_pretrained(args.model_name)

    train_ds = SecurityDataset(data_dir / "security_train.jsonl", tokenizer, args.max_length)
    val_ds = SecurityDataset(data_dir / "security_val.jsonl", tokenizer, args.max_length)
    test_ds = SecurityDataset(data_dir / "security_test.jsonl", tokenizer, args.max_length)
    print(f"train={len(train_ds):,}  val={len(val_ds):,}  test={len(test_ds):,}")

    collate = make_collator(tokenizer)
    train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True,
                              collate_fn=collate, num_workers=args.workers, pin_memory=True, drop_last=True)
    val_loader = DataLoader(val_ds, batch_size=args.eval_batch_size, collate_fn=collate, num_workers=2)
    test_loader = DataLoader(test_ds, batch_size=args.eval_batch_size, collate_fn=collate, num_workers=2)

    model = MultiTaskSecurityModel(
        args.model_name, NUM_ATTACK, NUM_INTENT, NUM_SEVERITY,
        attack_class_weights=class_weights(train_ds.rows),
    ).to(device)

    decay, no_decay = [], []
    for name, param in model.named_parameters():
        if not param.requires_grad:
            continue
        (no_decay if any(k in name for k in ("bias", "LayerNorm", "norm")) else decay).append(param)
    optimizer = torch.optim.AdamW(
        [{"params": decay, "weight_decay": args.weight_decay},
         {"params": no_decay, "weight_decay": 0.0}],
        lr=args.lr, betas=(0.9, 0.98), eps=1e-6,
    )
    total_steps = len(train_loader) * args.epochs
    scheduler = get_cosine_schedule_with_warmup(
        optimizer, int(total_steps * args.warmup_ratio), total_steps
    )
    autocast_dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    scaler = torch.amp.GradScaler("cuda", enabled=autocast_dtype is torch.float16)

    print(f"device={device}  dtype={autocast_dtype}  steps={total_steps:,}")
    history, best_f1, step = [], -1.0, 0
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    started = time.time()

    for epoch in range(1, args.epochs + 1):
        running = 0.0
        for i, batch in enumerate(train_loader, 1):
            batch = {k: v.to(device, non_blocking=True) for k, v in batch.items()}
            with torch.autocast("cuda", dtype=autocast_dtype, enabled=device.type == "cuda"):
                out = model(**batch)
            loss = out.loss
            optimizer.zero_grad(set_to_none=True)
            if scaler.is_enabled():
                scaler.scale(loss).backward()
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(model.parameters(), args.max_grad_norm)
                scaler.step(optimizer)
                scaler.update()
            else:
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), args.max_grad_norm)
                optimizer.step()
            scheduler.step()
            running += loss.item()
            step += 1
            if i % args.log_every == 0:
                elapsed = time.time() - started
                print(f"  epoch {epoch} step {i}/{len(train_loader)} "
                      f"loss={running / i:.4f} lr={scheduler.get_last_lr()[0]:.2e} "
                      f"[{elapsed:.0f}s, {step / elapsed:.1f} steps/s]", flush=True)

        val_metrics = evaluate(model, val_loader, device, val_ds.rows)
        history.append({"epoch": epoch, "train_loss": running / len(train_loader), **{
            k: v for k, v in val_metrics.items() if isinstance(v, (int, float))
        }})
        print(f"  epoch {epoch}: val attack_f1_macro={val_metrics['attack_f1_macro']:.4f} "
              f"binary_f1={val_metrics['binary_f1']:.4f} fpr={val_metrics['binary_false_positive_rate']:.4f}")

        if val_metrics["attack_f1_macro"] > best_f1:
            best_f1 = val_metrics["attack_f1_macro"]
            torch.save(model.state_dict(), out_dir / "pytorch_model.bin")
            print(f"    ✓ new best ({best_f1:.4f}) — checkpoint saved")

    # restore best, calibrate, evaluate on held-out test
    model.load_state_dict(torch.load(out_dir / "pytorch_model.bin", map_location=device))
    temperature = fit_temperature(model, val_loader, device)
    model.set_temperature(temperature)
    print(f"calibration temperature = {temperature:.3f}")

    test_metrics = evaluate(model, test_loader, device, test_ds.rows)
    train_seconds = time.time() - started
    print(f"\nTEST attack_f1_macro={test_metrics['attack_f1_macro']:.4f} "
          f"accuracy={test_metrics['attack_accuracy']:.4f} "
          f"binary_precision={test_metrics['binary_precision']:.4f} "
          f"binary_recall={test_metrics['binary_recall']:.4f} "
          f"fpr={test_metrics['binary_false_positive_rate']:.4f}")

    # ---- persist a self-contained, deployable artifact ----
    torch.save(model.state_dict(), out_dir / "pytorch_model.bin")
    tokenizer.save_pretrained(out_dir)
    (out_dir / "config.json").write_text(json.dumps({
        "base_model": args.model_name,
        "num_attack": NUM_ATTACK, "num_intent": NUM_INTENT, "num_severity": NUM_SEVERITY,
        "attack_labels": ATTACK_LABELS, "intent_labels": INTENT_LABELS, "severity_labels": SEVERITY_LABELS,
        "max_length": args.max_length,
        "temperature": temperature,
        "dataset_version": args.dataset_version,
    }, indent=2), encoding="utf-8")
    (out_dir / "metrics.json").write_text(json.dumps({
        "val_history": history, "test": test_metrics, "train_seconds": train_seconds,
    }, indent=2), encoding="utf-8")

    # ---- MLflow + MinIO ----
    scalar_metrics = {k: v for k, v in test_metrics.items() if isinstance(v, (int, float))}
    run_info = log_to_mlflow(
        experiment="modernbert-security",
        run_name=f"modernbert-{args.dataset_version}",
        params={
            "base_model": args.model_name, "epochs": args.epochs, "batch_size": args.batch_size,
            "lr": args.lr, "max_length": args.max_length, "dataset_version": args.dataset_version,
            "train_rows": len(train_ds), "temperature": round(temperature, 4),
            "class_weighting": "inverse_sqrt_frequency",
        },
        metrics=scalar_metrics,
        artifacts_dir=out_dir,
        registered_model_name="modernbert-security",
    )
    minio_info = upload_dir_to_minio(out_dir, "models", f"modernbert/{args.dataset_version}")
    print(f"mlflow: {run_info}\nminio: {minio_info}")
    return {"test": test_metrics, "mlflow": run_info, "minio": minio_info, "seconds": train_seconds}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-name", default=DEFAULT_MODEL)
    ap.add_argument("--dataset-version", default="v1")
    ap.add_argument("--output-dir", default=str(settings.modernbert_model_path))
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch-size", type=int, default=64)
    ap.add_argument("--eval-batch-size", type=int, default=128)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--weight-decay", type=float, default=0.01)
    ap.add_argument("--warmup-ratio", type=float, default=0.06)
    ap.add_argument("--max-grad-norm", type=float, default=1.0)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--log-every", type=int, default=100)
    ap.add_argument("--seed", type=int, default=20260805)
    ap.add_argument("--device", default="cuda")
    args = ap.parse_args()
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    train(args)


if __name__ == "__main__":
    main()
