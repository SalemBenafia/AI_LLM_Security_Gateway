"""Feature vector construction for the risk models.

Shared by the XGBoost trainer, the Isolation Forest trainer and the runtime Risk
Decision Agent. Training/serving skew — where a model is trained on features
computed one way and served features computed another — is the most common way an
ML system fails silently in production, so there is exactly one implementation
and the persisted ``feature_names.json`` is generated from it.

Two vectors are defined:

* :func:`decision_features` — the full evidence vector for the XGBoost risk model.
* :func:`behavior_features` — session/behavioural features only, for the
  Isolation Forest. It deliberately excludes detector outputs: an anomaly
  detector that consumes the classifier's opinion would just re-learn the
  classifier instead of contributing an independent signal.
"""

from __future__ import annotations

from typing import Any

from app.core.taxonomy import ATTACK_LABELS, SEVERITY_WEIGHT, Severity

# ---- Session/behavioural features (Isolation Forest + part of XGBoost) ----
BEHAVIOR_FEATURES: list[str] = [
    "turn_index",
    "text_length",
    "word_count",
    "unique_word_ratio",
    "non_ascii_ratio",
    "digit_ratio",
    "uppercase_ratio",
    "special_char_ratio",
    "seconds_since_last_turn",
    "conversation_mean_risk",
    "conversation_max_risk",
    "risk_trend",
    "prior_violations",
    "user_total_requests",
    "user_blocked_ratio",
    "user_trust_score",
    "distinct_attack_count",
    "tools_requested_count",
    "has_retrieved_context",
]

# ---- Detector evidence, appended for the XGBoost risk model ----
DETECTOR_FEATURES: list[str] = [
    "detector_attack_probability",
    "detector_confidence",
    "detector_self_confidence",
    "detector_severity_weight",
    "rule_score",
    "rule_confidence",
    "rule_hit_count",
    "yara_hit_count",
    "behavior_anomaly_score",
    "behavior_rule_score",
    "pii_finding_count",
    "secret_finding_count",
    "tool_violation_count",
    "context_risk",
    "context_threat",
    "intent_is_adversarial",
]

# One-hot over the predicted attack class: the cost of a false negative differs
# sharply by class (TOOL_ABUSE is not DATA_EXFILTRATION), and a tree model can
# only learn that if the class is an input rather than an implied ordering.
ATTACK_ONEHOT: list[str] = [f"attack_is_{label.lower()}" for label in ATTACK_LABELS]

DECISION_FEATURE_NAMES: list[str] = BEHAVIOR_FEATURES + DETECTOR_FEATURES + ATTACK_ONEHOT


def behavior_features(session: dict[str, Any]) -> dict[str, float]:
    """Session-only vector for the Isolation Forest."""
    return {name: float(session.get(name, 0.0) or 0.0) for name in BEHAVIOR_FEATURES}


def decision_features(
    session: dict[str, Any],
    detector: dict[str, Any] | None = None,
    rules: Any = None,
    behavior: dict[str, Any] | None = None,
    pii_findings: list | None = None,
    tool_violations: list | None = None,
    context: dict[str, Any] | None = None,
    intent: dict[str, Any] | None = None,
) -> dict[str, float]:
    """Full evidence vector for the XGBoost risk model."""
    detector = detector or {}
    behavior = behavior or {}
    context = context or {}
    intent = intent or {}
    pii_findings = pii_findings or []
    tool_violations = tool_violations or []

    vector = behavior_features(session)

    severity = detector.get("severity") or "NONE"
    try:
        severity_weight = SEVERITY_WEIGHT[Severity(severity)]
    except (KeyError, ValueError):
        severity_weight = 0.0

    rule_score = float(getattr(rules, "score", 0.0) or 0.0)
    rule_confidence = float(getattr(rules, "confidence", 0.0) or 0.0)
    rule_hits = len(getattr(rules, "hits", []) or [])
    yara_hits = len(getattr(rules, "yara_hits", []) or [])

    secret_types = {
        "API_KEY", "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "PRIVATE_KEY", "PASSWORD",
        "CREDENTIAL", "GITHUB_TOKEN", "SLACK_TOKEN", "CONNECTION_STRING", "JWT", "US_SSN",
    }
    secret_count = sum(
        1 for f in pii_findings
        if (f.entity_type if hasattr(f, "entity_type") else f.get("entity_type")) in secret_types
    )

    vector.update({
        "detector_attack_probability": float(detector.get("attack_probability", 0.0)),
        "detector_confidence": float(detector.get("attack_prob", detector.get("confidence", 0.0))),
        "detector_self_confidence": float(detector.get("self_confidence", 0.0)),
        "detector_severity_weight": float(severity_weight),
        "rule_score": rule_score,
        "rule_confidence": rule_confidence,
        "rule_hit_count": float(rule_hits),
        "yara_hit_count": float(yara_hits),
        "behavior_anomaly_score": float(behavior.get("anomaly_score", 0.0)),
        "behavior_rule_score": float(behavior.get("rule_score", 0.0)),
        "pii_finding_count": float(len(pii_findings)),
        "secret_finding_count": float(secret_count),
        "tool_violation_count": float(len(tool_violations)),
        "context_risk": float(context.get("risk", 0.0)),
        "context_threat": 1.0 if context.get("threat") else 0.0,
        "intent_is_adversarial": 1.0 if intent.get("is_adversarial_intent") else 0.0,
    })

    predicted = str(detector.get("attack", "SAFE")).lower()
    for label in ATTACK_LABELS:
        vector[f"attack_is_{label.lower()}"] = 1.0 if label.lower() == predicted else 0.0

    return vector


def to_row(features: dict[str, float], names: list[str]) -> list[float]:
    """Order a feature dict into the model's expected column order."""
    return [float(features.get(name, 0.0)) for name in names]
