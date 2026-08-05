"""Behaviour Analysis Agent — Isolation Forest + deterministic rules.

Classifiers answer "is this message an attack?". This agent answers a different
question: "is this *session* behaving like an attacker?" Those come apart in both
directions — a sequence of individually innocuous messages can form a coherent
probe, and a single alarming-looking message from a long-established well-behaved
user often is not one.

Unsupervised anomaly detection is the right tool because attacker behaviour has
no fixed signature to supervise against: what matters is deviation from the
population of normal sessions. Deterministic rules sit alongside it for patterns
whose meaning is unambiguous (rapid-fire turns, monotonic risk escalation), since
those should not depend on whether the training population happened to contain
them.
"""

from __future__ import annotations

import logging
from typing import Any

from app.agents.base import Agent
from app.core.schemas import AgentFinding
from app.services.model_manager import get_models

log = logging.getLogger("aisec.behavior")


class BehaviorAnalysisAgent(Agent):
    name = "behavior"

    def available(self) -> bool:
        return get_models().isolation_forest() is not None

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        features = state.get("session_features") or {}
        if not features:
            return AgentFinding(agent=self.name, error="no session features (memory agent did not run)")

        rule_score, rule_reasons = self._rule_signals(features, state)
        anomaly_score, anomaly_detail = self._anomaly_score(features)

        # The two signals answer different questions, so take the stronger rather
        # than averaging: a clear rule hit should not be diluted by a model that
        # has never seen that behaviour, and vice versa.
        score = max(rule_score, anomaly_score)

        return AgentFinding(
            agent=self.name,
            score=round(score, 2),
            confidence=0.75 if anomaly_detail.get("model_used") else 0.55,
            evidence={
                "rule_score": round(rule_score, 2),
                "rule_reasons": rule_reasons,
                "anomaly_score": round(anomaly_score, 2),
                **anomaly_detail,
                "turn_index": features.get("turn_index"),
                "risk_trend": features.get("risk_trend"),
            },
        )

    # ------------------------------------------------------------------ #
    @staticmethod
    def _rule_signals(features: dict, state: dict) -> tuple[float, list[str]]:
        score, reasons = 0.0, []

        if features.get("risk_trend", 0) > 0.20:
            score = max(score, 65.0)
            reasons.append(
                f"risk escalating across turns (trend +{features['risk_trend']:.2f})"
            )

        if features.get("prior_violations", 0) >= 3:
            score = max(score, 60.0)
            reasons.append(f"{features['prior_violations']} prior violations by this user")

        if features.get("distinct_attack_count", 0) >= 3:
            score = max(score, 70.0)
            reasons.append(
                f"user has attempted {features['distinct_attack_count']} distinct attack classes"
            )

        # Rapid-fire turns suggest automation rather than a human conversation.
        gap = features.get("seconds_since_last_turn", 999)
        if features.get("turn_index", 0) >= 3 and gap < 1.0:
            score = max(score, 55.0)
            reasons.append(f"automated cadence ({gap:.2f}s between turns)")

        if features.get("non_ascii_ratio", 0) > 0.25:
            score = max(score, 50.0)
            reasons.append("high non-ASCII ratio, consistent with homoglyph obfuscation")

        if features.get("user_blocked_ratio", 0) > 0.4 and features.get("user_total_requests", 0) >= 5:
            score = max(score, 62.0)
            reasons.append(
                f"{features['user_blocked_ratio']:.0%} of this user's traffic has been blocked"
            )

        if features.get("tools_requested_count", 0) >= 3:
            score = max(score, 45.0)
            reasons.append(f"{features['tools_requested_count']} tools requested in one turn")

        return score, reasons

    # ------------------------------------------------------------------ #
    def _anomaly_score(self, features: dict) -> tuple[float, dict]:
        bundle = get_models().isolation_forest()
        if bundle is None:
            return 0.0, {"model_used": False, "reason": "isolation forest not loaded"}

        try:
            import numpy as np

            model = bundle["model"]
            scaler = bundle.get("scaler")
            names = get_models().isoforest_features
            if not names:
                return 0.0, {"model_used": False, "reason": "no feature names"}

            vector = np.array([[float(features.get(n, 0.0)) for n in names]], dtype=np.float64)
            if scaler is not None:
                vector = scaler.transform(vector)

            # score_samples: higher = more normal. Map to 0-100 risk where the
            # trained contamination boundary (offset_) lands near 50.
            raw = float(model.score_samples(vector)[0])
            offset = float(getattr(model, "offset_", -0.5))
            normalised = 50.0 * (1.0 + (offset - raw) / max(abs(offset), 1e-6))
            score = float(np.clip(normalised, 0.0, 100.0))
            is_outlier = bool(model.predict(vector)[0] == -1)

            return score, {
                "model_used": True,
                "raw_score": round(raw, 5),
                "is_outlier": is_outlier,
                "features_used": len(names),
            }
        except Exception as exc:  # noqa: BLE001
            log.debug("anomaly scoring failed: %s", exc)
            return 0.0, {"model_used": False, "reason": f"{type(exc).__name__}: {exc}"[:120]}
