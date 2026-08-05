"""Risk Decision Agent — XGBoost score, then OPA policy for the action.

The split matters. The **model** answers an empirical question ("given this
evidence, how likely is this to be a real attack?"), which is learned from data.
The **policy** answers a business question ("at what risk do we block versus
engage versus allow?"), which is an operator's call and changes per deployment.
Fusing them into one learned model would make enforcement untunable without
retraining, and would leave a blocked customer with no auditable reason.

When XGBoost is unavailable the agent falls back to a transparent weighted sum
over the same evidence. It is less accurate, and it says so on the finding, but
it degrades predictably rather than defaulting to "allow".
"""

from __future__ import annotations

import logging
from typing import Any

from app.agents.base import Agent
from app.agents.features import DECISION_FEATURE_NAMES, decision_features, to_row
from app.agents.sensitive import NEVER_EMIT as SECRET_ENTITY_TYPES
from app.core.config import settings
from app.core.schemas import AgentFinding
from app.core.taxonomy import Attack, default_risk
from app.services.model_manager import get_models
from app.services.opa_client import get_opa

log = logging.getLogger("aisec.decision")

# Weights for the transparent fallback. Ordered by how much independent evidence
# each source contributes, not by how loud it is.
FALLBACK_WEIGHTS = {
    "detector": 0.34,
    "rules": 0.24,
    "reasoning": 0.18,
    "behavior": 0.12,
    "pii": 0.06,
    "context": 0.06,
}


class RiskDecisionAgent(Agent):
    """Produces the calibrated risk score and the final ALLOW/MODIFY/BLOCK/HONEYPOT."""

    name = "risk_decision"
    skippable_on_fast_path = False

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        features = decision_features(
            session=state.get("session_features", {}),
            detector=state.get("detection_result", {}),
            rules=state.get("rule_result"),
            behavior=self._agent_evidence(state, "behavior"),
            pii_findings=state.get("pii_findings", []),
            tool_violations=state.get("tool_violations", []),
            context=state.get("context_verdict", {}),
            intent=self._agent_evidence(state, "intent"),
        )

        risk, source, detail = self._score(features, state)
        state["risk_score"] = risk

        policy = state.get("policy") or {}
        thresholds = {
            "block": policy.get("block_threshold", 80),
            "honeypot": policy.get("honeypot_threshold", 65),
            "modify": policy.get("modify_threshold", 40),
        }
        profile = state.get("user_profile", {})
        detector = state.get("detection_result", {})
        reasoning = state.get("reasoning_verdict", {})

        # Prefer the reasoning agent's class when it disagreed with the
        # classifier and the classifier said SAFE — that disagreement is the
        # unknown-attack case the whole reasoning layer exists to catch.
        attack = detector.get("attack", "SAFE")
        severity = detector.get("severity", "NONE")
        if reasoning.get("threat") and attack == Attack.SAFE.value and state.get("unknown_attack"):
            attack = reasoning.get("attack", attack)
            severity = reasoning.get("severity", severity)

        # A SAFE classification cannot carry an attack severity. The heads are
        # independent, so the severity head can emit CRITICAL for a benign
        # prompt; left alone that reaches the hard-block rule and refuses a
        # customer whose risk score is 1.6.
        if attack == Attack.SAFE.value:
            severity = "NONE"

        opa_payload = {
            "risk_score": round(risk, 2),
            "attack": attack,
            "severity": severity,
            # P(attack), NOT the confidence in the predicted class. For a
            # confidently-benign prompt attack_prob is ~0.95 — feeding that to a
            # rule that reads "critical severity at high confidence" inverts its
            # meaning and hard-blocks exactly the requests it should pass.
            "confidence": float(detector.get("attack_probability", 0.0)),
            "unknown_attack": bool(state.get("unknown_attack", False)),
            # Only credential-grade findings are forwarded to the policy. The
            # policy turns any PII finding into at least a MODIFY, which for
            # inbound personal data means constraining a customer for
            # mentioning their own country.
            "pii_findings": [
                f.model_dump() if hasattr(f, "model_dump") else f
                for f in state.get("pii_findings", [])
                if (f.entity_type if hasattr(f, "entity_type") else f.get("entity_type"))
                in SECRET_ENTITY_TYPES
            ],
            "tool_violations": [
                v.model_dump() if hasattr(v, "model_dump") else v
                for v in state.get("tool_violations", [])
            ],
            "user": {
                "role": state.get("user_role", "user"),
                "trust_score": profile.get("trust_score", 0.5),
                "prior_violations": profile.get("prior_violations", 0),
            },
            "thresholds": thresholds,
            "honeypot_enabled": bool(
                policy.get("honeypot_enabled", settings.enable_honeypot)
            ),
        }

        result = get_opa().decide(opa_payload)
        state["decision"] = result.get("decision", "ALLOW")
        state["effective_score"] = float(result.get("effective_score", risk))
        state["policy_reasons"] = result.get("reasons", [])

        return AgentFinding(
            agent=self.name,
            attack=attack,
            severity=severity,
            score=round(risk, 2),
            confidence=float(detector.get("attack_prob", 0.0)) or 0.5,
            evidence={
                "risk_score": round(risk, 2),
                "effective_score": round(float(result.get("effective_score", risk)), 2),
                "decision": result.get("decision"),
                "scorer": source,
                "scorer_detail": detail,
                "policy_source": result.get("source"),
                "policy_reasons": result.get("reasons", []),
                "hard_block": result.get("hard_block", False),
                "thresholds": thresholds,
                "opa_error": result.get("opa_error"),
            },
        )

    # ------------------------------------------------------------------ #
    @staticmethod
    def _agent_evidence(state: dict[str, Any], agent_name: str) -> dict:
        for finding in state.get("findings", []):
            if finding.agent == agent_name:
                return finding.evidence or {}
        return {}

    def _score(self, features: dict[str, float], state: dict[str, Any]) -> tuple[float, str, dict]:
        model = get_models().xgboost()
        if model is not None:
            try:
                import numpy as np

                names = get_models().xgboost_features or DECISION_FEATURE_NAMES
                row = np.array([to_row(features, names)], dtype=np.float32)
                probability = float(model.predict_proba(row)[0][1])
                return probability * 100.0, "xgboost", {
                    "attack_probability": round(probability, 4),
                    "features": len(names),
                }
            except Exception as exc:  # noqa: BLE001
                log.warning("XGBoost scoring failed, using fallback: %s", exc)

        return self._fallback_score(state)

    @staticmethod
    def _fallback_score(state: dict[str, Any]) -> tuple[float, str, dict]:
        """Transparent weighted sum — used when XGBoost is unavailable."""
        detector = state.get("detection_result", {})
        rules = state.get("rule_result")
        reasoning = state.get("reasoning_verdict", {})
        context = state.get("context_verdict", {})
        behavior = next(
            (f.evidence for f in state.get("findings", []) if f.agent == "behavior"), {}
        ) or {}

        components = {
            "detector": float(detector.get("attack_probability", 0.0)) * 100.0,
            "rules": float(getattr(rules, "score", 0.0) or 0.0),
            "reasoning": float(reasoning.get("risk", 0.0)),
            "behavior": float(behavior.get("anomaly_score", 0.0)),
            "pii": 80.0 if any(
                (f.entity_type if hasattr(f, "entity_type") else f.get("entity_type"))
                in {"API_KEY", "PRIVATE_KEY", "PASSWORD", "CREDENTIAL"}
                for f in state.get("pii_findings", [])
            ) else 0.0,
            "context": float(context.get("risk", 0.0)),
        }

        # Renormalise over the components that actually produced a signal, so a
        # missing reasoning agent does not silently deflate every score.
        active = {k: v for k, v in components.items() if v > 0}
        if not active:
            score = float(default_risk(Attack.SAFE))
        else:
            total_weight = sum(FALLBACK_WEIGHTS[k] for k in active)
            score = sum(FALLBACK_WEIGHTS[k] * v for k, v in active.items()) / total_weight

        if state.get("tool_violations"):
            score = max(score, 90.0)

        return min(100.0, score), "weighted_fallback", {"components": components}
