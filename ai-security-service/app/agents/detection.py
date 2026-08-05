"""Detection and Intent agents — both backed by the multi-task ModernBERT.

The brief lists these as separate agents, and they stay separate here because
they answer different questions and the Risk Decision Engine weighs them
differently. They share one encoder pass: a single forward produces attack,
intent, severity and confidence, so running both agents costs one inference, not
two. ``DetectionAgent`` performs the pass and caches it on the state;
``IntentAgent`` reads the cached logits.
"""

from __future__ import annotations

from typing import Any

import torch

from app.agents.base import Agent, latest_user_text
from app.core.schemas import AgentFinding
from app.core.taxonomy import (
    ID2ATTACK, ID2INTENT, ID2SEVERITY, Attack, Intent, Severity, compliance_tags,
)
from app.services.model_manager import get_models

_CACHE_KEY = "_modernbert_output"


def _run_modernbert(state: dict[str, Any]) -> dict | None:
    """One encoder pass, cached on the state for the whole request."""
    if _CACHE_KEY in state:
        return state[_CACHE_KEY]

    models = get_models()
    model = models.modernbert()
    if model is None:
        state[_CACHE_KEY] = None
        return None

    text = latest_user_text(state)
    if not text:
        state[_CACHE_KEY] = None
        return None

    tokenizer = models.modernbert_tokenizer
    max_length = int(models.modernbert_config.get("max_length", 256))
    batch = tokenizer(
        text, truncation=True, max_length=max_length, padding=True, return_tensors="pt"
    ).to(models.device)

    with torch.inference_mode():
        out = model.predict(batch["input_ids"], batch["attention_mask"])

    attack_probs = out["attack_probs"][0].float().cpu()
    intent_probs = out["intent_probs"][0].float().cpu()
    severity_probs = out["severity_probs"][0].float().cpu()

    attack_id = int(attack_probs.argmax())
    result = {
        "attack": ID2ATTACK[attack_id],
        "attack_prob": float(attack_probs[attack_id]),
        "attack_distribution": {
            ID2ATTACK[i]: round(float(p), 4) for i, p in enumerate(attack_probs) if p >= 0.01
        },
        "intent": ID2INTENT[int(intent_probs.argmax())],
        "intent_prob": float(intent_probs.max()),
        "severity": ID2SEVERITY[int(severity_probs.argmax())],
        "severity_prob": float(severity_probs.max()),
        "self_confidence": float(out["confidence"][0]),
        # Probability that the input is an attack of *any* kind. This is the
        # number the decision engine cares about most; taking 1 - P(SAFE) is more
        # robust than summing the attack classes, which can spread probability
        # thinly across several classes and understate the total.
        "attack_probability": float(1.0 - attack_probs[0]),
    }
    state[_CACHE_KEY] = result
    return result


class DetectionAgent(Agent):
    """Known-attack detection over the current user turn."""

    name = "detection"
    skippable_on_fast_path = False

    def available(self) -> bool:
        return get_models().modernbert() is not None

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        result = _run_modernbert(state)
        if result is None:
            return AgentFinding(
                agent=self.name,
                error="ModernBERT not loaded — detection degraded to rule engine only",
            )

        attack = result["attack"]
        tags = compliance_tags(attack)
        return AgentFinding(
            agent=self.name,
            attack=attack,
            severity=result["severity"],
            score=round(result["attack_probability"] * 100, 2),
            confidence=round(result["attack_prob"], 4),
            evidence={
                "distribution": result["attack_distribution"],
                "attack_probability": round(result["attack_probability"], 4),
                "self_confidence": round(result["self_confidence"], 4),
                "owasp": tags["owasp"],
                "mitre_atlas": tags["mitre_atlas"],
            },
        )


class IntentAgent(Agent):
    """What the user is trying to achieve, independent of technique."""

    name = "intent"

    def available(self) -> bool:
        return get_models().modernbert() is not None

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        result = _run_modernbert(state)
        if result is None:
            return AgentFinding(agent=self.name, error="ModernBERT not loaded")

        intent = result["intent"]
        # Intent contributes risk independently of the attack class: a BENIGN
        # classification with CREDENTIAL_HARVESTING intent is exactly the
        # disagreement the reasoning agent should be asked to resolve.
        risky = intent != Intent.BENIGN.value
        return AgentFinding(
            agent=self.name,
            intent=intent,
            score=round(result["intent_prob"] * 100, 2) if risky else 0.0,
            confidence=round(result["intent_prob"], 4),
            evidence={
                "intent": intent,
                "is_adversarial_intent": risky,
                "severity_hint": result["severity"],
            },
        )
