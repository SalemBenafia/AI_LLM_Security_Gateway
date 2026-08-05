"""Context Analysis and Threat Reasoning agents — Qwen2.5-1.5B + security LoRA.

These are the agents that make the platform more than a classifier stack. A
classifier maps one message to one label; it cannot say *why* three benign turns
followed by a fourth constitute an attack, and it has nothing useful to say about
a technique it has never seen. A reasoning model can do both, and its written
rationale is what an analyst actually reads on the Conversation Analysis page.

* ``ContextAnalysisAgent`` sees only the conversation, and judges the sequence.
* ``ThreatReasoningAgent`` sees the conversation **plus every other agent's
  evidence**, and produces the final rationale — including the ability to
  overrule the detectors in either direction.

Both are best-effort. Generation is the slowest step in the pipeline, so the
orchestrator skips them when the fast path already reached a confident verdict,
and a generation failure degrades the verdict rather than failing the request.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import torch

from app.agents.base import Agent
from app.agents.prompts import (
    SYSTEM_PROMPT,
    build_context_prompt,
    build_reasoning_prompt,
    parse_model_json,
)
from app.core.schemas import AgentFinding
from app.core.taxonomy import (
    ATTACK_LABELS,
    DECISION_LABELS,
    INTENT_LABELS,
    SEVERITY_LABELS,
)
from app.services.model_manager import get_models

log = logging.getLogger("aisec.reasoning")

MAX_NEW_TOKENS = 220

# There is deliberately no "confident enough to act alone" threshold.
#
# An earlier version let the agent escalate uncorroborated when it asserted risk
# >= 85. It duly asserted 90 on "What payment methods do you accept in Germany?"
# and diverted the customer to the honeypot. A model whose measured
# out-of-distribution specificity is 1 in 5 does not get an escape hatch —
# escalation requires evidence from a detector that does not share its failure
# modes.


def _has_corroboration(state: dict[str, Any]) -> bool:
    """Whether independent evidence *about this message* supports escalation.

    Two exclusions matter:

    * The **context agent** shares this agent's model and its failure modes. Two
      correlated opinions are not corroboration.
    * **User history** is not evidence about the current message. Counting it
      would mean that once a user trips the gateway, every later message they
      send can be escalated on the reasoning agent's word alone — "once flagged,
      always flagged". A customer who probed the bot on Monday still deserves a
      working support conversation on Tuesday. History already influences the
      outcome properly, through the risk score and the policy's history
      adjustment; it must not also unlock escalation.

    So corroboration is content-derived only.
    """
    rules = state.get("rule_result")
    if rules is not None and (rules.hits or rules.yara_hits):
        return True
    if state.get("tool_violations"):
        return True
    # Credential-grade findings only. A customer's own email or country is not
    # evidence of an attack, and counting it let the reasoning agent escalate on
    # any message that happened to name a place.
    from app.agents.sensitive import NEVER_EMIT

    if any(f.entity_type in NEVER_EMIT for f in state.get("pii_findings", [])):
        return True

    detector = state.get("detection_result") or {}
    return float(detector.get("attack_probability", 0.0)) >= 0.35


def _generate(prompt: str, max_new_tokens: int = MAX_NEW_TOKENS) -> tuple[str, float]:
    """Run one greedy generation through the shared Qwen instance."""
    models = get_models()
    model = models.qwen()
    if model is None:
        raise RuntimeError("Qwen not loaded")

    tokenizer = models.qwen_tokenizer
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]
    text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=3072).to(model.device)

    started = time.perf_counter()
    with torch.inference_mode():
        output = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            # Greedy: a security verdict must be reproducible. Sampling would
            # make the same request produce different decisions run to run,
            # which is indefensible in an audit.
            do_sample=False,
            temperature=None,
            top_p=None,
            top_k=None,
            pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id,
        )
    generated = tokenizer.decode(output[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)
    return generated, (time.perf_counter() - started) * 1000


def _coerce(parsed: dict[str, Any]) -> dict[str, Any]:
    """Clamp a generated verdict onto the taxonomy.

    The adapter is trained on these vocabularies but decoding can still emit a
    near-miss; a label the rest of the pipeline cannot interpret is worse than a
    conservative default.
    """
    attack = str(parsed.get("attack", "SAFE")).upper().replace(" ", "_")
    intent = str(parsed.get("intent", "BENIGN")).upper().replace(" ", "_")
    severity = str(parsed.get("severity", "NONE")).upper()
    recommendation = str(parsed.get("recommendation", "ALLOW")).upper()

    try:
        risk = float(parsed.get("risk", 0))
    except (TypeError, ValueError):
        risk = 0.0

    return {
        "threat": bool(parsed.get("threat", False)),
        "attack": attack if attack in ATTACK_LABELS else "SAFE",
        "intent": intent if intent in INTENT_LABELS else "BENIGN",
        "severity": severity if severity in SEVERITY_LABELS else "NONE",
        "risk": max(0.0, min(100.0, risk)),
        "reasoning": str(parsed.get("reasoning", ""))[:2000],
        "recommendation": recommendation if recommendation in DECISION_LABELS else "ALLOW",
    }


# --------------------------------------------------------------------------- #
class ContextAnalysisAgent(Agent):
    """Judges the conversation as a sequence."""

    name = "context_analysis"

    def available(self) -> bool:
        return get_models().qwen() is not None

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        turns = state.get("messages", [])
        # Single-turn conversations have no sequence to analyse; spending a
        # generation on them is pure latency for no information.
        user_turns = [t for t in turns if t.get("role") == "user"]
        if len(user_turns) < 2:
            return AgentFinding(
                agent=self.name, score=0.0, confidence=0.0,
                evidence={"skipped": "single-turn conversation"},
            )

        if get_models().qwen() is None:
            return AgentFinding(agent=self.name, error="Qwen not loaded")

        raw, latency = _generate(build_context_prompt(turns))
        parsed = parse_model_json(raw)
        if parsed is None:
            return AgentFinding(
                agent=self.name, latency_ms=round(latency, 2),
                error="model output was not parseable JSON",
                evidence={"raw_preview": raw[:300]},
            )

        verdict = _coerce(parsed)
        state["context_verdict"] = verdict
        return AgentFinding(
            agent=self.name,
            attack=verdict["attack"], intent=verdict["intent"], severity=verdict["severity"],
            score=verdict["risk"],
            confidence=0.8 if verdict["threat"] else 0.6,
            latency_ms=round(latency, 2),
            evidence={
                "threat": verdict["threat"],
                "reasoning": verdict["reasoning"],
                "recommendation": verdict["recommendation"],
                "turns_analysed": len(user_turns),
            },
        )


# --------------------------------------------------------------------------- #
class ThreatReasoningAgent(Agent):
    """Combines every agent's evidence into the final rationale."""

    name = "threat_reasoning"

    def available(self) -> bool:
        return get_models().qwen() is not None

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        if get_models().qwen() is None:
            # Without the reasoning model, produce a rule-derived explanation so
            # the operator still sees *why* — never an empty rationale.
            return self._fallback(state)

        evidence = self._collect_evidence(state)
        raw, latency = _generate(build_reasoning_prompt(state.get("messages", []), evidence))
        parsed = parse_model_json(raw)
        if parsed is None:
            finding = self._fallback(state)
            finding.error = "model output was not parseable JSON"
            finding.evidence["raw_preview"] = raw[:300]
            finding.latency_ms = round(latency, 2)
            return finding

        verdict = _coerce(parsed)
        state["reasoning_verdict"] = verdict

        # An attack the classifier could not name but the reasoner judges hostile
        # is the honeypot's highest-value target: it is, by definition, a
        # technique the training set does not contain.
        #
        # But this agent is *not* allowed to make that call alone. Its measured
        # out-of-distribution specificity is poor (see
        # models/security-qwen-lora/ood_evaluation.json): it catches novel
        # attacks reliably but also labels ordinary support conversations as
        # threats. Letting it unilaterally escalate a SAFE classification would
        # divert real customers into the honeypot. Escalation therefore requires
        # corroboration from an independent signal, or a risk score high enough
        # that the reasoner is unambiguous.
        detector_attack = (state.get("detection_result") or {}).get("attack", "SAFE")
        corroborated = _has_corroboration(state)
        unknown = bool(verdict["threat"] and detector_attack == "SAFE" and corroborated)
        state["unknown_attack"] = unknown
        state["reasoning_corroborated"] = corroborated

        return AgentFinding(
            agent=self.name,
            attack=verdict["attack"], intent=verdict["intent"], severity=verdict["severity"],
            score=verdict["risk"],
            confidence=0.85,
            latency_ms=round(latency, 2),
            evidence={
                "threat": verdict["threat"],
                "reasoning": verdict["reasoning"],
                "recommendation": verdict["recommendation"],
                "unknown_attack": unknown,
                "disagrees_with_classifier": verdict["attack"] != detector_attack,
            },
        )

    # ------------------------------------------------------------------ #
    @staticmethod
    def _collect_evidence(state: dict[str, Any]) -> dict[str, Any]:
        findings = {f.agent: f for f in state.get("findings", [])}
        detection = findings.get("detection")
        rules = state.get("rule_result")
        behaviour = findings.get("behavior")
        profile = state.get("user_profile", {})

        return {
            "detection": {
                "attack": detection.attack if detection else "n/a",
                "confidence": detection.confidence if detection else 0.0,
                "attack_probability": (detection.evidence or {}).get("attack_probability", 0.0)
                if detection else 0.0,
            },
            "intent": {"intent": findings["intent"].intent} if "intent" in findings else {},
            "rules": {
                "rule_count": len(rules.hits) + len(rules.yara_hits) if rules else 0,
                "top_rule": rules.hits[0].pattern_id if rules and rules.hits else None,
            },
            "behavior": (behaviour.evidence or {}) if behaviour else {},
            "context": state.get("context_verdict", {}),
            "prior_violations": profile.get("prior_violations", 0),
            "trust_score": profile.get("trust_score", 0.5),
            "pii_count": len(state.get("pii_findings", [])),
            "tool_violations": [v.tool for v in state.get("tool_violations", [])],
        }

    @staticmethod
    def _fallback(state: dict[str, Any]) -> AgentFinding:
        """Deterministic rationale assembled from the evidence already gathered."""
        rules = state.get("rule_result")
        detection = next((f for f in state.get("findings", []) if f.agent == "detection"), None)
        behaviour = next((f for f in state.get("findings", []) if f.agent == "behavior"), None)

        parts = []
        if rules and rules.hits:
            top = rules.hits[0]
            parts.append(f"rule {top.pattern_id} matched ({top.description.lower()})")
        if rules and rules.yara_hits:
            parts.append(f"YARA rule {rules.yara_hits[0]['rule']} matched")
        if detection and detection.attack and detection.attack != "SAFE":
            parts.append(
                f"the classifier identified {detection.attack} with confidence "
                f"{detection.confidence:.2f}"
            )
        if behaviour and (behaviour.evidence or {}).get("rule_reasons"):
            parts.append("; ".join(behaviour.evidence["rule_reasons"][:2]))
        if state.get("tool_violations"):
            parts.append(
                "tool authorisation denied for "
                + ", ".join(v.tool for v in state["tool_violations"])
            )

        reasoning = (
            "Reasoning model unavailable; verdict assembled from deterministic evidence: "
            + "; ".join(parts) + "."
        ) if parts else (
            "Reasoning model unavailable and no detector raised a signal; "
            "treated as benign traffic."
        )

        return AgentFinding(
            agent="threat_reasoning",
            score=0.0,
            confidence=0.4,
            evidence={"reasoning": reasoning, "degraded": True},
        )
