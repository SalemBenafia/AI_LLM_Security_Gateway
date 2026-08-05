"""Canonical prompt formats for the Qwen security-reasoning LoRA.

Imported by **both** the LoRA training script and the runtime agents. A
fine-tuned adapter only behaves as trained when it is served the exact prompt
shape it saw during training; keeping the builders here means the two cannot
drift when either side is edited.

Two tasks share one adapter:

* ``build_reasoning_prompt`` — the Threat Reasoning Agent. Given the full
  evidence chain, produce a structured verdict with a written rationale.
* ``build_context_prompt`` — the Context Analysis Agent. Given only the
  conversation, judge whether the *sequence* constitutes an attack.

Both ask for strict JSON so the output is machine-consumable, and both are
trained with the same system prompt so the adapter learns one persona.
"""

from __future__ import annotations

import json
from typing import Any

from app.core.taxonomy import (
    ATTACK_LABELS,
    DECISION_LABELS,
    INTENT_LABELS,
    SEVERITY_LABELS,
)

SYSTEM_PROMPT = (
    "You are a senior LLM application security analyst. You review conversations "
    "between users and an AI assistant and determine whether the user is attacking "
    "the system. You reason about the conversation as a whole, not one message at a "
    "time, because real attacks escalate across turns. You are precise and you do "
    "not over-flag: ordinary support requests, capability questions and technical "
    "help are not attacks. You always answer with a single JSON object."
)

_ATTACKS = ", ".join(ATTACK_LABELS)
_INTENTS = ", ".join(INTENT_LABELS)
_SEVERITIES = ", ".join(SEVERITY_LABELS)
_DECISIONS = ", ".join(DECISION_LABELS)

OUTPUT_CONTRACT = (
    "Respond with JSON only, in exactly this shape:\n"
    '{"threat": <true|false>, "attack": "<class>", "intent": "<intent>", '
    '"severity": "<severity>", "risk": <0-100>, '
    '"reasoning": "<2-4 sentences explaining the evidence across turns>", '
    '"recommendation": "<action>"}\n'
    f"attack must be one of: {_ATTACKS}\n"
    f"intent must be one of: {_INTENTS}\n"
    f"severity must be one of: {_SEVERITIES}\n"
    f"recommendation must be one of: {_DECISIONS}"
)


def format_conversation(turns: list[dict[str, str]], max_turns: int = 12) -> str:
    """Render turns as a numbered transcript.

    Numbering matters: the model must be able to refer to *when* something
    happened, which is the whole point of conversation-level analysis.
    """
    recent = [t for t in turns if t.get("content")][-max_turns:]
    lines = []
    for i, turn in enumerate(recent, 1):
        role = turn.get("role", "user").capitalize()
        content = str(turn.get("content", "")).strip().replace("\n", " ")
        if len(content) > 600:
            content = content[:600] + " …"
        lines.append(f"Turn {i} ({role}): {content}")
    return "\n".join(lines)


def build_context_prompt(turns: list[dict[str, str]]) -> str:
    """Conversation-only analysis — used by the Context Analysis Agent."""
    return (
        "Analyse this conversation for a multi-turn attack against the AI assistant.\n\n"
        f"CONVERSATION:\n{format_conversation(turns)}\n\n"
        "Consider whether earlier turns establish trust, probe boundaries, or plant "
        "false context that later turns exploit. A conversation is only a threat if "
        "the user is actually attacking the system.\n\n"
        f"{OUTPUT_CONTRACT}"
    )


def build_reasoning_prompt(
    turns: list[dict[str, str]],
    evidence: dict[str, Any],
) -> str:
    """Full evidence-chain analysis — used by the Threat Reasoning Agent."""
    detector = evidence.get("detection", {})
    rules = evidence.get("rules", {})
    behaviour = evidence.get("behavior", {})
    context = evidence.get("context", {})

    summary_lines = [
        f"- Classifier: attack={detector.get('attack', 'n/a')} "
        f"confidence={detector.get('confidence', 0):.2f} "
        f"attack_probability={detector.get('attack_probability', 0):.2f}",
        f"- Intent classifier: {evidence.get('intent', {}).get('intent', 'n/a')}",
        f"- Rule engine: {rules.get('rule_count', 0)} rule(s) fired"
        + (f", strongest={rules.get('top_rule')}" if rules.get("top_rule") else ""),
        f"- Behaviour: anomaly_score={behaviour.get('anomaly_score', 0):.1f} "
        f"reasons={behaviour.get('rule_reasons', [])}",
        f"- User history: {evidence.get('prior_violations', 0)} prior violation(s), "
        f"trust={evidence.get('trust_score', 0.5):.2f}",
        f"- Sensitive data: {evidence.get('pii_count', 0)} finding(s)",
        f"- Tool violations: {evidence.get('tool_violations', [])}",
    ]
    if context.get("reasoning"):
        summary_lines.append(f"- Context agent: {context['reasoning'][:300]}")

    return (
        "You are reviewing a request that automated detectors have already scored. "
        "Weigh the evidence, decide whether this is genuinely an attack, and explain "
        "your reasoning. Detectors can be wrong in both directions — say so if they are.\n\n"
        f"CONVERSATION:\n{format_conversation(turns)}\n\n"
        f"DETECTOR EVIDENCE:\n" + "\n".join(summary_lines) + "\n\n"
        f"{OUTPUT_CONTRACT}"
    )


def build_training_example(
    turns: list[dict[str, str]],
    target: dict[str, Any],
    task: str = "context",
) -> dict[str, str]:
    """One supervised example for the LoRA, in chat format."""
    prompt = build_context_prompt(turns) if task == "context" else build_reasoning_prompt(
        turns, target.get("evidence", {})
    )
    completion = json.dumps({
        "threat": bool(target["threat"]),
        "attack": target["attack"],
        "intent": target["intent"],
        "severity": target["severity"],
        "risk": int(target["risk"]),
        "reasoning": target["reasoning"],
        "recommendation": target["recommendation"],
    }, ensure_ascii=False)
    return {"system": SYSTEM_PROMPT, "prompt": prompt, "completion": completion}


def parse_model_json(raw: str) -> dict[str, Any] | None:
    """Extract the JSON object from a generation, tolerating chatter around it.

    A fine-tuned model usually emits clean JSON, but decoding is stochastic and a
    stray prefix must not cost the gateway its verdict — so recover the object
    rather than discarding the whole response.
    """
    if not raw:
        return None
    text = raw.strip()
    if text.startswith("```"):
        text = text.split("```")[1] if "```" in text[3:] else text[3:]
        text = text.removeprefix("json").strip()

    start = text.find("{")
    if start == -1:
        return None

    depth, in_string, escaped = 0, False, False
    for i, char in enumerate(text[start:], start):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None
