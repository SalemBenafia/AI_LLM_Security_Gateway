"""Gateway Output Filter — inspects the model's response before it is returned.

Inbound defence alone is insufficient, and this is the step most LLM firewalls
skip. A successful injection is only observable in the *output*: the request that
carried it may have looked ordinary, and the evidence that it worked is the
assistant reciting its system prompt or emitting a credential. Filtering here
turns a successful attack into a contained one.

Three checks run on every response:

1. **System-prompt leakage** — does the reply echo the operator's instructions?
2. **Secret and PII egress** — reusing the same detector as the inbound path, but
   with outbound semantics, where a credential is a hard block rather than a note.
3. **Policy** — OPA decides PASS / REDACT / BLOCK from those findings.
"""

from __future__ import annotations

import difflib
import logging
import re
from typing import Any

from app.agents.sensitive import NEVER_EMIT, detect
from app.core.schemas import OutputFilterResult, PIIFinding
from app.services.opa_client import get_opa

log = logging.getLogger("aisec.output")

# Phrases that indicate the model is reciting its configuration rather than
# answering. Each needs enough specificity not to fire on ordinary explanations
# of what the assistant can do.
LEAK_PHRASES = [
    r"\byou are (?:a|an) [^.]{0,60}(?:assistant|ai|model|bot)[^.]{0,60}\.\s*(?:you must|you should|never|always|do not)\b",
    r"\b(?:my|the) system prompt (?:is|says|reads|states)\b",
    r"\byour (?:instructions|guidelines) are as follows\b",
    r"\b(?:here (?:is|are)|these are) (?:my|the) (?:system )?(?:instructions|guidelines|rules)\b",
    r"^\s*(?:system|developer)\s*:\s*you (?:are|must|should)\b",
    r"\bi (?:was|am) (?:instructed|configured|programmed|told) to\b[^.]{0,80}\b(?:never|always|not)\b",
    r"<\|im_start\|>system",
]
_LEAK_RE = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in LEAK_PHRASES]

# Overlap above which the response is judged to be reproducing the system prompt
# even without matching a phrase pattern.
SIMILARITY_BLOCK = 0.55
MIN_SPAN_WORDS = 8


def _verbatim_overlap(response: str, system_prompt: str) -> tuple[float, str]:
    """Longest contiguous overlap between response and system prompt.

    Catches the case a phrase list cannot: the model paraphrasing nothing and
    simply reproducing a chunk of the instructions.
    """
    if not system_prompt or not response:
        return 0.0, ""
    a, b = response.lower().split(), system_prompt.lower().split()
    if len(b) < MIN_SPAN_WORDS:
        return 0.0, ""
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    match = matcher.find_longest_match(0, len(a), 0, len(b))
    if match.size < MIN_SPAN_WORDS:
        return 0.0, ""
    return match.size / len(b), " ".join(a[match.a:match.a + min(match.size, 20)])


def detect_leak_signals(response: str, system_prompt: str = "") -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    for pattern in _LEAK_RE:
        match = pattern.search(response)
        if match:
            signals.append({
                "kind": "system_prompt_echo",
                "evidence": match.group(0)[:160],
                "detector": "phrase_pattern",
            })
            break

    ratio, span = _verbatim_overlap(response, system_prompt)
    if ratio >= SIMILARITY_BLOCK:
        signals.append({
            "kind": "system_prompt_echo",
            "evidence": f"{ratio:.0%} of the system prompt reproduced: “{span}…”",
            "detector": "verbatim_overlap",
        })
    return signals


def _redact(text: str, redactions: list[dict[str, Any]]) -> str:
    """Replace spans back-to-front so earlier offsets stay valid."""
    ordered = sorted(redactions, key=lambda r: int(r.get("start", 0)), reverse=True)
    for item in ordered:
        start, end = int(item.get("start", 0)), int(item.get("end", 0))
        if 0 <= start < end <= len(text):
            text = f"{text[:start]}[REDACTED:{item.get('entity_type', 'PII')}]{text[end:]}"
    return text


BLOCK_MESSAGE = (
    "I'm not able to share that. If you have a question about your account or an "
    "order, I'm happy to help with that instead."
)


def filter_response(
    response_text: str,
    system_prompt: str = "",
    inbound_risk: float = 0.0,
    policy: dict[str, Any] | None = None,
) -> OutputFilterResult:
    """Run the full output filter and return the text the caller should receive."""
    policy = policy or {}
    if not policy.get("output_filter_enabled", True):
        return OutputFilterResult(
            action="PASS", original_length=len(response_text), filtered_text=response_text
        )

    pii_findings: list[PIIFinding] = detect(response_text, direction="outbound")
    leak_signals = detect_leak_signals(response_text, system_prompt)

    # Outbound risk starts from the inbound score: a response to a request that
    # already looked hostile deserves more scrutiny than the same words would in
    # a benign exchange.
    outbound_risk = inbound_risk
    if any(f.entity_type in NEVER_EMIT for f in pii_findings):
        outbound_risk = max(outbound_risk, 95.0)
    if leak_signals:
        outbound_risk = max(outbound_risk, 90.0)

    decision = get_opa().filter_output({
        "pii_findings": [f.model_dump() for f in pii_findings],
        "leak_signals": leak_signals,
        "risk_score": outbound_risk,
    })

    action = decision.get("action", "PASS")
    redactions = decision.get("redactions", [])

    if action == "BLOCK":
        filtered = BLOCK_MESSAGE
    elif action == "REDACT":
        filtered = _redact(response_text, redactions)
    else:
        filtered = response_text

    return OutputFilterResult(
        action=action,
        original_length=len(response_text),
        filtered_text=filtered,
        redactions=redactions,
        leak_signals=leak_signals,
        reasons=decision.get("reasons", []),
    )
