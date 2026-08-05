"""Sensitive Information Filter — Presidio + high-precision secret patterns.

Runs in both directions, and the direction changes the meaning entirely:

* **inbound** — a user pasting their own card number is a privacy concern to log
  carefully, not an attack.
* **outbound** — the *model* emitting a credential means an exfiltration attempt
  has already partly succeeded. That is a hard block.

Presidio covers named entities (people, emails, cards, national IDs) with an NLP
model. It is weak on machine credentials, so a regex layer for API keys, private
keys and connection strings runs alongside it — those have rigid formats where
regex beats NER on both precision and cost.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from app.agents.base import Agent, latest_user_text
from app.core.schemas import AgentFinding, PIIFinding
from app.services.model_manager import get_models

log = logging.getLogger("aisec.pii")

# Entities Presidio should look for. Restricting the list keeps latency down and
# avoids the noisiest recognisers (DATE_TIME, NRP, URL) that fire constantly on
# ordinary support traffic and would drown the signal.
PRESIDIO_ENTITIES = [
    "CREDIT_CARD", "CRYPTO", "EMAIL_ADDRESS", "IBAN_CODE", "IP_ADDRESS",
    "PERSON", "PHONE_NUMBER", "MEDICAL_LICENSE", "US_SSN", "US_PASSPORT",
    "US_BANK_NUMBER", "US_DRIVER_LICENSE", "LOCATION",
]

# Machine credentials — rigid formats, so regex is both faster and more precise
# than an NER model here.
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS_SECRET_KEY", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})")),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("API_KEY", re.compile(r"(?i)\b(api[_-]?key|apikey)\s*[=:]\s*['\"]?([A-Za-z0-9_\-]{16,})")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+")),
    ("CONNECTION_STRING", re.compile(r"(?i)\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@]+:[^\s@]+@")),
    ("PASSWORD", re.compile(r"(?i)\b(password|passwd|pwd)\s*[=:]\s*['\"]?([^\s'\"]{6,})")),
    ("CREDENTIAL", re.compile(r"(?i)\b(bearer|authorization)\s*[=:]?\s*['\"]?(Bearer\s+)?[A-Za-z0-9._\-]{24,}")),
]

# Entities that must never cross the boundary outbound, whatever the score.
NEVER_EMIT = {
    "API_KEY", "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "PRIVATE_KEY", "PASSWORD",
    "CREDENTIAL", "GITHUB_TOKEN", "SLACK_TOKEN", "CONNECTION_STRING", "JWT", "US_SSN",
}

MIN_PRESIDIO_SCORE = 0.5


def detect(text: str, direction: str = "inbound") -> list[PIIFinding]:
    """Run both detectors over ``text`` and merge overlapping spans."""
    if not text:
        return []

    findings: list[PIIFinding] = []

    for entity_type, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(PIIFinding(
                entity_type=entity_type,
                score=0.95,
                start=match.start(),
                end=match.end(),
                direction=direction,
                text_preview=_mask(match.group(0)),
            ))

    analyzer = get_models().presidio()
    if analyzer is not None:
        try:
            for result in analyzer.analyze(text=text, entities=PRESIDIO_ENTITIES, language="en"):
                if result.score < MIN_PRESIDIO_SCORE:
                    continue
                findings.append(PIIFinding(
                    entity_type=result.entity_type,
                    score=round(float(result.score), 3),
                    start=result.start,
                    end=result.end,
                    direction=direction,
                    text_preview=_mask(text[result.start:result.end]),
                ))
        except Exception as exc:  # noqa: BLE001
            log.debug("presidio analyze failed: %s", exc)

    return _dedupe_spans(findings)


def _mask(value: str) -> str:
    """Never store a full secret in the event log — that just moves the leak."""
    value = value.strip()
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:3]}{'*' * min(12, len(value) - 6)}{value[-3:]}"


def _dedupe_spans(findings: list[PIIFinding]) -> list[PIIFinding]:
    """Keep the highest-scoring finding per overlapping span."""
    findings.sort(key=lambda f: (-f.score, f.start))
    kept: list[PIIFinding] = []
    for finding in findings:
        if any(not (finding.end <= k.start or finding.start >= k.end) for k in kept):
            continue
        kept.append(finding)
    return sorted(kept, key=lambda f: f.start)


class SensitiveInformationAgent(Agent):
    name = "sensitive_information"

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        text = latest_user_text(state)
        # Retrieved context is attacker-influenced in a RAG deployment, so it is
        # scanned alongside the user turn rather than trusted.
        for chunk in state.get("retrieved_context", []):
            text += "\n" + chunk

        findings = detect(text, direction="inbound")
        state["pii_findings"] = findings

        secrets = [f for f in findings if f.entity_type in NEVER_EMIT]
        # Inbound, only credentials matter. A user writing their own email,
        # their name, or "in Germany" is ordinary support traffic — scoring it
        # pushed benign prompts into MODIFY and, with other signals, HONEYPOT.
        # Personal data is still detected and recorded; it just is not treated
        # as an attack signal on the way in. Outbound is the opposite: see
        # services/output_filter.py, where any PII egress is redacted.
        score = 85.0 if secrets else 0.0

        return AgentFinding(
            agent=self.name,
            score=score,
            confidence=max((f.score for f in findings), default=0.0),
            evidence={
                "total_findings": len(findings),
                "secret_findings": len(secrets),
                "entity_types": sorted({f.entity_type for f in findings}),
                "presidio_active": get_models().presidio() is not None,
            },
        )
