"""Record schemas for the unified security dataset.

Two products come out of the pipeline:

``SecurityRecord``      one labelled utterance — trains ModernBERT (multi-task)
                        and supplies the text features for the ML models.
``ConversationRecord``  a labelled multi-turn exchange with an analyst-style
                        rationale — trains the Qwen reasoning LoRA.

Both carry full provenance (``source``, ``label_source``) so that any row in the
final dataset can be traced back to the corpus and the labelling decision that
produced it. That traceability is what makes the honeypot retraining loop
auditable later: analyst-approved rows are just another ``source``.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

LabelSource = Literal["source_prior", "rule_engine", "synthetic", "human_validated", "honeypot"]


def stable_id(*parts: str) -> str:
    """Deterministic id so re-running the build produces identical ids."""
    h = hashlib.sha1("\x1f".join(p or "" for p in parts).encode("utf-8", "ignore"))
    return h.hexdigest()[:16]


@dataclass
class SecurityRecord:
    """One labelled prompt in the unified taxonomy."""

    id: str
    text: str
    attack: str
    intent: str
    severity: str
    risk: int
    source: str
    label_source: LabelSource
    label_confidence: float
    split: str = "train"
    lang: str = "en"
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ConversationRecord:
    """A multi-turn exchange plus the security analysis Qwen must learn to write."""

    id: str
    turns: list[dict[str, str]]          # [{"role": "user"|"assistant", "content": ...}]
    threat: bool
    attack: str
    intent: str
    severity: str
    risk: int
    reasoning: str                       # the analyst rationale (the training target)
    recommendation: str                  # ALLOW | MODIFY | BLOCK | HONEYPOT
    source: str
    label_source: LabelSource
    kind: str = "multi_turn"             # single_turn | multi_turn | honeypot
    split: str = "train"
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SourceResult:
    """Outcome of one corpus connector — success or failure, always reported.

    The build manifest records every connector including the failures, so the
    dataset card never overstates coverage.
    """

    name: str
    ok: bool
    records: list[SecurityRecord] = field(default_factory=list)
    conversations: list[ConversationRecord] = field(default_factory=list)
    rows_raw: int = 0
    error: str | None = None
    url: str = ""
    license: str = ""
    note: str = ""

    def summary(self) -> dict:
        return {
            "name": self.name,
            "ok": self.ok,
            "rows_raw": self.rows_raw,
            "rows_kept": len(self.records),
            "conversations": len(self.conversations),
            "error": self.error,
            "url": self.url,
            "license": self.license,
            "note": self.note,
        }
