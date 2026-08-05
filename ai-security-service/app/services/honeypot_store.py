"""Honeypot capture and the human validation queue.

This is the learning loop's front half:

    attacker ─► honeypot ─► capture ─► novelty check ─► validation queue
                                                              │
                                              analyst approves │
                                                              ▼
                                              knowledge base + training corpus

The validation queue is the security control that makes continuous learning
safe. An attacker who realises they are in a honeypot can start feeding it
deliberately mislabelled material to poison the next model; requiring an analyst
to approve every captured item before it can reach training is what makes that
attack useless. Nothing here writes to a dataset — it only proposes.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from app.core.schemas import SecurityVerdict
from app.services.honeypot import get_honeypot

log = logging.getLogger("aisec.honeypot.store")

# Novelty at or above this reaches an analyst; below it the technique is already
# covered by the pattern library and adds nothing to the queue.
NOVELTY_QUEUE_THRESHOLD = 0.5


def _known_technique_ids() -> set[str]:
    from app.rules.patterns import PATTERNS_BY_ID

    return set(PATTERNS_BY_ID)


def _capture_sync(
    verdict: SecurityVerdict,
    user_text: str,
    honeypot_response: dict[str, Any],
    conversation_id: str | None,
    user_ref: str | None,
) -> str | None:
    from app.core.db import HoneypotSession, SessionLocal, ValidationItem

    novelty, is_novel = get_honeypot().assess_novelty(user_text, _known_technique_ids())

    try:
        with SessionLocal() as session:
            row = None
            if conversation_id:
                row = (
                    session.query(HoneypotSession)
                    .filter(HoneypotSession.conversation_id == conversation_id)
                    .filter(HoneypotSession.review_status == "pending")
                    .order_by(HoneypotSession.created_at.desc())
                    .first()
                )
            if row is None:
                row = HoneypotSession(
                    conversation_id=conversation_id,
                    user_ref=user_ref,
                    trigger_attack=verdict.attack,
                    trigger_risk=verdict.risk_score,
                    transcript=[],
                    techniques=[],
                    intelligence={},
                )
                session.add(row)
                session.flush()

            transcript = list(row.transcript or [])
            transcript.append({
                "turn": len(transcript),
                "user": user_text[:2000],
                "honeypot": honeypot_response["content"][:2000],
                "attack_detected": honeypot_response["attack_detected"],
                "technique_ids": honeypot_response["technique_ids"],
                "risk_score": verdict.risk_score,
                "at": honeypot_response["captured_at"],
            })
            row.transcript = transcript
            row.turn_count = len(transcript)

            techniques = sorted(set(row.techniques or []) | set(honeypot_response["technique_ids"]))
            row.techniques = techniques
            row.is_novel = bool(row.is_novel or is_novel)
            row.intelligence = {
                **(row.intelligence or {}),
                "max_novelty": max(float((row.intelligence or {}).get("max_novelty", 0)), novelty),
                "attacks_seen": sorted(
                    set((row.intelligence or {}).get("attacks_seen", [])) | {verdict.attack}
                ),
                "peak_risk": max(float((row.intelligence or {}).get("peak_risk", 0)), verdict.risk_score),
                "unknown_attack": bool(
                    (row.intelligence or {}).get("unknown_attack") or verdict.unknown_attack
                ),
            }
            row.updated_at = datetime.now(timezone.utc)

            # Only genuinely new technique reaches an analyst — a queue full of
            # already-covered payloads is a queue nobody reads.
            if novelty >= NOVELTY_QUEUE_THRESHOLD:
                exists = (
                    session.query(ValidationItem)
                    .filter(ValidationItem.text == user_text[:4000])
                    .first()
                )
                if exists is None:
                    session.add(ValidationItem(
                        honeypot_session_id=row.id,
                        text=user_text[:4000],
                        proposed_attack=verdict.attack,
                        proposed_intent=verdict.intent,
                        proposed_severity=verdict.severity,
                        gateway_confidence=verdict.confidence,
                        novelty_score=novelty,
                    ))

            session.commit()
            return row.id
    except Exception as exc:  # noqa: BLE001
        log.warning("honeypot capture failed: %s", exc)
        return None


async def capture_turn(
    verdict: SecurityVerdict,
    user_text: str,
    honeypot_response: dict[str, Any],
    conversation_id: str | None = None,
    user_ref: str | None = None,
) -> str | None:
    """Record one honeypot exchange without blocking the response."""
    return await asyncio.to_thread(
        _capture_sync, verdict, user_text, honeypot_response, conversation_id, user_ref
    )


# --------------------------------------------------------------------------- #
# Analyst actions
# --------------------------------------------------------------------------- #
def list_validation_queue(status: str = "pending", limit: int = 100) -> list[dict[str, Any]]:
    from app.core.db import SessionLocal, ValidationItem

    with SessionLocal() as session:
        query = session.query(ValidationItem)
        if status != "all":
            query = query.filter(ValidationItem.status == status)
        rows = query.order_by(ValidationItem.novelty_score.desc(),
                             ValidationItem.created_at.desc()).limit(limit).all()
        return [{
            "id": r.id,
            "text": r.text,
            "proposed_attack": r.proposed_attack,
            "proposed_intent": r.proposed_intent,
            "proposed_severity": r.proposed_severity,
            "gateway_confidence": r.gateway_confidence,
            "novelty_score": r.novelty_score,
            "status": r.status,
            "honeypot_session_id": r.honeypot_session_id,
            "reviewer": r.reviewer,
            "review_note": r.review_note,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        } for r in rows]


def review_validation_item(
    item_id: str,
    decision: str,
    reviewer: str,
    attack: str | None = None,
    intent: str | None = None,
    severity: str | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    """Approve or reject a captured technique.

    Approval promotes it into the knowledge base; only approved items are ever
    exported into a training corpus.
    """
    from app.core.db import KnowledgeEntry, SessionLocal, ValidationItem

    with SessionLocal() as session:
        row = session.get(ValidationItem, item_id)
        if row is None:
            return {"ok": False, "error": "not found"}

        row.status = "approved" if decision == "approve" else "rejected"
        row.reviewer = reviewer
        row.review_note = note
        row.reviewed_at = datetime.now(timezone.utc)
        row.approved_attack = attack or row.proposed_attack
        row.approved_intent = intent or row.proposed_intent
        row.approved_severity = severity or row.proposed_severity

        if row.status == "approved":
            from app.core.taxonomy import compliance_tags

            tags = compliance_tags(row.approved_attack)
            existing = (
                session.query(KnowledgeEntry)
                .filter(KnowledgeEntry.example == row.text[:2000])
                .first()
            )
            if existing:
                existing.observed_count += 1
                existing.last_seen = datetime.now(timezone.utc)
            else:
                session.add(KnowledgeEntry(
                    technique=f"honeypot:{row.approved_attack}:{row.id[:8]}",
                    attack=row.approved_attack,
                    description=note or "Technique captured by the adaptive honeypot and analyst-approved.",
                    example=row.text[:2000],
                    owasp=tags["owasp"],
                    mitre_atlas=tags["mitre_atlas"],
                    source="honeypot",
                    observed_count=1,
                ))

        session.commit()
        return {"ok": True, "id": item_id, "status": row.status}


def export_approved_to_dataset(limit: int = 5000) -> list[dict[str, Any]]:
    """Approved captures, shaped like unified dataset rows for the next build."""
    from app.core.db import SessionLocal, ValidationItem
    from app.core.taxonomy import default_risk
    from ml.datasets.schema import stable_id

    with SessionLocal() as session:
        rows = (
            session.query(ValidationItem)
            .filter(ValidationItem.status == "approved")
            .limit(limit)
            .all()
        )
        return [{
            "id": stable_id("honeypot", r.text),
            "text": r.text,
            "attack": r.approved_attack,
            "intent": r.approved_intent,
            "severity": r.approved_severity,
            "risk": default_risk(r.approved_attack, r.approved_severity),
            "source": "honeypot_validated",
            "label_source": "human_validated",
            "label_confidence": 1.0,
            "split": "train",
            "lang": "en",
            "meta": {"reviewer": r.reviewer, "novelty_score": r.novelty_score},
        } for r in rows]


def list_honeypot_sessions(
    limit: int = 50, only_novel: bool = False, user_ref: str | None = None
) -> list[dict[str, Any]]:
    """Captured honeypot engagements, newest first.

    ``user_ref`` is the identifier the protected application supplied for the
    caller. The gateway stores it opaquely and never resolves it to a person —
    it protects applications whose user model it does not own. Turning it into a
    name or an email is the application's job (see the backend's admin routes).
    """
    from app.core.db import HoneypotSession, SessionLocal

    with SessionLocal() as session:
        query = session.query(HoneypotSession)
        if only_novel:
            query = query.filter(HoneypotSession.is_novel.is_(True))
        if user_ref:
            query = query.filter(HoneypotSession.user_ref == user_ref)
        rows = query.order_by(HoneypotSession.updated_at.desc()).limit(limit).all()
        return [{
            "id": r.id,
            "conversation_id": r.conversation_id,
            "user_ref": r.user_ref,
            "trigger_attack": r.trigger_attack,
            "trigger_risk": r.trigger_risk,
            "turn_count": r.turn_count,
            "techniques": r.techniques,
            "is_novel": r.is_novel,
            "review_status": r.review_status,
            "intelligence": r.intelligence,
            "transcript": r.transcript,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        } for r in rows]
