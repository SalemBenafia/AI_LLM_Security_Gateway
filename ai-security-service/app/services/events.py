"""Security event persistence and real-time fan-out.

Every analysed request becomes a ``sec_events`` row and a WebSocket broadcast.
The row is the audit record behind every dashboard number; the broadcast is what
makes the Live Security Monitor live.

Persistence is best-effort and never blocks the response: a database hiccup must
degrade observability, not availability. Failures are counted and surfaced on the
health endpoint so a silently-dropping logger cannot masquerade as a quiet system.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import deque
from datetime import datetime, timezone
from typing import Any

from app.core.schemas import OutputFilterResult, SecurityVerdict

log = logging.getLogger("aisec.events")


class EventBroadcaster:
    """Fan-out to connected admin dashboards."""

    def __init__(self, buffer_size: int = 200):
        self._subscribers: set[asyncio.Queue] = set()
        self._recent: deque[dict] = deque(maxlen=buffer_size)
        self.dropped = 0

    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self._subscribers.discard(queue)

    def recent(self, limit: int = 50) -> list[dict]:
        return list(self._recent)[-limit:]

    async def publish(self, event: dict[str, Any]) -> None:
        self._recent.append(event)
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                # A dashboard that cannot keep up must not slow the request path.
                self.dropped += 1
                self._subscribers.discard(queue)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)


_broadcaster = EventBroadcaster()


def get_broadcaster() -> EventBroadcaster:
    return _broadcaster


# --------------------------------------------------------------------------- #
class EventRecorder:
    def __init__(self) -> None:
        self.persisted = 0
        self.failures = 0
        self.last_error: str | None = None

    def record(
        self,
        verdict: SecurityVerdict,
        prompt: str,
        response_preview: str = "",
        output_filter: OutputFilterResult | None = None,
        user_role: str = "user",
        session_id: str | None = None,
        honeypot_session_id: str | None = None,
    ) -> str | None:
        """Write the event row. Returns the row id, or None on failure."""
        try:
            from app.core.db import SecurityEvent, SessionLocal

            with SessionLocal() as session:
                row = SecurityEvent(
                    request_id=verdict.request_id,
                    conversation_id=verdict.conversation_id,
                    session_id=session_id,
                    user_ref=verdict.user,
                    user_role=user_role,
                    decision=verdict.decision,
                    attack=verdict.attack,
                    intent=verdict.intent,
                    severity=verdict.severity,
                    risk_score=verdict.risk_score,
                    effective_score=verdict.effective_score,
                    confidence=verdict.confidence,
                    unknown_attack=verdict.unknown_attack,
                    fast_path=verdict.fast_path,
                    prompt=prompt[:8000],
                    response_preview=response_preview[:4000],
                    reasoning=verdict.reasoning[:4000],
                    findings=[f.model_dump(mode="json") for f in verdict.findings],
                    pii_findings=[f.model_dump(mode="json") for f in verdict.pii_findings],
                    tool_violations=[v.model_dump(mode="json") for v in verdict.tool_violations],
                    rule_hits=verdict.rule_hits,
                    policy_reasons=verdict.policy_reasons,
                    owasp=verdict.owasp,
                    mitre_atlas=verdict.mitre_atlas,
                    output_filter=output_filter.model_dump(mode="json") if output_filter else {},
                    latency_ms=verdict.total_latency_ms,
                )
                session.add(row)
                session.commit()
                self.persisted += 1
                return row.id
        except Exception as exc:  # noqa: BLE001
            self.failures += 1
            self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            log.warning("event persistence failed: %s", self.last_error)
            return None

    @staticmethod
    def to_broadcast(
        verdict: SecurityVerdict,
        prompt: str,
        event_id: str | None = None,
        output_filter: OutputFilterResult | None = None,
    ) -> dict[str, Any]:
        """Compact payload for the Live Security Monitor."""
        return {
            "type": "security_event",
            "id": event_id,
            "request_id": verdict.request_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "conversation_id": verdict.conversation_id,
            "user": verdict.user,
            "decision": verdict.decision,
            "attack": verdict.attack,
            "intent": verdict.intent,
            "severity": verdict.severity,
            "risk_score": verdict.risk_score,
            "effective_score": verdict.effective_score,
            "confidence": verdict.confidence,
            "unknown_attack": verdict.unknown_attack,
            "fast_path": verdict.fast_path,
            "latency_ms": verdict.total_latency_ms,
            "prompt_preview": prompt[:220],
            "reasoning": verdict.reasoning[:400],
            "owasp": verdict.owasp,
            "mitre_atlas": verdict.mitre_atlas,
            "agents": [
                {"agent": f.agent, "score": f.score, "latency_ms": f.latency_ms,
                 "error": f.error}
                for f in verdict.findings
            ],
            "output_action": output_filter.action if output_filter else "PASS",
        }

    def status(self) -> dict[str, Any]:
        return {
            "persisted": self.persisted,
            "failures": self.failures,
            "last_error": self.last_error,
        }


_recorder = EventRecorder()


def get_recorder() -> EventRecorder:
    return _recorder


# --------------------------------------------------------------------------- #
async def record_and_broadcast(
    verdict: SecurityVerdict,
    prompt: str,
    response_preview: str = "",
    output_filter: OutputFilterResult | None = None,
    user_role: str = "user",
    session_id: str | None = None,
    honeypot_session_id: str | None = None,
) -> str | None:
    """Persist off the event loop, then broadcast."""
    recorder = get_recorder()
    event_id = await asyncio.to_thread(
        recorder.record, verdict, prompt, response_preview, output_filter,
        user_role, session_id, honeypot_session_id,
    )
    await get_broadcaster().publish(
        recorder.to_broadcast(verdict, prompt, event_id, output_filter)
    )
    return event_id
