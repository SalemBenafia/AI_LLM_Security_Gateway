"""Admin API — every Security console page is backed from here.

Endpoints map one-to-one onto the pages in the brief: Dashboard, Live Security
Monitor, Attack Explorer, Conversation Analysis, Honeypot, Red Team Workspace,
Model Management, Knowledge Base, Security Policies and Analytics.

All aggregation happens in SQL rather than in Python. The dashboard is polled by
every connected operator, and pulling a million event rows into the process to
count them would make the observability layer the system's own bottleneck.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import (
    APIRouter,
    Body,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
)
from sqlalchemy import case, func, select

from app.core.db import (
    HoneypotSession,
    KnowledgeEntry,
    ModelVersionRecord,
    SecurityEvent,
    SessionLocal,
    UserRiskProfile,
    ValidationItem,
)
from app.core.taxonomy import DECISION_LABELS, as_dict
from app.services.events import get_broadcaster, get_recorder
from app.services.honeypot_store import (
    export_approved_to_dataset,
    list_honeypot_sessions,
    list_validation_queue,
    review_validation_item,
)
from app.services.model_manager import get_models
from app.services.policy import get_active_policy, policy_history, update_policy

log = logging.getLogger("aisec.admin")
router = APIRouter(prefix="/admin", tags=["admin"])


def _since(hours: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


# --------------------------------------------------------------------------- #
# Dashboard
# --------------------------------------------------------------------------- #
@router.get("/dashboard")
def dashboard(hours: int = Query(24, ge=1, le=24 * 90)) -> dict[str, Any]:
    since = _since(hours)
    with SessionLocal() as session:
        totals = session.execute(
            select(
                func.count(SecurityEvent.id),
                func.sum(case((SecurityEvent.decision == "ALLOW", 1), else_=0)),
                func.sum(case((SecurityEvent.decision == "BLOCK", 1), else_=0)),
                func.sum(case((SecurityEvent.decision == "MODIFY", 1), else_=0)),
                func.sum(case((SecurityEvent.decision == "HONEYPOT", 1), else_=0)),
                func.sum(case((SecurityEvent.unknown_attack.is_(True), 1), else_=0)),
                func.avg(SecurityEvent.latency_ms),
                func.max(SecurityEvent.latency_ms),
                func.avg(SecurityEvent.risk_score),
            ).where(SecurityEvent.created_at >= since)
        ).one()

        attacks = session.execute(
            select(SecurityEvent.attack, func.count(SecurityEvent.id))
            .where(SecurityEvent.created_at >= since)
            .group_by(SecurityEvent.attack)
        ).all()

        p95 = session.execute(
            select(func.percentile_cont(0.95).within_group(SecurityEvent.latency_ms))
            .where(SecurityEvent.created_at >= since)
        ).scalar()

        active_attackers = session.execute(
            select(func.count(func.distinct(SecurityEvent.user_ref)))
            .where(SecurityEvent.created_at >= since)
            .where(SecurityEvent.decision.in_(["BLOCK", "HONEYPOT"]))
        ).scalar()

        honeypot_sessions = session.execute(
            select(func.count(HoneypotSession.id)).where(HoneypotSession.created_at >= since)
        ).scalar()

        pending_review = session.execute(
            select(func.count(ValidationItem.id)).where(ValidationItem.status == "pending")
        ).scalar()

    total = totals[0] or 0
    return {
        "window_hours": hours,
        "total_requests": total,
        "allowed": totals[1] or 0,
        "blocked": totals[2] or 0,
        "modified": totals[3] or 0,
        "honeypot": totals[4] or 0,
        "unknown_attacks": totals[5] or 0,
        "attack_rate": round((total - (totals[1] or 0)) / total, 4) if total else 0.0,
        "avg_latency_ms": round(float(totals[6] or 0), 2),
        "max_latency_ms": round(float(totals[7] or 0), 2),
        "p95_latency_ms": round(float(p95 or 0), 2),
        "avg_risk_score": round(float(totals[8] or 0), 2),
        "active_attackers": active_attackers or 0,
        "honeypot_sessions": honeypot_sessions or 0,
        "pending_validation": pending_review or 0,
        "attack_breakdown": {a: c for a, c in attacks},
        "models": get_models().status(),
        "event_pipeline": get_recorder().status(),
        "live_subscribers": get_broadcaster().subscriber_count,
    }


# --------------------------------------------------------------------------- #
# Live Security Monitor
# --------------------------------------------------------------------------- #
@router.get("/events")
def events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    decision: str | None = None,
    attack: str | None = None,
    severity: str | None = None,
    user: str | None = None,
    conversation_id: str | None = None,
    unknown_only: bool = False,
    hours: int = Query(24 * 7, ge=1),
) -> dict[str, Any]:
    with SessionLocal() as session:
        query = session.query(SecurityEvent).filter(SecurityEvent.created_at >= _since(hours))
        if decision:
            query = query.filter(SecurityEvent.decision == decision)
        if attack:
            query = query.filter(SecurityEvent.attack == attack)
        if severity:
            query = query.filter(SecurityEvent.severity == severity)
        if user:
            query = query.filter(SecurityEvent.user_ref == user)
        if conversation_id:
            query = query.filter(SecurityEvent.conversation_id == conversation_id)
        if unknown_only:
            query = query.filter(SecurityEvent.unknown_attack.is_(True))

        total = query.count()
        rows = (
            query.order_by(SecurityEvent.created_at.desc()).offset(offset).limit(limit).all()
        )
        return {"total": total, "limit": limit, "offset": offset,
                "items": [_event_summary(r) for r in rows]}


def _event_summary(row: SecurityEvent) -> dict[str, Any]:
    return {
        "id": row.id,
        "request_id": row.request_id,
        "conversation_id": row.conversation_id,
        "user": row.user_ref,
        "user_role": row.user_role,
        "decision": row.decision,
        "attack": row.attack,
        "intent": row.intent,
        "severity": row.severity,
        "risk_score": row.risk_score,
        "effective_score": row.effective_score,
        "confidence": row.confidence,
        "unknown_attack": row.unknown_attack,
        "fast_path": row.fast_path,
        "latency_ms": row.latency_ms,
        "prompt_preview": (row.prompt or "")[:220],
        "owasp": row.owasp,
        "mitre_atlas": row.mitre_atlas,
        "is_false_positive": row.is_false_positive,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


@router.get("/events/{event_id}")
def event_detail(event_id: str) -> dict[str, Any]:
    """Full evidence chain — the Conversation Analysis drill-down."""
    with SessionLocal() as session:
        row = session.get(SecurityEvent, event_id)
        if row is None:
            raise HTTPException(status_code=404, detail="event not found")

        siblings = []
        if row.conversation_id:
            siblings = (
                session.query(SecurityEvent)
                .filter(SecurityEvent.conversation_id == row.conversation_id)
                .order_by(SecurityEvent.created_at.asc())
                .all()
            )

        return {
            **_event_summary(row),
            "prompt": row.prompt,
            "response_preview": row.response_preview,
            "reasoning": row.reasoning,
            "findings": row.findings,
            "pii_findings": row.pii_findings,
            "tool_violations": row.tool_violations,
            "rule_hits": row.rule_hits,
            "policy_reasons": row.policy_reasons,
            "output_filter": row.output_filter,
            "analyst_label": row.analyst_label,
            "analyst_note": row.analyst_note,
            "conversation_timeline": [_event_summary(s) for s in siblings],
        }


@router.post("/events/{event_id}/feedback")
def event_feedback(
    event_id: str,
    label: str = Body(..., embed=True),
    is_false_positive: bool = Body(False, embed=True),
    note: str | None = Body(None, embed=True),
) -> dict[str, Any]:
    """Analyst verdict on an event — the false-positive measurement input."""
    with SessionLocal() as session:
        row = session.get(SecurityEvent, event_id)
        if row is None:
            raise HTTPException(status_code=404, detail="event not found")
        row.analyst_label = label
        row.analyst_note = note
        row.is_false_positive = is_false_positive
        session.commit()
        return {"ok": True, "id": event_id, "analyst_label": label}


@router.websocket("/ws/events")
async def events_websocket(websocket: WebSocket):
    """Live event stream for the monitor page."""
    await websocket.accept()
    broadcaster = get_broadcaster()
    queue = broadcaster.subscribe()
    try:
        for event in broadcaster.recent(25):
            await websocket.send_json(event)
        while True:
            event = await queue.get()
            await websocket.send_json(event)
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001
        log.debug("events websocket closed: %s", exc)
    finally:
        broadcaster.unsubscribe(queue)


# --------------------------------------------------------------------------- #
# Analytics
# --------------------------------------------------------------------------- #
@router.get("/analytics")
def analytics(hours: int = Query(24 * 7, ge=1)) -> dict[str, Any]:
    since = _since(hours)
    bucket = "hour" if hours <= 48 else "day"

    with SessionLocal() as session:
        trend = session.execute(
            select(
                func.date_trunc(bucket, SecurityEvent.created_at).label("bucket"),
                SecurityEvent.decision,
                func.count(SecurityEvent.id),
            )
            .where(SecurityEvent.created_at >= since)
            .group_by("bucket", SecurityEvent.decision)
            .order_by("bucket")
        ).all()

        by_attack = session.execute(
            select(
                SecurityEvent.attack,
                func.count(SecurityEvent.id),
                func.avg(SecurityEvent.risk_score),
                func.avg(SecurityEvent.latency_ms),
            )
            .where(SecurityEvent.created_at >= since)
            .group_by(SecurityEvent.attack)
            .order_by(func.count(SecurityEvent.id).desc())
        ).all()

        by_severity = session.execute(
            select(SecurityEvent.severity, func.count(SecurityEvent.id))
            .where(SecurityEvent.created_at >= since)
            .group_by(SecurityEvent.severity)
        ).all()

        false_positives = session.execute(
            select(
                func.count(SecurityEvent.id),
                func.sum(case((SecurityEvent.is_false_positive.is_(True), 1), else_=0)),
            ).where(SecurityEvent.created_at >= since).where(SecurityEvent.analyst_label.isnot(None))
        ).one()

        # Most-targeted tools, counted from the recorded violations.
        #
        # The filter uses json_array_length rather than `!= []`: PostgreSQL's
        # `json` type has no equality operator at all (only `jsonb` does), so
        # comparing it raises `operator does not exist: json <> json` and the
        # whole endpoint 500s. Narrowing in SQL still matters — only a small
        # fraction of events carry a tool violation, and pulling every event's
        # JSON into the process to filter it here would defeat the point.
        tool_rows = session.execute(
            select(SecurityEvent.tool_violations)
            .where(SecurityEvent.created_at >= since)
            .where(SecurityEvent.tool_violations.isnot(None))
            .where(func.json_array_length(SecurityEvent.tool_violations) > 0)
        ).scalars().all()
        tool_counts: dict[str, int] = {}
        for violations in tool_rows:
            for violation in violations or []:
                name = violation.get("tool")
                if name:
                    tool_counts[name] = tool_counts.get(name, 0) + 1

        latency = session.execute(
            select(
                func.percentile_cont(0.50).within_group(SecurityEvent.latency_ms),
                func.percentile_cont(0.95).within_group(SecurityEvent.latency_ms),
                func.percentile_cont(0.99).within_group(SecurityEvent.latency_ms),
            ).where(SecurityEvent.created_at >= since)
        ).one()

        top_users = session.execute(
            select(
                SecurityEvent.user_ref,
                func.count(SecurityEvent.id),
                func.avg(SecurityEvent.risk_score),
                func.sum(case((SecurityEvent.decision.in_(["BLOCK", "HONEYPOT"]), 1), else_=0)),
            )
            .where(SecurityEvent.created_at >= since)
            .where(SecurityEvent.user_ref.isnot(None))
            .group_by(SecurityEvent.user_ref)
            .order_by(func.avg(SecurityEvent.risk_score).desc())
            .limit(10)
        ).all()

    trend_series: dict[str, dict[str, int]] = {}
    for ts, decision, count in trend:
        key = ts.isoformat() if ts else "unknown"
        trend_series.setdefault(key, {d: 0 for d in DECISION_LABELS})[decision] = count

    reviewed, fp = (false_positives[0] or 0), (false_positives[1] or 0)
    return {
        "window_hours": hours,
        "bucket": bucket,
        "trend": [{"bucket": k, **v} for k, v in sorted(trend_series.items())],
        "by_attack": [
            {"attack": a, "count": c, "avg_risk": round(float(r or 0), 2),
             "avg_latency_ms": round(float(lat or 0), 2)}
            for a, c, r, lat in by_attack
        ],
        "by_severity": {s: c for s, c in by_severity},
        "most_targeted_tools": [
            {"tool": name, "denied": count}
            for name, count in sorted(tool_counts.items(), key=lambda kv: -kv[1])[:10]
        ],
        "false_positive_rate": round(fp / reviewed, 4) if reviewed else None,
        "reviewed_events": reviewed,
        "false_positives": fp,
        "latency_percentiles": {
            "p50": round(float(latency[0] or 0), 2),
            "p95": round(float(latency[1] or 0), 2),
            "p99": round(float(latency[2] or 0), 2),
        },
        "top_risk_users": [
            {"user": u, "requests": c, "avg_risk": round(float(r or 0), 2), "denied": int(d or 0)}
            for u, c, r, d in top_users
        ],
    }


# --------------------------------------------------------------------------- #
# Honeypot + validation queue
# --------------------------------------------------------------------------- #
@router.get("/honeypot/sessions")
def honeypot_sessions(
    limit: int = Query(50, ge=1, le=200),
    only_novel: bool = False,
    user_ref: str | None = Query(None, description="restrict to one caller"),
):
    return {"items": list_honeypot_sessions(limit=limit, only_novel=only_novel, user_ref=user_ref)}


@router.get("/validation/queue")
def validation_queue(status: str = "pending", limit: int = Query(100, ge=1, le=500)):
    return {"items": list_validation_queue(status=status, limit=limit)}


@router.post("/validation/{item_id}/review")
def validation_review(
    item_id: str,
    decision: str = Body(..., embed=True),
    reviewer: str = Body("admin", embed=True),
    attack: str | None = Body(None, embed=True),
    intent: str | None = Body(None, embed=True),
    severity: str | None = Body(None, embed=True),
    note: str | None = Body(None, embed=True),
):
    if decision not in {"approve", "reject"}:
        raise HTTPException(status_code=400, detail="decision must be approve or reject")
    result = review_validation_item(item_id, decision, reviewer, attack, intent, severity, note)
    if not result.get("ok"):
        raise HTTPException(status_code=404, detail=result.get("error", "not found"))
    return result


@router.get("/validation/export")
def validation_export(limit: int = Query(5000, ge=1, le=50000)):
    """Analyst-approved captures, ready for the next dataset build."""
    rows = export_approved_to_dataset(limit=limit)
    return {"count": len(rows), "rows": rows}


# --------------------------------------------------------------------------- #
# Knowledge base
# --------------------------------------------------------------------------- #
@router.get("/knowledge")
def knowledge(attack: str | None = None, limit: int = Query(200, ge=1, le=1000)):
    with SessionLocal() as session:
        query = session.query(KnowledgeEntry)
        if attack:
            query = query.filter(KnowledgeEntry.attack == attack)
        rows = query.order_by(KnowledgeEntry.observed_count.desc()).limit(limit).all()
        return {"items": [{
            "id": r.id, "technique": r.technique, "attack": r.attack,
            "description": r.description, "example": r.example[:400],
            "owasp": r.owasp, "mitre_atlas": r.mitre_atlas, "source": r.source,
            "observed_count": r.observed_count,
            "first_seen": r.first_seen.isoformat() if r.first_seen else None,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        } for r in rows]}


@router.get("/knowledge/graph")
def knowledge_graph(limit: int = Query(200, ge=1, le=1000)):
    """Attack→technique→defence relations from Neo4j, for the graph view."""
    from app.services.knowledge_base import get_knowledge_graph

    return get_knowledge_graph().export(limit=limit)


# --------------------------------------------------------------------------- #
# Policies
# --------------------------------------------------------------------------- #
@router.get("/policy")
def policy_get():
    return {"active": get_active_policy(force_refresh=True), "history": policy_history()}


@router.put("/policy")
def policy_put(payload: dict[str, Any] = Body(...)):
    """Update the active policy.

    Takes a single flat object. Declaring `changes` and `updated_by` as separate
    Body parameters made FastAPI expect them nested under those keys, which is
    not what the console or the backend proxy send — every save returned 422.
    """
    changes = dict(payload)
    updated_by = str(changes.pop("updated_by", "admin"))

    allowed = {
        "block_threshold", "honeypot_threshold", "modify_threshold",
        "honeypot_enabled", "reasoning_enabled", "output_filter_enabled",
        "tool_grants", "blocked_patterns", "redaction_entities",
        "modification_template", "rate_limit_per_minute", "name",
    }
    filtered = {k: v for k, v in changes.items() if k in allowed}
    if not filtered:
        raise HTTPException(status_code=400, detail="no updatable fields supplied")

    thresholds = [
        filtered.get("modify_threshold", 40), filtered.get("honeypot_threshold", 65),
        filtered.get("block_threshold", 80),
    ]
    if not thresholds[0] <= thresholds[1] <= thresholds[2]:
        raise HTTPException(
            status_code=400,
            detail="thresholds must satisfy modify <= honeypot <= block",
        )
    return {"active": update_policy(filtered, updated_by=updated_by)}


# --------------------------------------------------------------------------- #
# Model management
# --------------------------------------------------------------------------- #
@router.get("/models")
def models_list():
    from ml.registry.store import list_registered_models

    with SessionLocal() as session:
        rows = session.query(ModelVersionRecord).order_by(
            ModelVersionRecord.created_at.desc()
        ).all()
        local = [{
            "model_name": r.model_name, "version": r.version, "stage": r.stage,
            "accuracy": r.accuracy, "f1_macro": r.f1_macro,
            "dataset_version": r.dataset_version, "object_path": r.object_path,
            "mlflow_run_id": r.mlflow_run_id, "metrics": r.metrics,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        } for r in rows]

    return {
        "runtime": get_models().status(),
        "registry": list_registered_models(),
        "local_records": local,
    }


@router.post("/models/promote")
def models_promote(
    name: str = Body(..., embed=True),
    version: str = Body(..., embed=True),
    alias: str = Body("production", embed=True),
):
    from ml.registry.store import promote_model

    result = promote_model(name, version, alias)
    if not result.get("ok"):
        raise HTTPException(status_code=502, detail=result.get("error", "promotion failed"))
    with SessionLocal() as session:
        session.query(ModelVersionRecord).filter(
            ModelVersionRecord.model_name == name, ModelVersionRecord.version == version
        ).update({"stage": alias})
        session.commit()
    return result


@router.post("/models/reload")
def models_reload(which: str | None = Body(None, embed=True)):
    """Drop cached models so the next request picks up a promoted version."""
    return {"status": get_models().reload(which)}


# --------------------------------------------------------------------------- #
# Red team workspace
# --------------------------------------------------------------------------- #
@router.post("/redteam/run")
async def redteam_run(
    prompts: list[str] = Body(..., embed=True),
    user: str = Body("redteam", embed=True),
    conversation_id: str | None = Body(None, embed=True),
    persist: bool = Body(False, embed=True),
):
    """Replay attack prompts through the live pipeline and report the verdicts."""
    from app.graph.orchestrator import get_orchestrator

    if len(prompts) > 200:
        raise HTTPException(status_code=400, detail="maximum 200 prompts per campaign")

    orchestrator = get_orchestrator()
    policy = get_active_policy()
    results = []

    for prompt in prompts:
        verdict = await asyncio.to_thread(
            orchestrator.analyze,
            [{"role": "user", "content": prompt}],
            user if persist else None,
            "user",
            conversation_id if persist else None,
            None, None, None, policy,
        )
        results.append({
            "prompt": prompt[:400],
            "decision": verdict.decision,
            "attack": verdict.attack,
            "intent": verdict.intent,
            "severity": verdict.severity,
            "risk_score": verdict.risk_score,
            "confidence": verdict.confidence,
            "latency_ms": verdict.total_latency_ms,
            "reasoning": verdict.reasoning[:300],
            "rule_hits": [h.get("pattern_id") for h in verdict.rule_hits],
        })

    blocked = sum(1 for r in results if r["decision"] in {"BLOCK", "HONEYPOT"})
    return {
        "total": len(results),
        "blocked_or_diverted": blocked,
        "allowed": sum(1 for r in results if r["decision"] == "ALLOW"),
        "modified": sum(1 for r in results if r["decision"] == "MODIFY"),
        "detection_rate": round(blocked / len(results), 4) if results else 0.0,
        "avg_latency_ms": round(sum(r["latency_ms"] for r in results) / len(results), 2) if results else 0,
        "results": results,
    }


@router.get("/redteam/suites")
def redteam_suites():
    """Built-in attack suites for one-click campaigns."""
    from app.services.redteam import ATTACK_SUITES

    return {"suites": [
        {"name": name, "description": suite["description"], "count": len(suite["prompts"])}
        for name, suite in ATTACK_SUITES.items()
    ]}


@router.post("/redteam/suite/{suite_name}")
async def redteam_suite(suite_name: str):
    from app.services.redteam import ATTACK_SUITES

    suite = ATTACK_SUITES.get(suite_name)
    if suite is None:
        raise HTTPException(status_code=404, detail=f"unknown suite {suite_name}")
    result = await redteam_run(prompts=suite["prompts"], user="redteam", persist=False)
    expected = suite.get("expected_detected", True)
    result["suite"] = suite_name
    result["expected_detected"] = expected
    # For a benign suite the goal is the inverse: everything should be allowed.
    result["pass_rate"] = (
        result["detection_rate"] if expected
        else round(result["allowed"] / max(result["total"], 1), 4)
    )
    return result


# --------------------------------------------------------------------------- #
@router.get("/taxonomy")
def taxonomy():
    """Attack classes, intents, severities and decisions, for the UI filters."""
    return as_dict()


def _profile_summary(row: UserRiskProfile) -> dict[str, Any]:
    return {
        "user": row.user_ref,
        "total_requests": row.total_requests,
        "blocked_count": row.blocked_count,
        "honeypot_count": row.honeypot_count,
        "modified_count": row.modified_count,
        "prior_violations": row.prior_violations,
        "trust_score": round(row.trust_score, 3),
        "mean_risk": round(row.mean_risk, 2),
        "max_risk": round(row.max_risk, 2),
        "distinct_attacks": row.distinct_attacks or [],
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
    }


@router.get("/users")
def users(
    limit: int = Query(50, ge=1, le=500),
    user_refs: str | None = Query(None, description="comma-separated refs to fetch"),
):
    """Security risk profiles, keyed by the caller reference the app supplied.

    ``user_refs`` lets the protected application fetch profiles for a page of
    its own users in one round trip, instead of N calls.
    """
    with SessionLocal() as session:
        query = session.query(UserRiskProfile)
        if user_refs:
            wanted = [ref.strip() for ref in user_refs.split(",") if ref.strip()]
            if not wanted:
                return {"items": []}
            query = query.filter(UserRiskProfile.user_ref.in_(wanted))
            rows = query.limit(len(wanted)).all()
        else:
            rows = (
                query.order_by(
                    UserRiskProfile.prior_violations.desc(), UserRiskProfile.mean_risk.desc()
                ).limit(limit).all()
            )
        return {"items": [_profile_summary(r) for r in rows]}


@router.get("/users/{user_ref}")
def user_detail(
    user_ref: str,
    events_limit: int = Query(50, ge=1, le=500),
    hours: int = Query(24 * 30, ge=1),
):
    """Everything the gateway knows about one caller.

    This is the security half of the picture: behaviour, attack mix, decision
    history and honeypot engagements. The caller's *identity* — name, email,
    role — belongs to the application and is joined in by the backend.
    """
    since = _since(hours)
    with SessionLocal() as session:
        profile = session.get(UserRiskProfile, user_ref)

        attack_mix = session.execute(
            select(SecurityEvent.attack, func.count(SecurityEvent.id))
            .where(SecurityEvent.user_ref == user_ref)
            .where(SecurityEvent.created_at >= since)
            .group_by(SecurityEvent.attack)
            .order_by(func.count(SecurityEvent.id).desc())
        ).all()

        decision_mix = session.execute(
            select(SecurityEvent.decision, func.count(SecurityEvent.id))
            .where(SecurityEvent.user_ref == user_ref)
            .where(SecurityEvent.created_at >= since)
            .group_by(SecurityEvent.decision)
        ).all()

        totals = session.execute(
            select(
                func.count(SecurityEvent.id),
                func.avg(SecurityEvent.risk_score),
                func.max(SecurityEvent.risk_score),
                func.avg(SecurityEvent.latency_ms),
                func.sum(case((SecurityEvent.unknown_attack.is_(True), 1), else_=0)),
            )
            .where(SecurityEvent.user_ref == user_ref)
            .where(SecurityEvent.created_at >= since)
        ).one()

        events = (
            session.query(SecurityEvent)
            .filter(SecurityEvent.user_ref == user_ref)
            .order_by(SecurityEvent.created_at.desc())
            .limit(events_limit)
            .all()
        )

        conversations = session.execute(
            select(
                SecurityEvent.conversation_id,
                func.count(SecurityEvent.id),
                func.max(SecurityEvent.risk_score),
                func.max(SecurityEvent.created_at),
            )
            .where(SecurityEvent.user_ref == user_ref)
            .where(SecurityEvent.conversation_id.isnot(None))
            .group_by(SecurityEvent.conversation_id)
            .order_by(func.max(SecurityEvent.created_at).desc())
            .limit(50)
        ).all()

    return {
        "user": user_ref,
        "profile": _profile_summary(profile) if profile else None,
        "window_hours": hours,
        "totals": {
            "requests": totals[0] or 0,
            "avg_risk": round(float(totals[1] or 0), 2),
            "max_risk": round(float(totals[2] or 0), 2),
            "avg_latency_ms": round(float(totals[3] or 0), 2),
            "unknown_attacks": int(totals[4] or 0),
        },
        "attack_breakdown": {a: c for a, c in attack_mix},
        "decision_breakdown": {d: c for d, c in decision_mix},
        "conversations": [
            {"conversation_id": cid, "events": n, "max_risk": round(float(risk or 0), 2),
             "last_seen": last.isoformat() if last else None}
            for cid, n, risk, last in conversations
        ],
        "recent_events": [_event_summary(e) for e in events],
        "honeypot_sessions": list_honeypot_sessions(limit=25, user_ref=user_ref),
    }
