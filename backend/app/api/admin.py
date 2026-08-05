"""Admin routes — an authenticated proxy onto the gateway's admin API.

The gateway is bound to loopback and never exposed. The frontend authenticates
against the backend with its session cookie, and the backend forwards to the
gateway using the service key. That way the browser never holds a credential that
would let it talk to the security service directly, and admin access is enforced
by a single dependency.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Body, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import ACCESS_COOKIE, decode_token, require_admin
from app.db.models import Conversation, Message, SessionLocal, User, get_db
from app.services.gateway_client import get_gateway

log = logging.getLogger("backend.admin")
router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])

# WebSockets get their own router: a router-level HTTP dependency that raises
# HTTPException cannot reject a WebSocket handshake cleanly, so this one
# authenticates inside the handler and closes with a policy-violation code.
ws_router = APIRouter(prefix="/admin", tags=["admin"])


async def _proxy_get(path: str, params: dict | None = None):
    try:
        return await get_gateway().admin_get(path, params)
    except Exception as exc:  # noqa: BLE001
        log.error("gateway admin GET %s failed: %s", path, exc)
        raise HTTPException(502, f"security gateway unavailable: {exc}") from exc


# --------------------------------------------------------------------------- #
@router.get("/dashboard")
async def dashboard(hours: int = Query(24, ge=1)):
    gateway_stats, app_stats = await asyncio.gather(
        _proxy_get("dashboard", {"hours": hours}),
        asyncio.to_thread(_app_stats),
    )
    return {**gateway_stats, "application": app_stats}


def _app_stats() -> dict:
    with SessionLocal() as session:
        return {
            "users": session.query(func.count(User.id)).scalar() or 0,
            "conversations": session.query(func.count(Conversation.id)).scalar() or 0,
            "messages": session.query(func.count(Message.id)).scalar() or 0,
        }


@router.get("/events")
async def events(
    limit: int = 50, offset: int = 0, decision: str | None = None,
    attack: str | None = None, severity: str | None = None,
    conversation_id: str | None = None, unknown_only: bool = False, hours: int = 168,
):
    return await _proxy_get("events", {
        "limit": limit, "offset": offset, "decision": decision, "attack": attack,
        "severity": severity, "conversation_id": conversation_id,
        "unknown_only": unknown_only, "hours": hours,
    })


@router.get("/events/{event_id}")
async def event_detail(event_id: str):
    return await _proxy_get(f"events/{event_id}")


@router.post("/events/{event_id}/feedback")
async def event_feedback(event_id: str, payload: dict = Body(...)):
    return await get_gateway().admin_post(f"events/{event_id}/feedback", payload)


@router.get("/analytics")
async def analytics(hours: int = Query(168, ge=1)):
    return await _proxy_get("analytics", {"hours": hours})


@router.get("/taxonomy")
async def taxonomy():
    return await _proxy_get("taxonomy")


@router.get("/users")
async def risk_users(limit: int = 50):
    return await _proxy_get("users", {"limit": limit})


# --------------------------------------------------------------------------- #
@router.get("/honeypot/sessions")
async def honeypot_sessions(limit: int = 50, only_novel: bool = False):
    return await _proxy_get("honeypot/sessions", {"limit": limit, "only_novel": only_novel})


@router.get("/validation/queue")
async def validation_queue(status: str = "pending", limit: int = 100):
    return await _proxy_get("validation/queue", {"status": status, "limit": limit})


@router.post("/validation/{item_id}/review")
async def validation_review(item_id: str, payload: dict = Body(...)):
    return await get_gateway().admin_post(f"validation/{item_id}/review", payload)


@router.get("/validation/export")
async def validation_export(limit: int = 5000):
    return await _proxy_get("validation/export", {"limit": limit})


# --------------------------------------------------------------------------- #
@router.get("/knowledge")
async def knowledge(attack: str | None = None, limit: int = 200):
    return await _proxy_get("knowledge", {"attack": attack, "limit": limit})


@router.get("/knowledge/graph")
async def knowledge_graph(limit: int = 200):
    return await _proxy_get("knowledge/graph", {"limit": limit})


# --------------------------------------------------------------------------- #
@router.get("/policy")
async def policy_get():
    return await _proxy_get("policy")


@router.put("/policy")
async def policy_put(payload: dict = Body(...)):
    return await get_gateway().admin_put("policy", payload)


# --------------------------------------------------------------------------- #
@router.get("/models")
async def models():
    return await _proxy_get("models")


@router.post("/models/promote")
async def models_promote(payload: dict = Body(...)):
    return await get_gateway().admin_post("models/promote", payload)


@router.post("/models/reload")
async def models_reload(payload: dict = Body(default={})):
    return await get_gateway().admin_post("models/reload", payload)


# --------------------------------------------------------------------------- #
@router.get("/redteam/suites")
async def redteam_suites():
    return await _proxy_get("redteam/suites")


@router.post("/redteam/suite/{suite_name}")
async def redteam_suite(suite_name: str):
    return await get_gateway().admin_post(f"redteam/suite/{suite_name}")


@router.post("/redteam/run")
async def redteam_run(payload: dict = Body(...)):
    return await get_gateway().admin_post("redteam/run", payload)


# --------------------------------------------------------------------------- #
@router.get("/conversations")
def all_conversations(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    """Every user's conversations — the Conversation Analysis index."""
    rows = (
        db.query(Conversation, User.email)
        .join(User, User.id == Conversation.user_id)
        .order_by(Conversation.updated_at.desc())
        .limit(limit)
        .all()
    )
    return {"items": [{
        "id": c.id, "title": c.title, "user_email": email,
        "message_count": c.message_count or 0,
        "max_risk_score": c.max_risk_score or 0.0,
        "blocked_count": c.blocked_count or 0,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    } for c, email in rows]}


@router.get("/conversations/{conversation_id}")
def conversation_detail(conversation_id: str, db: Session = Depends(get_db)):
    """Full transcript with each turn's security verdict inline."""
    conversation = db.get(Conversation, conversation_id)
    if conversation is None:
        raise HTTPException(404, "conversation not found")
    user = db.get(User, conversation.user_id)
    return {
        "id": conversation.id,
        "title": conversation.title,
        "user_email": user.email if user else None,
        "max_risk_score": conversation.max_risk_score,
        "blocked_count": conversation.blocked_count,
        "messages": [{
            "id": m.id, "role": m.role, "content": m.content,
            "decision": m.decision, "attack": m.attack, "risk_score": m.risk_score,
            "security_request_id": m.security_request_id,
            "security_meta": m.security_meta or {},
            "latency_ms": m.latency_ms,
            "created_at": m.created_at.isoformat() if m.created_at else None,
        } for m in conversation.messages],
    }


# --------------------------------------------------------------------------- #
@ws_router.websocket("/ws/events")
async def events_websocket(websocket: WebSocket):
    """Relay the gateway's live event stream to the dashboard.

    Declared on the router but authenticated manually: FastAPI dependencies that
    raise HTTPException cannot reject a WebSocket handshake cleanly, so the
    cookie is validated here and the socket closed with a policy-violation code.
    """
    token = websocket.cookies.get(ACCESS_COOKIE)
    try:
        payload = decode_token(token, "access") if token else None
        if payload is None or payload.get("role") not in {"admin", "analyst"}:
            await websocket.close(code=1008)
            return
    except Exception:  # noqa: BLE001
        await websocket.close(code=1008)
        return

    await websocket.accept()

    import websockets

    upstream_url = settings.gateway_url.replace("http://", "ws://").replace("https://", "wss://")
    try:
        async with websockets.connect(f"{upstream_url}/admin/ws/events") as upstream:
            async for message in upstream:
                await websocket.send_text(message)
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001
        log.debug("event relay closed: %s", exc)
        try:
            await websocket.close()
        except Exception:  # noqa: BLE001
            pass
