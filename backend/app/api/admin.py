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
from typing import Iterable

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
    user: str | None = None,
    conversation_id: str | None = None, unknown_only: bool = False, hours: int = 168,
    db: Session = Depends(get_db),
):
    payload = await _proxy_get("events", {
        "limit": limit, "offset": offset, "decision": decision, "attack": attack,
        "severity": severity, "user": user, "conversation_id": conversation_id,
        "unknown_only": unknown_only, "hours": hours,
    })
    await asyncio.to_thread(_attach_identity, db, payload.get("items", []))
    return payload


@router.get("/events/{event_id}")
async def event_detail(event_id: str, db: Session = Depends(get_db)):
    payload = await _proxy_get(f"events/{event_id}")
    rows = [payload, *payload.get("conversation_timeline", [])]
    await asyncio.to_thread(_attach_identity, db, rows)
    return payload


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
async def users_list(
    limit: int = Query(200, ge=1, le=1000),
    search: str | None = Query(None, description="match email or name"),
    risky_only: bool = Query(False, description="only accounts with a violation"),
    db: Session = Depends(get_db),
):
    """Every account, with its activity and its security profile side by side.

    The two halves live in different services on purpose: this one owns who a
    user *is*, the gateway owns how they have *behaved*. They are joined here by
    the reference the chat route sends the gateway (the account id), fetched in
    one batched call rather than one per user.
    """
    accounts = await asyncio.to_thread(_accounts_with_activity, db, limit, search)

    profiles: dict[str, dict] = {}
    if accounts:
        try:
            payload = await get_gateway().admin_get(
                "users", {"user_refs": ",".join(a["id"] for a in accounts)}
            )
            profiles = {p["user"]: p for p in payload.get("items", [])}
        except Exception as exc:  # noqa: BLE001
            # A user list without risk data is degraded but still useful; an
            # error page is not. The response says which half is missing.
            log.warning("could not load risk profiles: %s", exc)

    items = []
    for account in accounts:
        profile = profiles.get(account["id"])
        items.append({
            **account,
            "security": profile,
            "has_security_data": profile is not None,
            "risk_level": _risk_level(profile),
        })

    if risky_only:
        items = [i for i in items if (i["security"] or {}).get("prior_violations", 0) > 0]

    # Riskiest first — this page exists to find problem accounts.
    items.sort(key=lambda i: (
        -(i["security"] or {}).get("prior_violations", 0),
        -(i["security"] or {}).get("mean_risk", 0.0),
        i["email"],
    ))
    return {"total": len(items), "items": items, "profiles_available": bool(profiles)}


def _accounts_with_activity(db: Session, limit: int, search: str | None) -> list[dict]:
    """Accounts plus conversation/message counts, aggregated in SQL."""
    convo_counts = dict(
        db.query(Conversation.user_id, func.count(Conversation.id))
        .group_by(Conversation.user_id).all()
    )
    message_counts = dict(
        db.query(Conversation.user_id, func.count(Message.id))
        .join(Message, Message.conversation_id == Conversation.id)
        .group_by(Conversation.user_id).all()
    )

    query = db.query(User)
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(User.email.ilike(pattern) | User.full_name.ilike(pattern))

    return [{
        "id": u.id,
        "email": u.email,
        "full_name": u.full_name,
        "role": u.role,
        "is_active": u.is_active,
        "created_at": u.created_at.isoformat() if u.created_at else None,
        "last_login": u.last_login.isoformat() if u.last_login else None,
        "conversations": convo_counts.get(u.id, 0),
        "messages": message_counts.get(u.id, 0),
    } for u in query.order_by(User.created_at.desc()).limit(limit).all()]


def _risk_level(profile: dict | None) -> str:
    """A single word for the table, derived from behaviour rather than one score."""
    if not profile:
        return "unknown"
    if profile.get("prior_violations", 0) >= 3 or profile.get("honeypot_count", 0) > 0:
        return "high"
    if profile.get("prior_violations", 0) > 0 or profile.get("mean_risk", 0) >= 40:
        return "elevated"
    if profile.get("total_requests", 0) == 0:
        return "no activity"
    return "normal"


@router.get("/users/{user_id}")
async def user_detail(
    user_id: str,
    hours: int = Query(24 * 30, ge=1),
    db: Session = Depends(get_db),
):
    """One account: identity, conversations, and its full security history."""
    account = await asyncio.to_thread(_account_detail, db, user_id)
    if account is None:
        raise HTTPException(404, "user not found")

    security: dict | None = None
    try:
        security = await get_gateway().admin_get(f"users/{user_id}", {"hours": hours})
    except Exception as exc:  # noqa: BLE001
        log.warning("could not load security detail for %s: %s", user_id, exc)

    return {**account, "security": security, "risk_level": _risk_level((security or {}).get("profile"))}


def _account_detail(db: Session, user_id: str) -> dict | None:
    user = db.get(User, user_id)
    if user is None:
        return None
    conversations = (
        db.query(Conversation)
        .filter(Conversation.user_id == user_id)
        .order_by(Conversation.updated_at.desc())
        .limit(100).all()
    )
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "last_login": user.last_login.isoformat() if user.last_login else None,
        "conversations": [{
            "id": c.id, "title": c.title, "message_count": c.message_count or 0,
            "max_risk_score": c.max_risk_score or 0.0, "blocked_count": c.blocked_count or 0,
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        } for c in conversations],
    }


@router.get("/risk-profiles")
async def risk_profiles(limit: int = 50):
    """Raw gateway risk profiles, including refs this app never issued."""
    return await _proxy_get("users", {"limit": limit})


# --------------------------------------------------------------------------- #
# Identity resolution
#
# The gateway stores a caller as an opaque `user_ref` and never resolves it to a
# person — it protects applications whose user model it does not own. This
# service *is* that application, so it is the right place to turn a ref into a
# name and an email. Every security view that names an attacker does it here.
# --------------------------------------------------------------------------- #
def _identities(db: Session, refs: Iterable[str]) -> dict[str, dict]:
    """Map user refs to identity, in one query rather than N."""
    wanted = {r for r in refs if r}
    if not wanted:
        return {}
    rows = db.query(User).filter(User.id.in_(wanted)).all()
    return {
        u.id: {"user_id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role}
        for u in rows
    }


def _label(ref: str | None, identities: dict[str, dict]) -> dict:
    """Identity for a ref, with an honest placeholder when it is not ours.

    Traffic can legitimately carry a ref this application did not issue — a
    red-team campaign, another tenant, or an anonymous caller. Inventing a user
    for those would be worse than admitting we do not know who it was.
    """
    if not ref:
        return {"user_id": None, "email": None, "full_name": "anonymous", "role": None,
                "known": False}
    known = identities.get(ref)
    if known:
        return {**known, "known": True}
    return {"user_id": ref, "email": None, "full_name": ref, "role": None, "known": False}


def _attach_identity(db: Session, items: list[dict], key: str = "user") -> list[dict]:
    """Resolve each row's caller reference into an identity, in one query.

    Rows whose ref this application never issued keep an explicit
    `known: false` rather than being dressed up as a user. Traffic reaching the
    gateway through /v1/analyze — benchmarks, the red-team runner, integration
    tests — carries no caller at all, and saying so is more useful than "anon".
    """
    identities = _identities(db, [i.get(key) for i in items])
    for item in items:
        item["identity"] = _label(item.get(key), identities)
    return items


@router.get("/honeypot/sessions")
async def honeypot_sessions(
    limit: int = 50,
    only_novel: bool = False,
    user_ref: str | None = None,
    db: Session = Depends(get_db),
):
    """Honeypot captures, each attributed to the account that triggered it."""
    params = {"limit": limit, "only_novel": only_novel}
    if user_ref:
        params["user_ref"] = user_ref
    payload = await _proxy_get("honeypot/sessions", params)

    items = payload.get("items", [])
    identities = await asyncio.to_thread(
        _identities, db, [s.get("user_ref") for s in items]
    )
    for session_row in items:
        session_row["attacker"] = _label(session_row.get("user_ref"), identities)
        transcript = session_row.get("transcript") or []
        # Surfaced so the list is readable without expanding every row.
        session_row["first_seen"] = transcript[0]["at"] if transcript else session_row.get("created_at")
        session_row["peak_risk"] = max(
            [float(t.get("risk_score") or 0) for t in transcript] or [session_row.get("trigger_risk") or 0]
        )
        session_row["attacks_seen"] = (session_row.get("intelligence") or {}).get("attacks_seen", [])
    return payload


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
        db.query(Conversation, User.email, User.role, User.full_name)
        .join(User, User.id == Conversation.user_id)
        .order_by(Conversation.updated_at.desc())
        .limit(limit)
        .all()
    )
    return {"items": [{
        "id": c.id, "title": c.title, "user_email": email, "user_role": role,
        "user_name": name,
        "message_count": c.message_count or 0,
        "max_risk_score": c.max_risk_score or 0.0,
        "blocked_count": c.blocked_count or 0,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    } for c, email, role, name in rows]}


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
        # Full identity, so the transcript header can name who is talking
        # without the page having to fetch the user separately.
        "identity": {
            "user_id": user.id, "email": user.email, "full_name": user.full_name,
            "role": user.role, "is_active": user.is_active, "known": True,
        } if user else {"user_id": conversation.user_id, "email": None,
                        "full_name": "unknown", "role": None, "known": False},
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

    import json

    import websockets

    upstream_url = settings.gateway_url.replace("http://", "ws://").replace("https://", "wss://")
    # Small cache: the live feed is dominated by a handful of callers, so this
    # turns a per-frame database lookup into one lookup per caller.
    identity_cache: dict[str, dict] = {}

    def resolve(ref: str | None) -> dict:
        if ref not in identity_cache:
            with SessionLocal() as db:
                identity_cache[ref] = _label(ref, _identities(db, [ref] if ref else []))
        return identity_cache[ref]

    try:
        async with websockets.connect(f"{upstream_url}/admin/ws/events") as upstream:
            async for message in upstream:
                # Name the caller before the frame reaches the monitor, so the
                # live view and the paged view agree on who did what.
                try:
                    event = json.loads(message)
                    event["identity"] = await asyncio.to_thread(resolve, event.get("user"))
                    message = json.dumps(event)
                except Exception:  # noqa: BLE001
                    pass  # a frame we cannot parse still gets relayed verbatim
                await websocket.send_text(message)
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001
        log.debug("event relay closed: %s", exc)
        try:
            await websocket.close()
        except Exception:  # noqa: BLE001
            pass
