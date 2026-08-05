"""Active security policy — loaded from PostgreSQL, cached in memory.

Thresholds and grants are read on every request, so they are cached with a short
TTL rather than queried each time. The TTL is deliberately short: when an
operator raises the block threshold during an incident they expect it to take
effect in seconds, not on the next restart.

Policy changes are append-only. Updating writes a new active row and deactivates
the previous one, so "who loosened enforcement, and when" is always answerable.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

log = logging.getLogger("aisec.policy")

CACHE_TTL_SECONDS = 10

DEFAULT_POLICY: dict[str, Any] = {
    "name": "default",
    "block_threshold": 80.0,
    "honeypot_threshold": 65.0,
    "modify_threshold": 40.0,
    "honeypot_enabled": True,
    "reasoning_enabled": True,
    "output_filter_enabled": True,
    "tool_grants": {},
    "blocked_patterns": [],
    "redaction_entities": [],
    "modification_template": (
        "I can help with that, but I've had to leave out some details for security reasons. "
        "Let me know if you'd like help with something else."
    ),
    "rate_limit_per_minute": 60,
}

_cache: dict[str, Any] = {}
_cached_at: float = 0.0
_lock = threading.Lock()


def _row_to_dict(row) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "block_threshold": row.block_threshold,
        "honeypot_threshold": row.honeypot_threshold,
        "modify_threshold": row.modify_threshold,
        "honeypot_enabled": row.honeypot_enabled,
        "reasoning_enabled": row.reasoning_enabled,
        "output_filter_enabled": row.output_filter_enabled,
        "tool_grants": row.tool_grants or {},
        "blocked_patterns": row.blocked_patterns or [],
        "redaction_entities": row.redaction_entities or [],
        "modification_template": row.modification_template,
        "rate_limit_per_minute": row.rate_limit_per_minute,
        "updated_by": row.updated_by,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def get_active_policy(force_refresh: bool = False) -> dict[str, Any]:
    global _cache, _cached_at

    if not force_refresh and _cache and (time.time() - _cached_at) < CACHE_TTL_SECONDS:
        return _cache

    with _lock:
        try:
            from app.core.db import SecurityPolicy, SessionLocal

            with SessionLocal() as session:
                row = (
                    session.query(SecurityPolicy)
                    .filter(SecurityPolicy.is_active.is_(True))
                    .order_by(SecurityPolicy.created_at.desc())
                    .first()
                )
                if row is None:
                    row = SecurityPolicy(**{
                        k: v for k, v in DEFAULT_POLICY.items()
                        if k in SecurityPolicy.__table__.columns.keys()
                    })
                    session.add(row)
                    session.commit()
                _cache = _row_to_dict(row)
                _cached_at = time.time()
        except Exception as exc:  # noqa: BLE001
            log.warning("policy load failed, using defaults: %s", exc)
            _cache = dict(DEFAULT_POLICY)
            _cached_at = time.time()

    return _cache


def update_policy(changes: dict[str, Any], updated_by: str | None = None) -> dict[str, Any]:
    """Write a new active policy row, deactivating the previous one."""
    global _cache, _cached_at

    from app.core.db import SecurityPolicy, SessionLocal

    current = get_active_policy(force_refresh=True)
    columns = set(SecurityPolicy.__table__.columns.keys())
    merged = {k: v for k, v in {**current, **changes}.items() if k in columns}
    merged.pop("id", None)
    merged.pop("created_at", None)
    merged["updated_by"] = updated_by
    merged["is_active"] = True

    with SessionLocal() as session:
        session.query(SecurityPolicy).filter(SecurityPolicy.is_active.is_(True)).update(
            {"is_active": False}
        )
        row = SecurityPolicy(**merged)
        session.add(row)
        session.commit()
        result = _row_to_dict(row)

    with _lock:
        _cache = result
        _cached_at = time.time()
    return result


def policy_history(limit: int = 20) -> list[dict[str, Any]]:
    try:
        from app.core.db import SecurityPolicy, SessionLocal

        with SessionLocal() as session:
            rows = (
                session.query(SecurityPolicy)
                .order_by(SecurityPolicy.created_at.desc())
                .limit(limit)
                .all()
            )
            return [_row_to_dict(r) | {"is_active": r.is_active} for r in rows]
    except Exception:  # noqa: BLE001
        return []
