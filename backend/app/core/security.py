"""Authentication: password hashing, JWT issuance, cookie-based sessions.

Tokens are delivered as **HttpOnly cookies** rather than in a JSON body. A token
in `localStorage` is readable by any script that gets injected into the page, and
this application's whole subject matter is injection — shipping an XSS-exfiltrable
session would be an odd look. HttpOnly + SameSite=Lax keeps the token out of
JavaScript's reach and off cross-site requests.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
from fastapi import Depends, HTTPException, Request, status
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import User, get_db

ACCESS_COOKIE = "aisec_access"
REFRESH_COOKIE = "aisec_refresh"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _create_token(subject: str, expires: timedelta, token_type: str, claims: dict | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "iat": now,
        "exp": now + expires,
        **(claims or {}),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_access_token(user: User) -> str:
    return _create_token(
        user.id, timedelta(minutes=settings.access_token_expire_minutes), "access",
        {"email": user.email, "role": user.role},
    )


def create_refresh_token(user: User) -> str:
    return _create_token(user.id, timedelta(days=settings.refresh_token_expire_days), "refresh")


def decode_token(token: str, expected_type: str = "access") -> dict:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except JWTError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token") from exc
    if payload.get("type") != expected_type:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong token type")
    return payload


def set_auth_cookies(response, access: str, refresh: str) -> None:
    response.set_cookie(
        ACCESS_COOKIE, access, httponly=True, secure=settings.cookie_secure,
        samesite="lax", max_age=settings.access_token_expire_minutes * 60, path="/",
    )
    response.set_cookie(
        REFRESH_COOKIE, refresh, httponly=True, secure=settings.cookie_secure,
        samesite="lax", max_age=settings.refresh_token_expire_days * 86400, path="/",
    )


def clear_auth_cookies(response) -> None:
    response.delete_cookie(ACCESS_COOKIE, path="/")
    response.delete_cookie(REFRESH_COOKIE, path="/")


# --------------------------------------------------------------------------- #
# dependencies
# --------------------------------------------------------------------------- #
def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        # Bearer fallback keeps the API usable from curl and the test suite.
        header = request.headers.get("authorization", "")
        if header.startswith("Bearer "):
            token = header.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    payload = decode_token(token, "access")
    user = db.get(User, payload["sub"])
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user not found or inactive")
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role not in {"admin", "analyst"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "administrator access required")
    return user
