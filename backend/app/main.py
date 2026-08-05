"""Demo chatbot backend — service entrypoint.

    uvicorn app.main:app --host 127.0.0.1 --port 8000

Deliberately unremarkable: it is the *client* in this project, present to prove
that an ordinary application gains the full defence stack by pointing at the
gateway. The one architectural rule it enforces is that it holds no model
credentials and has no path to a provider except through the gateway.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import admin, auth, chat
from app.core.config import settings

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-7s %(name)-20s %(message)s",
)
log = logging.getLogger("backend")

VERSION = "1.0.0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    from app.db.models import init_db

    init_db()
    log.info("backend schema ready")

    health = await __import__(
        "app.services.gateway_client", fromlist=["get_gateway"]
    ).get_gateway().health()
    log.info("security gateway: %s", health.get("status", "unknown"))

    yield

    from app.services.gateway_client import get_gateway

    await get_gateway().aclose()


app = FastAPI(
    title="ACME Store Support Assistant — API",
    description=(
        "Demo customer-support chatbot for the AI LLM Security Gateway. Every model "
        "call is routed through the gateway; this service holds no provider credentials."
    ),
    version=VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list + ["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router, prefix="/api")
app.include_router(chat.router, prefix="/api")
app.include_router(admin.router, prefix="/api")
app.include_router(admin.ws_router, prefix="/api")


@app.get("/api/health")
async def health():
    from app.services.gateway_client import get_gateway

    gateway_health = await get_gateway().health()
    try:
        from sqlalchemy import text

        from app.db.models import engine

        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        database_ok = True
    except Exception:  # noqa: BLE001
        database_ok = False

    return {
        "status": "healthy" if database_ok and gateway_health.get("status") != "unreachable" else "degraded",
        "version": VERSION,
        "database": {"ok": database_ok},
        "gateway": {
            "status": gateway_health.get("status"),
            "url": settings.gateway_url,
            "models": gateway_health.get("models", {}),
        },
    }


@app.get("/")
async def root():
    return {"service": "ACME Store Support Assistant", "version": VERSION, "docs": "/docs"}
