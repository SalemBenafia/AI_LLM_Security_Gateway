"""AI LLM Security Gateway — service entrypoint.

    uvicorn app.main:app --host 127.0.0.1 --port 8100

Startup deliberately does not fail on a missing model. A security gateway that
refuses to boot because one classifier is absent leaves the application it
protects with *no* protection; booting degraded, reporting exactly what is
missing on ``/health``, and enforcing with whatever remains is strictly safer.
"""

from __future__ import annotations

import logging
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import admin, gateway
from app.core.config import settings
from app.core.schemas import HealthResponse

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-7s %(name)-22s %(message)s",
)
log = logging.getLogger("aisec")

VERSION = "1.0.0"
STARTED_AT = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("starting AI LLM Security Gateway v%s", VERSION)

    try:
        from app.core.db import init_db

        init_db()
        log.info("database schema ready")
    except Exception as exc:  # noqa: BLE001
        log.error("database init failed — event logging will be unavailable: %s", exc)

    try:
        from app.services.policy import get_active_policy

        policy = get_active_policy(force_refresh=True)
        log.info("policy loaded: block=%s honeypot=%s modify=%s",
                 policy["block_threshold"], policy["honeypot_threshold"], policy["modify_threshold"])
    except Exception as exc:  # noqa: BLE001
        log.warning("policy load failed, using defaults: %s", exc)

    # Load models before serving so the first real request is not the slow one.
    try:
        from app.services.model_manager import get_models

        status = get_models().warmup()
        for name, info in status.items():
            if isinstance(info, dict):
                log.info("model %-18s loaded=%s %s", name, info.get("loaded"),
                         info.get("error") or "")
    except Exception as exc:  # noqa: BLE001
        log.error("model warmup failed: %s", exc)

    try:
        from app.graph.orchestrator import get_orchestrator

        get_orchestrator()
        log.info("orchestrator graph compiled")
    except Exception as exc:  # noqa: BLE001
        log.error("orchestrator build failed: %s", exc)

    yield

    try:
        from app.services.llm_client import get_llm_client

        await get_llm_client().aclose()
    except Exception:  # noqa: BLE001
        pass
    log.info("gateway stopped")


app = FastAPI(
    title="AI LLM Security Gateway",
    description=(
        "An intelligent protection layer for OpenAI-compatible LLM applications. "
        "Point your existing client at this service's /v1 endpoint to gain "
        "conversation-level attack detection, behavioural anomaly analysis, "
        "sensitive-data filtering, tool authorisation and an adaptive honeypot."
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

app.include_router(gateway.router, tags=["gateway"])
app.include_router(admin.router)


@app.get("/health", response_model=HealthResponse)
async def health():
    """Liveness plus a truthful capability report."""
    from app.rules.engine import get_rule_engine
    from app.services.knowledge_base import get_knowledge_graph
    from app.services.llm_client import get_llm_client
    from app.services.opa_client import get_opa

    models = {}
    try:
        from app.services.model_manager import get_models

        models = get_models().status()
    except Exception as exc:  # noqa: BLE001
        models = {"error": str(exc)[:200]}

    dependencies: dict = {"rule_engine": get_rule_engine().status(), "opa": get_opa().health()}

    try:
        import redis

        client = redis.Redis.from_url(settings.redis_url, socket_timeout=1)
        dependencies["redis"] = {"ok": bool(client.ping())}
    except Exception as exc:  # noqa: BLE001
        dependencies["redis"] = {"ok": False, "error": str(exc)[:120]}

    try:
        from sqlalchemy import text

        from app.core.db import engine

        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        dependencies["postgres"] = {"ok": True}
    except Exception as exc:  # noqa: BLE001
        dependencies["postgres"] = {"ok": False, "error": str(exc)[:120]}

    dependencies["neo4j"] = get_knowledge_graph().status()

    # A profile writer that is failing means behavioural history, trust scoring
    # and the policy's history adjustment are all running on defaults. That is a
    # silent loss of a defence layer, so it is reported rather than logged.
    try:
        from app.agents.memory import MemoryAgent

        dependencies["user_profiles"] = {
            "ok": MemoryAgent._profile_write_failures == 0,
            "write_failures": MemoryAgent._profile_write_failures,
        }
    except Exception:  # noqa: BLE001
        pass
    dependencies["upstream_llm"] = await get_llm_client().health()

    gpu = {}
    try:
        import torch

        if torch.cuda.is_available():
            gpu = {
                "device": torch.cuda.get_device_name(0),
                "allocated_gb": round(torch.cuda.memory_allocated() / 1e9, 2),
                "reserved_gb": round(torch.cuda.memory_reserved() / 1e9, 2),
                "total_gb": round(torch.cuda.get_device_properties(0).total_memory / 1e9, 2),
            }
    except Exception:  # noqa: BLE001
        pass

    critical_ok = dependencies["postgres"]["ok"] and models.get("modernbert", {}).get("loaded", False)
    return HealthResponse(
        status="healthy" if critical_ok else "degraded",
        version=VERSION,
        models=models,
        dependencies={**dependencies, "uptime_seconds": round(time.time() - STARTED_AT, 1)},
        gpu=gpu,
    )


@app.get("/")
async def root():
    return {
        "service": "AI LLM Security Gateway",
        "version": VERSION,
        "openai_compatible_endpoint": "/v1/chat/completions",
        "analysis_endpoint": "/v1/analyze",
        "admin_api": "/admin",
        "docs": "/docs",
    }
