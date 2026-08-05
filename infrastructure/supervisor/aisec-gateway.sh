#!/bin/bash
# The AI LLM Security Gateway — the product. Loads all four models at startup.
utils=/opt/supervisor-scripts/utils
. "${utils}/logging.sh" 2>/dev/null || true
. "${utils}/environment.sh" 2>/dev/null || true

PROJECT_ROOT=/root/ai_security_gateway_coding
set -a; . "$PROJECT_ROOT/.env"; set +a
cd "$PROJECT_ROOT/ai-security-service"

export PYTHONPATH=. TOKENIZERS_PARALLELISM=false
exec /venv/main/bin/uvicorn app.main:app \
  --host "$GATEWAY_HOST" --port "$GATEWAY_PORT" 2>&1
