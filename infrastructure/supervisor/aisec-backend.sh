#!/bin/bash
# Demo chatbot backend. Holds no model credentials — every LLM call goes
# through the gateway.
utils=/opt/supervisor-scripts/utils
. "${utils}/logging.sh" 2>/dev/null || true
. "${utils}/environment.sh" 2>/dev/null || true

PROJECT_ROOT=/root/ai_security_gateway_coding
set -a; . "$PROJECT_ROOT/.env"; set +a
cd "$PROJECT_ROOT/backend"

export PYTHONPATH=.
exec /venv/main/bin/uvicorn app.main:app \
  --host 127.0.0.1 --port "$BACKEND_PORT" 2>&1
