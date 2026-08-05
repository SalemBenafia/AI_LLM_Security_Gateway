#!/usr/bin/env bash
# ==============================================================================
# Start the full stack: vLLM → gateway → backend → frontend.
#
# Order matters. The gateway warms its models at startup and probes the upstream
# LLM, and the backend probes the gateway, so starting them out of order just
# produces a chain of "degraded" health reports on first boot.
# ==============================================================================
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-/root/ai_security_gateway_coding}"
LOGS="$PROJECT_ROOT/logs"
mkdir -p "$LOGS"
set -a; . "$PROJECT_ROOT/.env"; set +a

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
wait_for() {  # wait_for <url> <name> <attempts>
  local url="$1" name="$2" attempts="${3:-60}"
  for _ in $(seq 1 "$attempts"); do
    curl -sf "$url" >/dev/null 2>&1 && { echo "    $name ready"; return 0; }
    sleep 2
  done
  echo "    $name did NOT become ready — see $LOGS"
  return 1
}

# ------------------------------------------------------------------ data plane
say "Data plane"
bash "$PROJECT_ROOT/infrastructure/bootstrap_infra.sh" >>"$LOGS/infra.log" 2>&1 \
  && echo "    postgres · redis · minio · neo4j · opa · mlflow up" \
  || { echo "    bootstrap failed — see $LOGS/infra.log"; exit 1; }

# ------------------------------------------------------------------------ vLLM
say "vLLM (OpenAI-compatible inference server)"
if curl -sf "http://127.0.0.1:${VLLM_PORT}/v1/models" >/dev/null 2>&1; then
  echo "    already running"
else
  nohup /venv/vllm/bin/python -m vllm.entrypoints.openai.api_server \
    --model "$VLLM_MODEL" \
    --served-model-name "$VLLM_SERVED_MODEL_NAME" \
    --host 127.0.0.1 --port "$VLLM_PORT" \
    --gpu-memory-utilization "$VLLM_GPU_MEMORY_UTILIZATION" \
    --max-model-len "$VLLM_MAX_MODEL_LEN" \
    --disable-log-requests \
    >"$LOGS/vllm.log" 2>&1 &
  # First start downloads the model, so allow a generous window.
  wait_for "http://127.0.0.1:${VLLM_PORT}/v1/models" "vllm" 150 || true
fi

# --------------------------------------------------------------------- gateway
say "AI Security Gateway"
if curl -sf "http://127.0.0.1:${GATEWAY_PORT}/health" >/dev/null 2>&1; then
  echo "    already running"
else
  ( cd "$PROJECT_ROOT/ai-security-service" && \
    PYTHONPATH=. nohup /venv/main/bin/uvicorn app.main:app \
      --host "$GATEWAY_HOST" --port "$GATEWAY_PORT" \
      >"$LOGS/gateway.log" 2>&1 & )
  wait_for "http://127.0.0.1:${GATEWAY_PORT}/health" "gateway" 120
fi

# --------------------------------------------------------------------- backend
say "Backend API"
if curl -sf "http://127.0.0.1:${BACKEND_PORT}/api/health" >/dev/null 2>&1; then
  echo "    already running"
else
  ( cd "$PROJECT_ROOT/backend" && \
    PYTHONPATH=. nohup /venv/main/bin/uvicorn app.main:app \
      --host 127.0.0.1 --port "$BACKEND_PORT" \
      >"$LOGS/backend.log" 2>&1 & )
  wait_for "http://127.0.0.1:${BACKEND_PORT}/api/health" "backend" 60
fi

# -------------------------------------------------------------------- frontend
say "Frontend"
if curl -sf "http://127.0.0.1:${FRONTEND_PORT}" >/dev/null 2>&1; then
  echo "    already running"
else
  ( cd "$PROJECT_ROOT/frontend" && . /opt/nvm/nvm.sh && \
    NEXT_PUBLIC_API_URL="$NEXT_PUBLIC_API_URL" nohup npm run start \
      >"$LOGS/frontend.log" 2>&1 & )
  wait_for "http://127.0.0.1:${FRONTEND_PORT}" "frontend" 60 || true
fi

say "Stack up"
cat <<EOF
    frontend   http://localhost:${FRONTEND_PORT}
    backend    http://localhost:${BACKEND_PORT}/docs
    gateway    http://localhost:${GATEWAY_PORT}/docs
    mlflow     http://localhost:${MLFLOW_PORT}
    minio      http://localhost:${MINIO_CONSOLE_PORT}

    Sign in with ${ADMIN_EMAIL} / ${ADMIN_PASSWORD}

    On a remote host, reach the UI over SSH rather than opening a port:
      ssh -p \$VAST_TCP_PORT_22 -L 3000:127.0.0.1:3000 -L 8000:127.0.0.1:8000 root@\$PUBLIC_IPADDR
EOF
