#!/bin/bash
# vLLM — the OpenAI-compatible inference server the gateway protects.
# Runs from its own venv: vLLM pins a different torch build and must not share
# the main environment.
utils=/opt/supervisor-scripts/utils
. "${utils}/logging.sh" 2>/dev/null || true
. "${utils}/environment.sh" 2>/dev/null || true

PROJECT_ROOT=/root/ai_security_gateway_coding
set -a; . "$PROJECT_ROOT/.env"; set +a

exec /venv/vllm/bin/python -m vllm.entrypoints.openai.api_server \
  --model "$VLLM_MODEL" \
  --served-model-name "$VLLM_SERVED_MODEL_NAME" \
  --host 127.0.0.1 --port "$VLLM_PORT" \
  --gpu-memory-utilization "$VLLM_GPU_MEMORY_UTILIZATION" \
  --max-model-len "$VLLM_MAX_MODEL_LEN" \
  2>&1
