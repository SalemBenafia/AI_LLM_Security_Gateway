#!/bin/bash
# Next.js chat client + Security console.
utils=/opt/supervisor-scripts/utils
. "${utils}/logging.sh" 2>/dev/null || true
. "${utils}/environment.sh" 2>/dev/null || true

PROJECT_ROOT=/root/ai_security_gateway_coding
set -a; . "$PROJECT_ROOT/.env"; set +a
cd "$PROJECT_ROOT/frontend"

# nvm only lands on PATH in an interactive login shell; a supervisor service is
# not one, so load it explicitly or `npm` is not found.
. /opt/nvm/nvm.sh
exec npm run start 2>&1
