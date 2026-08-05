#!/usr/bin/env bash
# ==============================================================================
# Bootstrap the data plane for the AI LLM Security Gateway.
#
# This instance is an unprivileged container with no Docker daemon, so the
# services that docker-compose.yml describes are provisioned natively here and
# supervised by the instance's own supervisord. The compose file remains the
# portable deployment path; this script is the local equivalent.
#
# Idempotent: safe to re-run. Only missing pieces are created.
# ==============================================================================
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-/root/ai_security_gateway_coding}"
DATA_ROOT="${DATA_ROOT:-$PROJECT_ROOT/.data}"
BIN="$PROJECT_ROOT/bin"
LOGS="$PROJECT_ROOT/logs"
set -a; . "$PROJECT_ROOT/.env"; set +a

mkdir -p "$DATA_ROOT"/{postgres,redis,minio,neo4j} "$LOGS"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# ------------------------------------------------------------------ PostgreSQL
say "PostgreSQL"
PGBIN=$(ls -d /usr/lib/postgresql/*/bin | tail -1)
PGDATA="${POSTGRES_DATA_DIR:-/var/lib/postgresql/aisec}"
mkdir -p "$PGDATA" && chown postgres:postgres "$PGDATA" && chmod 700 "$PGDATA"
if [ ! -f "$PGDATA/PG_VERSION" ]; then
  su postgres -c "$PGBIN/initdb -D $PGDATA -E UTF8 --locale=C" >/dev/null
  # listen on loopback only; the gateway edge is the sole public surface
  cat >> "$PGDATA/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = ${POSTGRES_PORT}
unix_socket_directories = '/tmp'
max_connections = 200
shared_buffers = 512MB
EOF
  echo "host all all 127.0.0.1/32 scram-sha-256" >> "$PGDATA/pg_hba.conf"
fi
chown -R postgres:postgres "$PGDATA"
# postgres runs as its own user and cannot write inside /root; log outside and
# link it back so `logs/` stays the single place to look.
PGLOG=/var/log/aisec/postgres.log
mkdir -p /var/log/aisec && chown postgres:postgres /var/log/aisec
[ -e "$LOGS/postgres.log" ] || ln -sf "$PGLOG" "$LOGS/postgres.log"
if ! su postgres -c "$PGBIN/pg_ctl -D $PGDATA status" >/dev/null 2>&1; then
  su postgres -c "$PGBIN/pg_ctl -D $PGDATA -l $PGLOG -w start" >/dev/null
fi
# roles + databases
su postgres -c "$PGBIN/psql -h /tmp -p ${POSTGRES_PORT} -tAc \"SELECT 1 FROM pg_roles WHERE rolname='${POSTGRES_USER}'\"" \
  | grep -q 1 || su postgres -c "$PGBIN/psql -h /tmp -p ${POSTGRES_PORT} -c \"CREATE ROLE ${POSTGRES_USER} LOGIN SUPERUSER PASSWORD '${POSTGRES_PASSWORD}'\"" >/dev/null
for db in "${POSTGRES_DB}" "${MLFLOW_DB}"; do
  su postgres -c "$PGBIN/psql -h /tmp -p ${POSTGRES_PORT} -tAc \"SELECT 1 FROM pg_database WHERE datname='$db'\"" \
    | grep -q 1 || su postgres -c "$PGBIN/createdb -h /tmp -p ${POSTGRES_PORT} -O ${POSTGRES_USER} $db" >/dev/null
done
echo "    postgres ready on 127.0.0.1:${POSTGRES_PORT} (db: ${POSTGRES_DB}, ${MLFLOW_DB})"

# ----------------------------------------------------------------------- Redis
say "Redis"
if ! redis-cli -p "${REDIS_PORT}" ping >/dev/null 2>&1; then
  redis-server --bind 127.0.0.1 --port "${REDIS_PORT}" --daemonize yes \
    --dir "$DATA_ROOT/redis" --appendonly yes --save '' \
    --logfile "$LOGS/redis.log" --maxmemory 2gb --maxmemory-policy allkeys-lru
  sleep 1
fi
echo "    redis ready on 127.0.0.1:${REDIS_PORT} ($(redis-cli -p ${REDIS_PORT} ping))"

# ----------------------------------------------------------------------- MinIO
say "MinIO"
if ! curl -sf "http://127.0.0.1:9000/minio/health/live" >/dev/null 2>&1; then
  MINIO_ROOT_USER="$MINIO_ROOT_USER" MINIO_ROOT_PASSWORD="$MINIO_ROOT_PASSWORD" \
  MINIO_BROWSER_REDIRECT_URL="${MINIO_BROWSER_REDIRECT_URL:-}" \
  nohup "$BIN/minio" server "$DATA_ROOT/minio" \
    --address "127.0.0.1:9000" --console-address "127.0.0.1:${MINIO_CONSOLE_PORT}" \
    > "$LOGS/minio.log" 2>&1 &
  for _ in $(seq 1 30); do curl -sf http://127.0.0.1:9000/minio/health/live >/dev/null && break; sleep 1; done
fi
"$BIN/mc" alias set aisec http://127.0.0.1:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null 2>&1
for b in models datasets checkpoints logs reports preprocessing exports backups mlflow; do
  "$BIN/mc" mb --ignore-existing "aisec/$b" >/dev/null 2>&1
done
echo "    minio ready on 127.0.0.1:9000 — buckets: $("$BIN/mc" ls aisec 2>/dev/null | awk '{printf "%s ", $NF}')"

# ----------------------------------------------------------------------- Neo4j
say "Neo4j"
NEO4J_HOME="$BIN/neo4j"
if [ -d "$NEO4J_HOME" ]; then
  export NEO4J_HOME
  export JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(which java)")")")}"
  conf="$NEO4J_HOME/conf/neo4j.conf"
  if ! grep -q '^server.default_listen_address' "$conf" 2>/dev/null; then
    cat >> "$conf" <<EOF
server.default_listen_address=127.0.0.1
server.bolt.listen_address=127.0.0.1:${NEO4J_BOLT_PORT}
server.http.listen_address=127.0.0.1:${NEO4J_HTTP_PORT}
server.directories.data=${DATA_ROOT}/neo4j/data
server.directories.logs=${LOGS}/neo4j
server.memory.heap.initial_size=512m
server.memory.heap.max_size=1g
server.memory.pagecache.size=512m
dbms.security.auth_enabled=true
EOF
  fi
  mkdir -p "$DATA_ROOT/neo4j/data" "$LOGS/neo4j"
  if ! curl -sf "http://127.0.0.1:${NEO4J_HTTP_PORT}" >/dev/null 2>&1; then
    # neo4j refuses to run as root unless told explicitly (container has no other user)
    export NEO4J_ACCEPT_LICENSE_AGREEMENT=yes
    "$NEO4J_HOME/bin/neo4j-admin" dbms set-initial-password "$NEO4J_PASSWORD" >/dev/null 2>&1 || true
    NEO4J_CONF="$NEO4J_HOME/conf" "$NEO4J_HOME/bin/neo4j" start >/dev/null 2>&1 || true
    for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:${NEO4J_HTTP_PORT}" >/dev/null && break; sleep 2; done
  fi
  curl -sf "http://127.0.0.1:${NEO4J_HTTP_PORT}" >/dev/null \
    && echo "    neo4j ready on bolt://127.0.0.1:${NEO4J_BOLT_PORT}" \
    || echo "    neo4j NOT ready — see $LOGS/neo4j/neo4j.log"
fi

# ------------------------------------------------------------------------- OPA
say "OPA (policy engine)"
if ! curl -sf "http://127.0.0.1:${OPA_PORT}/health" >/dev/null 2>&1; then
  nohup "$BIN/opa" run --server --addr "127.0.0.1:${OPA_PORT}" \
    --log-level error "$PROJECT_ROOT/infrastructure/opa" \
    > "$LOGS/opa.log" 2>&1 &
  for _ in $(seq 1 20); do curl -sf "http://127.0.0.1:${OPA_PORT}/health" >/dev/null && break; sleep 1; done
fi
curl -sf "http://127.0.0.1:${OPA_PORT}/health" >/dev/null \
  && echo "    opa ready on 127.0.0.1:${OPA_PORT}" || echo "    opa NOT ready — see $LOGS/opa.log"

# ---------------------------------------------------------------------- MLflow
say "MLflow"
if ! curl -sf "http://127.0.0.1:${MLFLOW_PORT}/health" >/dev/null 2>&1; then
  ( . /venv/main/bin/activate
    export MLFLOW_S3_ENDPOINT_URL AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
    nohup mlflow server \
      --host 127.0.0.1 --port "${MLFLOW_PORT}" \
      --backend-store-uri "postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:${POSTGRES_PORT}/${MLFLOW_DB}" \
      --default-artifact-root "${MLFLOW_ARTIFACT_ROOT}" \
      --serve-artifacts \
      > "$LOGS/mlflow.log" 2>&1 & )
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:${MLFLOW_PORT}/health" >/dev/null && break; sleep 2; done
fi
curl -sf "http://127.0.0.1:${MLFLOW_PORT}/health" >/dev/null \
  && echo "    mlflow ready on 127.0.0.1:${MLFLOW_PORT}" || echo "    mlflow NOT ready — see $LOGS/mlflow.log"

say "Data plane up"
