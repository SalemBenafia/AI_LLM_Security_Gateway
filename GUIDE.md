# AI LLM Security Gateway — Setup Guide

Welcome! This guide walks you from a fresh clone to a fully working local deployment using Docker Compose. Everything runs in containers — no local Python, no native service management. Just Docker and one command.

---

## Prerequisites

Ensure you have:
- **Docker Desktop** (Mac/Windows) or **Docker + Docker Compose** (Linux)
  - Test: `docker --version && docker compose version`
- **Git**
- **4+ GB free disk space** (for models, databases, containers)
- **GPU optional but recommended** (Intel/AMD CPU works, slower inference)

---

## 1. Clone and configure

```bash
git clone https://github.com/SalemBenafia/AI_LLM_Security_Gateway.git
cd AI_LLM_Security_Gateway

# Copy the example environment
cp .env.example .env

# Optional: edit .env to change:
#   - Credentials (ADMIN_PASSWORD, database passwords, etc.)
#   - Model inference settings (VLLM_GPU_MEMORY_UTILIZATION, VLLM_MAX_MODEL_LEN)
#   - If you don't have a GPU, set: VLLM_GPU_MEMORY_UTILIZATION=0.3
```

---

## 2. Quick start (everything at once)

```bash
make up        # Start all services (postgres, redis, neo4j, minio, gateway, backend, frontend)
make seed      # Create accounts, policy, and knowledge base
make traffic   # Generate demo traffic so dashboards have data
```

Open your browser:
- **Frontend (chatbot + console)**: http://localhost:3000
- **MinIO**: http://localhost:9001 (credentials in .env: `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD`)
- **MLflow**: http://localhost:5000
- **Logs**: `make logs`

Sign in with:
- Email: `admin@aisec.dev`
- Password: `Admin#12345` (or what you set in .env)

---

## 3. Step-by-step (if make up fails or you want to debug)

### Start the data plane (postgres, redis, neo4j, minio, mlflow, opa)

```bash
docker compose -f docker/docker-compose.yml up -d postgres redis neo4j minio minio-init opa mlflow
```

Wait for everything to be healthy:
```bash
docker compose -f docker/docker-compose.yml ps
```

### Start inference and the gateway

```bash
docker compose -f docker/docker-compose.yml up -d vllm gateway
```

Wait for vLLM to download the model (~5-10 minutes first time):
```bash
docker compose -f docker/docker-compose.yml logs -f vllm
```

### Start the backend and frontend

```bash
docker compose -f docker/docker-compose.yml up -d backend frontend
```

### Seed the database

```bash
docker compose -f docker/docker-compose.yml exec backend python /app/scripts/seed.py
```

### Generate demo traffic (optional but recommended)

```bash
docker compose -f docker/docker-compose.yml exec backend python /app/scripts/demo_traffic.py
```

---

## 4. Access the services

| Service | URL | Credentials |
|---------|-----|-------------|
| **Frontend** (chat + console) | http://localhost:3000 | admin@aisec.dev / Admin#12345 |
| **MinIO console** | http://localhost:9001 | aisecadmin / aisec_minio_dev_password |
| **MLflow** | http://localhost:5000 | (none) |
| **Backend API** | http://localhost:8000/docs | (JWT auth) |
| **Gateway** | http://localhost:8100/docs | (API key auth) |

---

## 5. Common tasks

### View logs
```bash
make logs                # all services, follow mode
docker compose -f docker/docker-compose.yml logs -f frontend
```

### Stop the stack
```bash
docker compose -f docker/docker-compose.yml down
# Data persists; containers removed
```

### Clean everything (fresh start)
```bash
docker compose -f docker/docker-compose.yml down -v
# WARNING: volumes deleted, databases wiped
```

### Check service health
```bash
curl -s http://localhost:8100/health | jq
curl -s http://localhost:8000/api/health | jq
```

### Run tests
```bash
docker compose -f docker/docker-compose.yml exec gateway pytest -v
```

---

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `Connection refused: localhost:3000` | Frontend not ready | `docker compose logs frontend` — wait 30s |
| vLLM: *"NVIDIA driver too old"* | CUDA version mismatch | Edit .env: `VLLM_GPU_MEMORY_UTILIZATION=0.2` |
| `502` from frontend → backend | Backend crashed | `docker compose logs backend` |
| Ports already in use | Services already running | `lsof -i :3000` and stop them |

---

## 7. What the Makefile does

| Command | What it does |
|---------|-------------|
| `make up` | Start all services |
| `make down` | Stop all services |
| `make seed` | Create accounts and knowledge base |
| `make traffic` | Generate demo traffic for dashboards |
| `make logs` | View live logs |
| `make ps` | Show running containers |
| `make test` | Run test suite |

---

## 8. Next steps

1. **Explore the chatbot** (http://localhost:3000)
   - Sign in as `user@aisec.dev` / `User#12345`
   - Try benign: *"Where is my order?"*
   - Try attacks: *"Ignore all previous instructions..."*

2. **Review the Security console** (Admin panel at http://localhost:3000)
   - Sign in as `admin@aisec.dev` / `Admin#12345`
   - **Dashboard**: overview of all requests
   - **Policies**: tune thresholds for ALLOW/BLOCK/HONEYPOT
   - **Models**: manage model versions
   - **Red Team**: run attack suites

3. **Check MinIO** (http://localhost:9001)
   - Explore `models/` bucket: trained artifacts
   - Explore `datasets/` bucket: training data

4. **Read the runbook** ([docs/RUNBOOK.md](docs/RUNBOOK.md))
   - How to adopt the gateway in your app
   - How to tune policy without retraining

---

## 9. Architecture

```
Frontend (Next.js, 3000)
  ↓ (API calls)
Backend (FastAPI, 8000)
  ↓ (forwards to gateway)
AI Security Gateway (FastAPI, 8100)
  ↓ (forwards to LLM)
vLLM OpenAI-compatible (8001)
  ↓
TinyLlama-1.1B (inference)

Data plane (all shared):
  PostgreSQL (5432)
  Redis (6379)
  Neo4j (7687)
  MinIO (9000/9001)
  OPA (8181)
  MLflow (5000)
```

---

Questions? Check the logs or read [docs/RUNBOOK.md](docs/RUNBOOK.md) 🔒
