# AI LLM Security Gateway as a Service

**An intelligent protection layer for OpenAI-compatible Large Language Model applications.**

The gateway sits between an AI application and its LLM provider and decides, per request,
whether to **ALLOW**, **MODIFY**, **BLOCK**, or divert to a **HONEYPOT** — using
conversation-level analysis rather than single-prompt pattern matching.

A deliberately simple customer-support chatbot ships alongside it as a demo client, proving
that any OpenAI-compatible application can adopt the gateway by changing one base URL.

---

## What makes it different

Most LLM firewalls stop at `prompt → regex → block`. This one adds:

| Capability | How |
|---|---|
| Conversation-level security | Redis/PostgreSQL/Neo4j-backed memory; multi-turn escalation detection |
| Multi-agent analysis | 9 specialised agents orchestrated by LangGraph, each using the right technology |
| Reasoning over unknown attacks | Qwen2.5-1.5B LoRA fine-tuned as a security analyst |
| Behavioural anomaly detection | Isolation Forest + engineered session features |
| Adaptive honeypot | A fake AI environment that engages attackers and harvests technique |
| Human-in-the-loop learning | Analyst-validated honeypot captures feed the next training round |
| Full MLOps | MLflow registry + MinIO artifacts + reproducible training pipeline |

---

## Architecture

```
User → Next.js chatbot → FastAPI backend → ══ AI SECURITY GATEWAY ══ → vLLM (OpenAI API) → response
                                              ↓
                       LangGraph orchestrator drives, in order:
                       Rule Engine (regex + YARA)          ─┐
                       Detection Agent (ModernBERT)         │ fast path
                       Intent Agent (ModernBERT)           ─┘
                       Memory + Context Agent (Qwen LoRA)  ─┐
                       Behaviour Agent (Isolation Forest)  ─┘ context path
                       Sensitive Info Filter (Presidio)
                       Tool Permission Filter (OPA/RBAC)
                       Threat Reasoning Agent (Qwen LoRA)
                       Risk Decision Engine (XGBoost + OPA)
                              ↓
                    ALLOW · MODIFY · BLOCK · HONEYPOT
                              ↓
                    Gateway Output Filter (leak + PII egress)
```

Full detail in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Repository layout

```
frontend/              Next.js 15 App Router — chat client + admin Security console
backend/               FastAPI — auth, conversations, admin APIs, WebSockets
ai-security-service/   The product: gateway runtime (app/) + ML pipeline (ml/)
docker/                docker-compose + Dockerfiles (portable deployment path)
infrastructure/        Native provisioning, OPA policies, supervisor units
models/                Trained artifacts (mirrored to MinIO; git-ignored)
datasets/              Built datasets (versioned in MinIO; git-ignored)
docs/                  Architecture, API, runbook, model cards
scripts/               Bootstrap, seeding, evaluation, red-team CLI
```

---

## Quick start

With Docker and `make` — the full walkthrough is in [`GUIDE.md`](GUIDE.md):

```bash
git clone https://github.com/SalemBenafia/AI_LLM_Security_Gateway.git
cd AI_LLM_Security_Gateway

make env       # .env + runtime folders
make up        # build and start everything  (make up-gpu on an NVIDIA host)
make seed      # accounts, default policy, knowledge base
make traffic   # real traffic, so the dashboards have data

# http://localhost:3000  —  admin@aisec.dev / Admin#12345
```

No GPU is required to run it; `make train` (GPU, ~1 h) adds the trained models,
without which the gateway enforces with its rule engine alone.

Without Docker, the same stack provisions natively:

```bash
bash infrastructure/bootstrap_infra.sh   # data plane: PostgreSQL, Redis, Neo4j, MinIO, MLflow, OPA
bash scripts/train_all.sh                # datasets + all four models
bash scripts/start_all.sh                # vLLM → gateway → backend → frontend
python scripts/seed.py                   # accounts, policy, knowledge base
```

[`GUIDE.md`](GUIDE.md) is the zero-to-running setup guide;
[`docs/RUNBOOK.md`](docs/RUNBOOK.md) has the operational detail.

---

## Models

| Model | Role | Artifact |
|---|---|---|
| ModernBERT (multi-task) | attack + intent + severity + confidence | `models/modernbert-security/` |
| Qwen2.5-1.5B + LoRA | conversation reasoning, unknown-attack analysis | `models/security-qwen-lora/` |
| XGBoost | calibrated risk score → decision | `models/xgboost-risk/` |
| Isolation Forest | session behavioural anomaly | `models/isolation-forest-behavior/` |

All four are registered in MLflow and their artifacts stored in MinIO.

---

## License

Released for academic and research use. See [`LICENSE`](LICENSE).

---

## Verified results

Measured on the reference hardware (one RTX 3090). Full detail and methodology in
[`docs/EVALUATION.md`](docs/EVALUATION.md); reproduce with `scripts/benchmark.py`.
How the models are trained — datasets, calibration, and the failure modes the
pipeline guards against — is in [`docs/TRAINING.md`](docs/TRAINING.md).

| | |
|---|---|
| Detection rate (84 held-out prompts) | **85.9%** |
| False-positive rate (benign suite) | **0.0%** |
| ModernBERT attack F1 (macro, 10-class) | **0.937** |
| XGBoost risk accuracy | **0.937** (detector-alone baseline 0.936) |
| Rule fast-path latency | **~130 ms** |
| Full-pipeline latency | p50 1.84 s · p95 2.32 s |
| Tests | 123 passing |

The evaluation also documents what does **not** work well — notably the reasoning
agent's poor out-of-distribution specificity, and the architectural gate that
prevents it from acting on that weakness alone.
