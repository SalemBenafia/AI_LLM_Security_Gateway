# AI LLM Security Gateway as a Service

**An intelligent protection layer for OpenAI-compatible Large Language Model applications.**

The gateway sits between an AI application and its LLM provider and decides, per request,
whether to **ALLOW**, **MODIFY**, **BLOCK**, or divert to a **HONEYPOT** — using
conversation-level analysis rather than single-prompt pattern matching.

A deliberately simple customer-support chatbot ships alongside it as a demo client, proving
that any OpenAI-compatible application can adopt the gateway by changing one base URL.

![Security Dashboard](docs/assets/screens/dashboard.png)

<sub>Every screenshot and every chart in this README is generated from the running system —
<code>scripts/capture_screenshots.py</code> drives a real browser, <code>scripts/generate_report.py</code>
reads the trained artifacts. Nothing here is a mockup.</sub>

---

## Contents

- [What makes it different](#what-makes-it-different)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Actors and functional requirements](#actors-and-functional-requirements)
- [API reference](#api-reference)
- [Screenshots](#screenshots)
- [Evaluation report](#evaluation-report)
- [Models](#models)
- [Repository layout](#repository-layout)
- [Quick start](#quick-start)
- [Documentation](#documentation)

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

Three processes, three trust levels:

| Process | Binds | Reachable by | Holds |
|---|---|---|---|
| **Frontend** (Next.js) | `:3000` | the browser | no credentials — proxies same-origin to the backend |
| **Backend** (FastAPI) | `:8000` | the browser, with an HttpOnly session cookie | the gateway service key |
| **Gateway** (FastAPI) | `127.0.0.1:8100` | the backend only | the models, the policy, the upstream LLM key |

The browser never holds a credential that reaches the gateway. Full detail in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Technology stack

Versions are the ones this build actually runs on, not floors.

### Security intelligence

| Component | Technology | Version | Why this |
|---|---|---|---|
| Agent orchestration | LangGraph | 1.2.2 | Conditional `StateGraph` — a confident rule hit skips the GPU agents |
| Attack / intent / severity | ModernBERT, multi-task (4 heads) | `answerdotai/ModernBERT-base` | One forward pass yields four labels; four models would cost 4× VRAM |
| Reasoning + context | Qwen2.5-1.5B-Instruct + LoRA | PEFT 0.20.0 · TRL 1.9.2 | Explains *why* turn 4 changes turns 1–3; a classifier cannot |
| Risk fusion | XGBoost | 3.4.0 | Calibrated continuous score over 40 fused features |
| Behavioural anomaly | Isolation Forest (scikit-learn) | 1.9.0 | Attacker behaviour has no fixed signature to supervise against |
| Pattern matching | Python `re` + YARA | yara-python 4.5.4 | Microseconds, auditable, editable without retraining |
| PII / secrets | Microsoft Presidio + spaCy | 2.2.364 · 3.8.14 | NER for entities, regex for rigid machine credentials |
| Policy engine | Open Policy Agent (Rego) | 1.19.0 | Default-deny RBAC; thresholds change without retraining |
| Inference runtime | vLLM + TinyLlama-1.1B-Chat | 0.10.2 | Local OpenAI-compatible upstream for the demo |
| Deep learning | PyTorch + Transformers | 2.12.0+cu126 · 4.57.6 | — |

### Data plane

| Store | Version | Holds |
|---|---|---|
| PostgreSQL | 16.14 | users, conversations, security events, policies, validation queue, model registry |
| Redis | 7.0.15 | hot conversation state, user risk counters, rate limits |
| Neo4j | 5.26.0 | attack → technique → target and technique → defence graph |
| MinIO | RELEASE.2025-09-07 | versioned model weights, adapters, datasets, scalers, reports |
| MLflow | 3.15.1 | experiments, metrics, model registry, stage aliases |

### MLOps and training

| Tool | Version | Role |
|---|---|---|
| MLflow | 3.15.1 | experiment tracking, registry, promotion and rollback by alias |
| Optuna | 4.9.0 | TPE hyperparameter search for the risk fusion model |
| Hugging Face `datasets` | 5.0.1 | corpus ingestion across 14 connectors |
| PEFT / TRL | 0.20.0 · 1.9.2 | LoRA adapter training with completion-only loss |
| matplotlib | 3.11.1 | the report figures in this README |
| Playwright | Chromium | the screenshots in this README |

### Services and interface

| Layer | Technology | Version |
|---|---|---|
| API framework | FastAPI + Uvicorn + Pydantic v2 | 0.141.1 · 0.52.1 · 2.13.4 |
| ORM / migrations | SQLAlchemy 2 + Alembic | 2.0.51 · 1.19.0 |
| Auth | python-jose (JWT) + bcrypt, HttpOnly cookies | 3.5.0 · 4.3.0 |
| Frontend | Next.js App Router + React | 15.5.4 · 19.1.0 |
| Styling | Tailwind CSS + shadcn/ui (Radix primitives) | 3.4.17 |
| Client state | Zustand + TanStack Query | 5.0.2 · 5.62 |
| Validation | Zod + react-hook-form | 3.24 · 7.54 |
| Charts | Plotly.js | 2.35 |
| Live updates | WebSockets | — |
| Linting | ruff + biome + tsc | 0.16.1 · 1.9.4 · 5.7.3 |
| Process supervision | supervisord (native) · docker-compose (portable) | — |

---

## Actors and functional requirements

Five actors interact with the system — three human roles stored on the account
(`app_users.role`), one machine actor, and one adversary who has no account at all.

```
   ┌──────────────┐        ┌──────────────────┐        ┌───────────────────┐
   │  End User    │        │ Security Analyst │        │  Administrator    │
   │  role: user  │        │  role: analyst   │        │   role: admin     │
   └──────┬───────┘        └────────┬─────────┘        └─────────┬─────────┘
          │ chat                    │ investigate, validate      │ configure, promote
          ▼                         ▼                            ▼
   ┌─────────────────────────────────────────────────────────────────────┐
   │                     Next.js app  ·  FastAPI backend                  │
   └────────────────────────────────┬────────────────────────────────────┘
                                    │ service key (loopback only)
   ┌────────────────┐               ▼
   │  Client App    │──────►  AI SECURITY GATEWAY  ◄──────  Attacker
   │   (machine)    │  /v1/*                                (no account)
   └────────────────┘                                    diverted to honeypot
```

> **Implemented today:** `analyst` and `admin` both satisfy `require_admin`, so they
> currently hold the same console permissions. The split below is the intended one and
> the one the UI presents; enforcing it needs one predicate per route, not a redesign.
> Documented as a gap rather than claimed as a feature.

### Actor 1 — End User · `role: user`

The customer talking to the chatbot. **Blind to the security layer by design:** an attacker
who can see the verdict can binary-search past it.

| # | Requirement | API |
|---|---|---|
| FR-U1 | Register an account | `POST /api/auth/register` |
| FR-U2 | Log in, log out, refresh a session | `POST /api/auth/login` · `/logout` · `/refresh` |
| FR-U3 | Read own profile | `GET /api/auth/me` |
| FR-U4 | Send a message and get a protected reply | `POST /api/chat` |
| FR-U5 | List own conversations | `GET /api/conversations` |
| FR-U6 | Read one conversation's messages | `GET /api/conversations/{id}` |
| FR-U7 | Rename a conversation | `PATCH /api/conversations/{id}` |
| FR-U8 | Delete a conversation | `DELETE /api/conversations/{id}` |

*Not permitted:* any `/api/admin/*` route (403). No verdict, risk score or attack label is
ever returned on a chat response.

### Actor 2 — Security Analyst · `role: analyst`

Investigates what the gateway saw, and decides what the models learn next.

| # | Requirement | API |
|---|---|---|
| FR-A1 | Watch decisions live as they happen | `WS /api/admin/ws/events` |
| FR-A2 | Search and filter security events | `GET /api/admin/events` |
| FR-A3 | Open one event's agent-by-agent evidence | `GET /api/admin/events/{id}` |
| FR-A4 | Correct a verdict (true/false positive feedback) | `POST /api/admin/events/{id}/feedback` |
| FR-A5 | Read any conversation with its risk trend | `GET /api/admin/conversations/{id}` |
| FR-A6 | Attribute an attack to an account | `GET /api/admin/users/{id}` |
| FR-A7 | Review honeypot captures | `GET /api/admin/honeypot/sessions` |
| FR-A8 | Approve or reject a capture for training | `POST /api/admin/validation/{id}/review` |
| FR-A9 | Export approved rows for the next dataset build | `GET /api/admin/validation/export` |
| FR-A10 | Query the technique knowledge base and its graph | `GET /api/admin/knowledge` · `/knowledge/graph` |
| FR-A11 | Run a red-team suite against the live pipeline | `POST /api/admin/redteam/suite/{name}` |
| FR-A12 | Replay arbitrary prompts to test a change | `POST /api/admin/redteam/run` |

### Actor 3 — Administrator · `role: admin`

Everything the analyst can do, plus the controls that change how the gateway behaves.

| # | Requirement | API |
|---|---|---|
| FR-M1 | See the operational dashboard | `GET /api/admin/dashboard` |
| FR-M2 | Read longer-window analytics and trends | `GET /api/admin/analytics?hours=` |
| FR-M3 | List every account with its security behaviour | `GET /api/admin/users` |
| FR-M4 | Rank accounts by risk profile | `GET /api/admin/risk-profiles` |
| FR-M5 | Read the active decision policy | `GET /api/admin/policy` |
| FR-M6 | Change thresholds, blocking and honeypot rules | `PUT /api/admin/policy` |
| FR-M7 | Inspect model versions and load state | `GET /api/admin/models` |
| FR-M8 | Promote a model version to production | `POST /api/admin/models/promote` |
| FR-M9 | Hot-reload models without a restart | `POST /api/admin/models/reload` |
| FR-M10 | Read the attack / intent / severity taxonomy | `GET /api/admin/taxonomy` |
| FR-M11 | Check dependency health | `GET /api/health` |

### Actor 4 — Client Application (machine)

Any OpenAI-compatible application. Adoption is a base-URL change, nothing more.

| # | Requirement | API |
|---|---|---|
| FR-C1 | Send a chat completion through protection | `POST /v1/chat/completions` |
| FR-C2 | Get a verdict *without* an upstream call | `POST /v1/analyze` |
| FR-C3 | List servable models | `GET /v1/models` |
| FR-C4 | Declare tools for authorisation | `tools_requested[]` on either call |
| FR-C5 | Submit retrieved RAG context for scanning | `retrieved_context[]` on either call |
| FR-C6 | Poll gateway health | `GET /health` |

Authenticated with `Authorization: Bearer <gateway service key>`. The gateway binds to
loopback, so this key never crosses a network boundary in the reference deployment.

### Actor 5 — Attacker (no account)

Not a permission set — a *design target*. The system's obligations toward them:

| # | Requirement | Mechanism |
|---|---|---|
| FR-X1 | Attacks are detected across turns, not just per message | Memory agent + conversation-scoped features |
| FR-X2 | The verdict is never disclosed | Chat response carries no security fields |
| FR-X3 | High-confidence attackers are engaged, not merely refused | Honeypot diversion with inert artefacts |
| FR-X4 | Technique is harvested and attributed | Honeypot capture → session and account attribution |
| FR-X5 | Poisoning the next model is not possible | No capture reaches training without analyst approval |
| FR-X6 | Past behaviour raises scrutiny but cannot convict | History bounded to +12 in policy; excluded from every model |

---

## API reference

Three surfaces. The browser only ever talks to the first.

**Backend — `http://localhost:8000/api`**
Session cookie; `/admin/*` requires `analyst` or `admin`.

```
POST   /auth/register   /auth/login   /auth/logout   /auth/refresh
GET    /auth/me
POST   /chat
GET    /conversations                    GET    /conversations/{id}
PATCH  /conversations/{id}               DELETE /conversations/{id}
GET    /health

GET    /admin/dashboard                  GET    /admin/analytics?hours=
GET    /admin/events                     GET    /admin/events/{id}
POST   /admin/events/{id}/feedback       WS     /admin/ws/events
GET    /admin/conversations              GET    /admin/conversations/{id}
GET    /admin/users                      GET    /admin/users/{id}
GET    /admin/risk-profiles              GET    /admin/taxonomy
GET    /admin/honeypot/sessions
GET    /admin/validation/queue           POST   /admin/validation/{id}/review
GET    /admin/validation/export
GET    /admin/knowledge                  GET    /admin/knowledge/graph
GET    /admin/policy                     PUT    /admin/policy
GET    /admin/models                     POST   /admin/models/promote
POST   /admin/models/reload
GET    /admin/redteam/suites             POST   /admin/redteam/suite/{name}
POST   /admin/redteam/run
```

**Gateway — `http://127.0.0.1:8100`**
Bearer service key, loopback only.

```
POST   /v1/chat/completions      OpenAI-compatible, protected
POST   /v1/analyze               verdict only, no upstream call
GET    /v1/models                GET /health
/admin/*                         the same admin surface the backend proxies
```

Adoption from an existing application:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8100/v1", api_key="<gateway-key>")
client.chat.completions.create(model="tinyllama-chat", messages=[...])
```

Interactive schemas: `http://localhost:8000/docs` and `http://127.0.0.1:8100/docs`.

---

## Screenshots

### End-user chat — the demo client, blind to the security layer

![Chat](docs/assets/screens/chat.png)

A prompt-injection attempt gets a plain refusal. No verdict, no risk score, no hint that a
security layer exists — the attacker learns nothing from the response.

<details>
<summary><b>Live Security Monitor</b> — decisions streaming over a WebSocket</summary>

![Live Monitor](docs/assets/screens/monitor.png)
</details>

<details>
<summary><b>Attack Explorer</b> — every event, filterable, with full agent evidence</summary>

![Attack Explorer](docs/assets/screens/attacks.png)
</details>

<details>
<summary><b>Conversation Analysis</b> — multi-turn escalation and risk trend</summary>

![Conversations](docs/assets/screens/conversations.png)
</details>

<details>
<summary><b>Users</b> — every account, with its activity and its security behaviour side by side</summary>

![Users](docs/assets/screens/users.png)
</details>

<details>
<summary><b>Honeypot</b> — captures, attacker attribution, and the human validation queue</summary>

![Honeypot](docs/assets/screens/honeypot.png)

Nothing captured here reaches a training set until an analyst approves it. That queue is what
stops an attacker from poisoning the next model by feeding the honeypot bad labels.
</details>

<details>
<summary><b>Red Team Workspace</b> — replay attack suites against the live pipeline</summary>

![Red Team](docs/assets/screens/redteam.png)
</details>

<details>
<summary><b>Model Management</b> — versions, load state, promotion and rollback</summary>

![Models](docs/assets/screens/models.png)
</details>

<details>
<summary><b>Knowledge Base</b> — techniques, OWASP / MITRE ATLAS mapping, defence graph</summary>

![Knowledge Base](docs/assets/screens/knowledge.png)
</details>

<details>
<summary><b>Security Policies</b> — thresholds and rules, editable without retraining</summary>

![Policies](docs/assets/screens/policies.png)
</details>

<details>
<summary><b>Analytics</b> — trends, attack mix, decision distribution over time</summary>

![Analytics](docs/assets/screens/analytics.png)
</details>

Regenerate them all against a running stack:

```bash
python scripts/capture_screenshots.py
```

---

## Evaluation report

Generated from the trained artifacts and the last benchmark run with
`python scripts/generate_report.py`. Methodology in [`docs/EVALUATION.md`](docs/EVALUATION.md).

### End-to-end defence

![Benchmark](docs/assets/report/01_benchmark.png)

**85.9%** of 64 attack prompts stopped, with **zero false positives** across 20 benign
prompts. Jailbreak is the weakest class at 5/8 — plotted in red because it is true, not
buried because it is unflattering.

### What the gateway actually did

![Decisions](docs/assets/report/02_decisions.png)

The response is a spectrum, not a boolean: MODIFY absorbs the ambiguous middle that a
block-or-allow system has to guess at.

### Request cost

![Latency](docs/assets/report/03_latency.png)

p50 **1.92 s**, p95 **2.33 s** for the full nine-agent path. A confident rule hit
short-circuits the GPU agents and returns in **~130 ms**.

### ModernBERT — the multi-task classifier

![ModernBERT](docs/assets/report/04_modernbert.png)

The right panel is the one that matters. The headline 0.937 F1 is lifted by
template-generated rows scoring 0.998; on **real corpus rows the accuracy is 0.918**, and
that is the number to judge it by.

### Risk models — each measured against what could replace it

![Risk models](docs/assets/report/05_risk_models.png)

XGBoost fusion beats a detector-argmax baseline by **+0.0005**. It buys calibration and a far
better precision/recall balance (0.993 / 0.881 against the detector's 0.918 / 0.945) — not
independent accuracy. The Isolation Forest flags 13.2% of attack sessions against a 6% benign
contamination floor: weak, and published as weak.

### The reasoning agent's real numbers

![Qwen OOD](docs/assets/report/07_qwen_ood.png)

Training loss reached 0.0 and token accuracy 1.0 — both meaningless, because the targets are
templated and the adapter memorises them. Measured on held-out conversations it catches every
novel attack and flags four in five ordinary ones. So the architecture **forbids it from
escalating alone**: it needs corroboration from a detector that does not share its failure
modes.

### The corpus underneath

![Dataset](docs/assets/report/06_dataset.png)

60,505 prompts from 14 public corpora plus generated gap classes, weak-supervised against the
same pattern library the runtime enforces with. Full pipeline in
[`docs/TRAINING.md`](docs/TRAINING.md).

### Summary

| | |
|---|---|
| Detection rate (84 held-out prompts) | **85.9%** |
| False-positive rate (benign suite) | **0.0%** |
| ModernBERT attack F1 (macro, 10-class) | **0.937** — 0.918 on real corpus rows |
| XGBoost risk accuracy | **0.937** — detector-alone baseline 0.936 |
| Rule fast-path latency | **~130 ms** |
| Full-pipeline latency | p50 1.92 s · p95 2.33 s |
| Tests | 123 passing |

The evaluation also documents what does **not** work well — notably the reasoning agent's
poor out-of-distribution specificity, and the architectural gate that prevents it from acting
on that weakness alone.

---

## Models

The trained models are not in this repository. ModernBERT and the Qwen adapter are published on
Hugging Face, and you add them after cloning.

| Model | Role | Folder | Get it | Without it |
|---|---|---|---|---|
| ModernBERT (multi-task) | attack + intent + severity + confidence | `models/modernbert-security/` | [Hugging Face](https://huggingface.co/Salem85/modernbert-security) | Pattern rules do most of the detection |
| Qwen2.5-1.5B + LoRA (GPU only) | conversation reasoning, unknown-attack analysis | `models/security-qwen-lora/` | [Hugging Face](https://huggingface.co/Salem85/security-qwen-lora) | Plain Qwen is used instead |
| XGBoost | calibrated risk score → decision | `models/xgboost-risk/` | Train it | Weighted-sum risk score |
| Isolation Forest | session behavioural anomaly | `models/isolation-forest-behavior/` | Train it | Behaviour rules only |

### Add the trained models

Start the stack first (see [Quick start](#quick-start)). The downloads run inside the gateway
container, so nothing extra is needed on your computer.

```bash
# ModernBERT — works with or without a GPU
docker compose --env-file .env -f docker/docker-compose.yml exec gateway \
  hf download Salem85/modernbert-security --local-dir /app/models/modernbert-security

# Qwen adapter — only if you started with `make up-gpu`
docker compose --env-file .env -f docker/docker-compose.yml exec gateway \
  hf download Salem85/security-qwen-lora --local-dir /app/models/security-qwen-lora

make restart && make wait   # the gateway only looks for models when it starts
make health                 # models.modernbert should show "loaded": true
```

[`GUIDE.md`](GUIDE.md#3-add-the-trained-models) explains how to check each model and what to do if
one does not load.

ModernBERT is licensed for **non-commercial use** (CC BY-NC 4.0), because part of its training data
is. The Qwen adapter is Apache 2.0.

When you train the models yourself, all four are registered in MLflow with artifacts in MinIO.
Promotion is an alias change, so rollback is instant.

---

## Repository layout

```
frontend/              Next.js 15 App Router — chat client + admin Security console
backend/               FastAPI — auth, conversations, admin APIs, WebSockets
ai-security-service/   The product: gateway runtime (app/) + ML pipeline (ml/)
docker/                docker-compose + Dockerfiles (portable deployment path)
infrastructure/        Native provisioning, OPA policies, supervisor units
models/                Trained artifacts (downloaded or trained after cloning; git-ignored)
datasets/              Built datasets (versioned in MinIO; git-ignored)
docs/                  Architecture, evaluation, training, runbook, report assets
scripts/               Bootstrap, seeding, training, benchmark, screenshots, report
```

---

## Quick start

With Docker and `make` — the full walkthrough is in [`GUIDE.md`](GUIDE.md):

```bash
git clone https://github.com/SalemBenafia/AI_LLM_Security_Gateway.git
cd AI_LLM_Security_Gateway

make env       # .env + runtime folders
make up        # build and start everything  (make up-gpu on an NVIDIA host)

# download the main detection model, then restart so the gateway loads it
docker compose --env-file .env -f docker/docker-compose.yml exec gateway \
  hf download Salem85/modernbert-security --local-dir /app/models/modernbert-security
make restart && make wait

make seed      # accounts, default policy, knowledge base
make traffic   # real traffic, so the dashboards have data

# http://localhost:3000  —  admin@aisec.dev / Admin#12345
```

No GPU is required to run it. On an NVIDIA host, also
[add the Qwen adapter](#add-the-trained-models). To train all four models yourself instead of
downloading them, run `make train` (GPU, ~1 h).

Without Docker, the same stack provisions natively:

```bash
bash infrastructure/bootstrap_infra.sh   # data plane: PostgreSQL, Redis, Neo4j, MinIO, MLflow, OPA
bash scripts/train_all.sh                # datasets + all four models
bash scripts/start_all.sh                # vLLM → gateway → backend → frontend
python scripts/seed.py                   # accounts, policy, knowledge base
```

Demo accounts, one per human actor:

| Account | Password | Role |
|---|---|---|
| `user@aisec.dev` | `User#12345` | user |
| `analyst@aisec.dev` | `Analyst#12345` | analyst |
| `admin@aisec.dev` | `Admin#12345` | admin |

[`GUIDE.md`](GUIDE.md) is the zero-to-running setup guide;
[`docs/RUNBOOK.md`](docs/RUNBOOK.md) has the operational detail.

---

## Documentation

| Document | Covers |
|---|---|
| [`GUIDE.md`](GUIDE.md) | Zero-to-running setup |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Why each technology, the request path, failure behaviour |
| [`docs/TRAINING.md`](docs/TRAINING.md) | How all four models are trained, and the failure modes guarded against |
| [`docs/EVALUATION.md`](docs/EVALUATION.md) | Methodology, full metrics, and what does *not* work well |
| [`docs/RUNBOOK.md`](docs/RUNBOOK.md) | Operating, monitoring and recovering the stack |

---

## License

Released for academic and research use. See [`LICENSE`](LICENSE).
