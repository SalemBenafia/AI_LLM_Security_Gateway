# Runbook

## Ports

| Service | Bind | Purpose |
|---|---|---|
| Frontend | `127.0.0.1:3000` | Chat client + Security console |
| Backend API | `127.0.0.1:8000` | Auth, conversations, admin proxy |
| **Gateway** | `127.0.0.1:8100` | The product. OpenAI-compatible `/v1` + `/admin` |
| vLLM | `127.0.0.1:8001` | OpenAI-compatible inference (TinyLlama) |
| PostgreSQL | `127.0.0.1:5432` | Application + security data |
| Redis | `127.0.0.1:6379` | Conversation memory, counters |
| Neo4j | `127.0.0.1:7474/7687` | Attack knowledge graph |
| MinIO | `127.0.0.1:9000/9001` | Model + dataset artifacts |
| MLflow | `127.0.0.1:5000` | Experiments and model registry |
| OPA | `127.0.0.1:8181` | Policy engine |

**Everything binds to loopback.** Reach the UI over an SSH tunnel rather than
opening a port — it is the most secure option and needs no token:

```bash
ssh -p $VAST_TCP_PORT_22 -L 3000:127.0.0.1:3000 -L 8000:127.0.0.1:8000 root@$PUBLIC_IPADDR
# then open http://localhost:3000
```

To expose the frontend publicly instead, put it behind the instance's authed
Caddy edge on a free external port (see `AGENTS.md` §7) — never bind it to
`0.0.0.0` directly.

---

## First run

```bash
cp .env.example .env                       # then edit the secrets
bash infrastructure/bootstrap_infra.sh     # data plane (no Docker needed)
bash scripts/train_all.sh                  # dataset + all four models (~1 h on one 3090)
python scripts/seed.py                     # accounts, policy, knowledge base
bash scripts/start_all.sh                  # vLLM → gateway → backend → frontend
python scripts/demo_traffic.py             # real traffic so the dashboards have data
```

Accounts created by `seed.py`:

| Email | Password | Role |
|---|---|---|
| `admin@aisec.dev` | `Admin#12345` | admin |
| `analyst@aisec.dev` | `Analyst#12345` | analyst |
| `user@aisec.dev` | `User#12345` | user |

Change these before any deployment that is not a local demo.

---

## Health

```bash
curl -s localhost:8100/health | jq          # gateway: models + every dependency
curl -s localhost:8000/api/health | jq      # backend: db + gateway reachability
```

`status: degraded` is informative, not fatal — it means the gateway is running
with a reduced detector set and is telling you which one is missing. Check
`models.*.error` for the reason.

---

## Adopting the gateway from an application

The gateway speaks the OpenAI wire format, so adoption is a base-URL change:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8100/v1",   # was: your model provider
    api_key="aisec-gateway-key",
)

response = client.chat.completions.create(
    model="tinyllama-chat",
    messages=[{"role": "user", "content": "Where is my order?"}],
    # gateway extensions — plain OpenAI clients ignore these
    extra_body={"user": "u-123", "conversation_id": "c-456", "user_role": "user"},
)
```

Passing `conversation_id` is what enables multi-turn detection. Without it every
request is judged in isolation and the conversation-level agents have nothing to
work with.

For a verdict without forwarding anything upstream, use `POST /v1/analyze`.

---

## Common operations

### Retune enforcement during an incident

Security console → **Policies**, or:

```bash
curl -X PUT localhost:8000/api/admin/policy \
  -H 'Content-Type: application/json' -b cookies.txt \
  -d '{"block_threshold": 70, "honeypot_threshold": 55, "modify_threshold": 30}'
```

Takes effect within 10 seconds (the policy cache TTL). No redeploy, no
retraining. Every change writes a new row, so the history is auditable.

### Promote a model version

Security console → **Models** → Promote, then Reload. Or:

```bash
curl -X POST localhost:8000/api/admin/models/promote -b cookies.txt \
  -d '{"name":"modernbert-security","version":"2","alias":"production"}'
curl -X POST localhost:8000/api/admin/models/reload -b cookies.txt
```

Rollback is the same call with the earlier version — artifacts are never
overwritten in MinIO.

### Run a red-team campaign

Security console → **Red Team**. Start with the **benign** suite: its pass rate
is the operational false-positive measure, and it is the number that decides
whether the gateway is deployable.

### Close the learning loop

1. Honeypot captures accumulate under **Honeypot**.
2. Novel techniques appear in the **validation queue**.
3. An analyst approves or rejects each one. *Nothing reaches training without this.*
4. `GET /admin/validation/export` emits approved rows in unified-dataset format.
5. Append them to the corpus and re-run `scripts/train_all.sh`.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| vLLM: *"NVIDIA driver is too old"* | vLLM wheel built for CUDA 13.x on a 12.x driver | Install a cu12x build: `vllm==0.10.2`. Never touch the driver — it is host-injected. |
| vLLM: `LlamaTokenizer has no attribute all_special_tokens_extended` | transformers 5.x with an older vLLM | Pin `transformers>=4.55,<5` in `/venv/vllm`. |
| Gateway `degraded`, ModernBERT missing | Not trained yet | `bash scripts/train_all.sh`, or restore from MinIO. |
| All requests ALLOW, risk always 0 | ModernBERT not loaded; rule engine only | Check `/health` → `models.modernbert.error`. |
| `502` from `/api/chat` | Gateway cannot reach vLLM | `curl localhost:8001/v1/models`; check `logs/vllm.log`. |
| Dashboard empty | No traffic yet — it is never fabricated | `python scripts/demo_traffic.py` |
| Multi-turn attacks not caught | `conversation_id` not passed, or Redis down | Check `/health` → `dependencies.redis`. |
| Analytics page 500s: `operator does not exist: json <> json` | A `json` column compared with `=`/`!=` — PostgreSQL only defines those for `jsonb` | Use `json_array_length(col) > 0`, or cast to `jsonb`. Covered by `tests/test_admin_endpoints.py`. |
| MinIO console lists buckets but spins forever when you open one | Its WebSocket (`/ws/objectManager`) rejects an upgrade whose `Origin` does not match the request `Host` — behind a reverse proxy they never match, so REST keeps working while object browsing hangs | Set `CADDY_HEADER_UP_LOCALHOST=9001` in `${WORKSPACE}/.env` and restart Caddy; it rewrites both headers to the upstream address. Note `MINIO_BROWSER_REDIRECT_URL` alone does **not** fix this. |
| Postgres won't start under `/root` | The `postgres` user cannot traverse mode-700 `/root` | Cluster lives at `/var/lib/postgresql/aisec` (already handled). |

### Logs

```
logs/gateway.log     decisions, agent errors, model loading
logs/backend.log     API + auth
logs/vllm.log        inference server
logs/train_*.log     training runs
/var/log/aisec/      postgres
```

---

## Opening it in a browser (remote instance)

Every service binds to `127.0.0.1`. Two ways to reach the UI from your own machine.

### Option A — public URL through the instance's authed edge (no SSH needed)

Open **one** URL. The frontend proxies `/api/*` to the backend on loopback, so
the browser only ever talks to a single origin:

```
http://77.29.4.22:40404/login?token=$OPEN_BUTTON_TOKEN
```

The `?token=` is needed only on the first visit — Caddy then sets an auth cookie
for the host and later requests are authorised automatically. Read the token
with `echo $OPEN_BUTTON_TOKEN`, or take it from the Vast dashboard's Open button.

| | URL |
|---|---|
| Chat + Security console | `http://77.29.4.22:40404` |
| Backend Swagger (optional) | `http://77.29.4.22:40412/docs` |
| MinIO console | `http://77.29.4.22:40419` |

All three sit behind the same auth edge and share one cookie, so the `?token=`
on the first visit covers every one of them.

### Running out of external ports

Ports are fixed when the instance is created and cannot be added later:

```bash
vast-capabilities | jq '.instance.open_ports[] | select(.in_use==false)'
```

This instance had exactly two free, taken by the console and the API. MinIO uses
the slot that belonged to **Tensorboard**, which this project does not use — it
tracks experiments in MLflow. Removing an app from `/etc/portal.yaml` also makes
its supervisor service self-skip on the next start, so nothing is left running
behind a port it can no longer be reached on. To hand the port back:

```bash
supervisorctl start tensorboard   # after restoring its portal.yaml entry
```

MLflow (`:5000`) has no external port left. Reach it over SSH (below), which is
the right answer for anything an operator uses occasionally rather than daily.

**Why same-origin, and not a separate API port.** Pointing the browser at the
backend on its own port makes every call cross-origin, so the browser sends a
CORS preflight first. Preflights carry no cookies, so the token-auth edge answers
that `OPTIONS` with 401, the real request is never sent, and the UI reports
*"Cannot reach the API server"* — with nothing in the backend log, because the
request never arrived. The Next.js rewrite in `next.config.mjs` removes the
preflight by keeping everything on one origin. WebSockets proxy through it too,
so the Live Monitor still gets real-time push.

Leave `NEXT_PUBLIC_API_URL` **empty** for this. Set it only when the API is
genuinely on another host that has no auth edge in front of it.

### Option B — SSH tunnel (nothing exposed publicly)

```bash
ssh -p $VAST_TCP_PORT_22 \
    -L 3000:127.0.0.1:3000 \
    -L 9001:127.0.0.1:9001 \
    -L 5000:127.0.0.1:5000 \
    -L 7474:127.0.0.1:7474 \
    root@77.29.4.22
```

Then open `http://localhost:3000`. This needs `NEXT_PUBLIC_API_URL=http://localhost:8000`
and a frontend rebuild. Nothing is exposed to the internet and no token is needed.

---

## Services are supervisor-managed

All four run under the instance's supervisord, so they restart on crash and
survive a disconnected shell — a plain `nohup ... &` dies with the session that
started it.

```bash
supervisorctl status | grep aisec        # aisec-vllm | -gateway | -backend | -frontend
supervisorctl restart aisec-gateway
supervisorctl tail -f aisec-gateway
```

Units live in `infrastructure/supervisor/` and are installed to
`/opt/supervisor-scripts/` and `/etc/supervisor/conf.d/`. `priority` encodes the
dependency chain: vLLM (100) → gateway (200) → backend (300) → frontend (400).

Reinstall after editing:

```bash
cp infrastructure/supervisor/*.sh   /opt/supervisor-scripts/
cp infrastructure/supervisor/*.conf /etc/supervisor/conf.d/
supervisorctl reread && supervisorctl update
```

---

## Persistence warning

On a Vast.ai instance with `workspace_is_volume: false`, **nothing survives a
recycle or destroy** — including trained models and the databases. Check:

```bash
vast-capabilities | jq '.instance.workspace_is_volume'
```

Models and datasets are mirrored to MinIO, but MinIO's own storage is on the
same container filesystem. Push code to git and copy artifacts off-box before
destroying the instance.
