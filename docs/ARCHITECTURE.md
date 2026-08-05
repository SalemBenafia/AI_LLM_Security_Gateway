# Architecture

## The problem this solves

An LLM application has a single, non-negotiable weakness: the instruction channel
and the data channel are the same channel. Anything a user (or a retrieved
document, or a tool result) can say, the model may treat as an instruction. No
amount of prompt engineering closes that gap, because the gap *is* the interface.

The usual response is a prompt filter — regex, maybe a classifier, applied to one
message. That stops the payloads you already know about, in the form you already
know them, arriving one at a time. It does not stop an attack spread across six
turns, a technique nobody has named yet, or an injection that arrives inside a
PDF the user uploaded.

This gateway is built around three claims:

1. **The unit of analysis is the conversation, not the message.** Reconnaissance,
   trust-building and payload delivery look benign individually and hostile in
   sequence.
2. **No single detector should be trusted alone.** Every layer here has a measured
   failure mode, and the architecture is designed so that one layer's failure is
   another layer's input.
3. **The response is a spectrum, not a boolean.** Allow, constrain, refuse, or
   engage with deception — each is right in different circumstances, and blocking
   everything suspicious is how you end up obstructing customers.

---

## Request path

```
 application (any OpenAI-compatible client)
        │  POST /v1/chat/completions
        ▼
┌───────────────────────────────────────────────────────────────────────┐
│                       AI  LLM  SECURITY  GATEWAY                      │
│                                                                       │
│  ┌── FAST PATH ────────────────┐   ┌── CONTEXT PATH ───────────────┐  │
│  │ Rule Engine  (regex + YARA) │   │ Memory Agent                  │  │
│  │        ↓                    │   │   Redis · PostgreSQL · Neo4j  │  │
│  │ Detection Agent (ModernBERT)│   │        ↓                      │  │
│  │        ↓                    │   │ Behaviour Agent               │  │
│  │ Intent Agent    (ModernBERT)│   │   Isolation Forest + rules    │  │
│  └─────────────┬───────────────┘   └───────────────┬───────────────┘  │
│                │      confident rule match?        │                  │
│                ├───────────── yes ─────────────────┤ (skip GPU work)  │
│                ▼                                   ▼                  │
│         Context Analysis Agent  (Qwen 2.5 1.5B + LoRA)                │
│                          │                                            │
│                          ▼                                            │
│         Sensitive Information Filter (Presidio + patterns)            │
│         Tool Permission Filter       (OPA, default-deny)              │
│                          │                                            │
│                          ▼                                            │
│         Threat Reasoning Agent  (Qwen 2.5 1.5B + LoRA)                │
│                          │                                            │
│                          ▼                                            │
│         Risk Decision Engine    (XGBoost score → OPA policy)          │
└──────────────────────────┬────────────────────────────────────────────┘
                           │
        ┌──────────┬───────┴───────┬──────────────┐
        ▼          ▼               ▼              ▼
      ALLOW      MODIFY          BLOCK        HONEYPOT
        │          │               │              │
        └────┬─────┘               │        fake AI environment
             ▼                     │        (captures technique)
     vLLM / OpenAI-compatible      │              │
             │                     │              │
             ▼                     ▼              ▼
     Gateway Output Filter ──────────────────────►│
     (prompt-leak + secret egress)                │
             │                                    ▼
             ▼                          human validation queue
        application                              │
                                                 ▼
                                     knowledge base → next training round
```

---

## Why each technology

Not everything should be an LLM. The costs differ by three orders of magnitude,
and so should the decisions about what runs where.

| Layer | Technology | Why this and not something else |
|---|---|---|
| Rule Engine | Regex + YARA | Microseconds, fully auditable, and amendable by a security team without retraining. YARA covers *structural* payloads (encodings, embedded credentials, forged chat tokens) that natural-language patterns express poorly. |
| Detection + Intent | One multi-task ModernBERT | Four heads on one encoder: one forward pass yields attack, intent, severity and confidence. Four separate transformers would cost 4× the VRAM and 4× the latency in the request path. |
| Behaviour | Isolation Forest | Attacker *behaviour* has no fixed signature to supervise against — what matters is deviation from normal sessions. Fitted on benign sessions only. |
| Context + Reasoning | Qwen 2.5 1.5B + LoRA | A classifier maps a message to a label; it cannot explain why turn 4 changes the meaning of turns 1–3, and has nothing to say about a technique it has never seen. |
| Sensitive data | Presidio + regex | Presidio's NER handles named entities; rigid machine credentials (API keys, PEM blocks, connection strings) are better and cheaper served by regex. |
| Tool authorisation | OPA (Rego) | Default-deny RBAC that an operator can change at runtime. A tool violation is a hard block that no risk score can outvote. |
| Risk score | XGBoost | Calibrates a continuous risk score from detector and content evidence. Measured: 93.7% vs a 93.6% detector-alone baseline — it buys calibration and a better precision/recall balance, not independent accuracy. |
| Enforcement | OPA (Rego) | Keeps "how risky is this?" (learned) separate from "what do we do about it?" (an operator's call). Thresholds change in seconds without retraining. |

### History belongs to the policy, not the models

Cross-conversation user history — prior violations, trust, blocked ratio —
reaches **no model**. It applies exactly once, bounded, as the decision policy's
adjustment (at most +12).

This was learned the hard way. With history in the feature vectors, an account
with three past violations had "How do I reset my password?" scored 98.5: the
content contributed nothing and a customer who once probed the assistant would
have been blocked indefinitely. History had three routes in — direct features,
the Isolation Forest, and the behaviour agent's rule score — and all three are
now closed. Past behaviour should raise scrutiny; it must not convict the next
message.

### The separation that matters most

The **risk score is learned; the action is policy**. Fusing them into one model
would make enforcement untunable without retraining and would leave a blocked
customer with no auditable reason. XGBoost answers an empirical question. Rego
answers a business one.

---

## Measured behaviour, including the parts that disappoint

Numbers that are not measured are not claimed. Full detail in
[`docs/EVALUATION.md`](EVALUATION.md).

| Component | Metric | Value |
|---|---|---|
| ModernBERT | attack F1 (macro, 10-class, held-out) | **0.937** |
| ModernBERT | binary precision / recall | 0.918 / 0.945 |
| ModernBERT | false-positive rate | 8.6% |
| XGBoost | binary accuracy (held-out) | **0.937** |
| XGBoost | vs. detector-alone baseline | 0.936 → **+0.05 points** |
| Isolation Forest | attack-session outlier rate | 13.2% (at 6% benign contamination) |
| Qwen LoRA | novel-attack detection (OOD) | **5 / 5** |
| Qwen LoRA | benign specificity (OOD) | **1 / 5** ← known weakness |

### The reasoning agent's limitation, and the architectural response

The Qwen LoRA reaches training loss 0.0 and token accuracy 1.0. Those numbers are
meaningless: the training targets are generated from a finite set of scenario
archetypes and the model memorises them. Measured on held-out conversations it
had never seen, it catches every novel attack — and flags four in five ordinary
support conversations as threats too.

Rebalancing the conversation corpus from 20% to 47% benign improved decision
agreement (0.60 → 0.70) but did not fix specificity. A 1.5B model fine-tuned on
templated data learns the template, not the judgement.

So the architecture does not rely on it being right. **The reasoning agent cannot
unilaterally escalate.** Flipping a request that every other detector considered
benign requires either corroboration from an independent signal (a rule hit, a
tool violation, a PII finding, a behavioural anomaly, or ≥0.35 classifier attack
probability) or an unambiguous ≥85 risk assertion. See `_has_corroboration` in
[`app/agents/reasoning.py`](../ai-security-service/app/agents/reasoning.py).

This is the design principle stated at the top, applied honestly to our own
component: no single detector is trusted alone — including the one we built.

What would actually fix it is real data. The honeypot loop exists for exactly
that, and analyst-approved captures are the intended replacement for the
templated conversations.

---

## Data flow and storage

| Store | Holds | Why |
|---|---|---|
| **PostgreSQL** | users, conversations, security events, policies, validation queue, model metadata | Relational, queryable, transactional. Every dashboard number is a SQL aggregate over `sec_events`. |
| **Redis** | hot conversation state, user risk counters, rate limits | The memory agent reads it on every request; TTL-bounded. |
| **Neo4j** | attack → technique → target, and technique → defence relations | "Which defences cover the techniques we've actually observed?" is a graph traversal, not a join. |
| **MinIO** | model weights, LoRA adapters, tokenizers, datasets, scalers, reports | Versioned object storage; nothing is ever overwritten. |
| **MLflow** | experiments, metrics, model registry, stage aliases | Promotion is an alias change, so rollback is instant. |

---

## Failure behaviour

Every dependency is optional at startup and the health endpoint reports the
truth. A gateway that refuses to boot because one classifier is missing leaves
the application it protects with *no* protection.

| Missing | Consequence |
|---|---|
| ModernBERT | Rule engine still enforces; health reports `degraded`. |
| Qwen LoRA | Reasoning falls back to a deterministic rationale assembled from the evidence — never an empty explanation. |
| XGBoost | Transparent weighted-sum fallback over the same evidence; the finding says so. |
| OPA | Python fallback mirrors the Rego, pinned by `tests/test_opa_parity.py`. |
| Redis | Conversation memory degrades to single-turn; multi-turn detection is lost and reported. |
| PostgreSQL | Requests still decided; event logging fails and the failure count surfaces on `/health`. |

---

## Security properties

- The gateway binds to **loopback only**. The browser never holds a credential
  that reaches it; the backend proxies with a service key.
- Sessions are **HttpOnly cookies**, not `localStorage`. This application's entire
  subject matter is injection; shipping an XSS-exfiltrable token would be absurd.
- Honeypot artefacts are **inert by construction** — fake keys carry an `INVALID`
  marker so a leaked one can never be mistaken for a live credential.
- Nothing captured by the honeypot reaches training without **analyst approval**.
  That queue is what stops an attacker from poisoning the next model by feeding
  the honeypot deliberately mislabelled input.
- Secret previews in the event log are **masked** — logging a detected credential
  in full just moves the leak.
- The chat client is **blind to the security layer**. An attacker who can see the
  verdict can binary-search past it.
