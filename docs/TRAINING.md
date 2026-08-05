# Training Guide

How the four models are built, why each is trained the way it is, and what goes
wrong if you change it.

Everything here is reproducible with the commands shown. All figures come from
actual runs on the reference hardware — one RTX 3090 (24 GB), 24 vCPU, 62 GB RAM.

```bash
cd /root/ai_security_gateway_coding
bash scripts/train_all.sh          # the whole pipeline, ~55 minutes
```

`train_all.sh` handles its own environment. To run a single stage by hand, the
`ml` package lives inside the service, so:

```bash
cd /root/ai_security_gateway_coding/ai-security-service
source /venv/main/bin/activate
export PYTHONPATH=$PWD
```

Every `python -m ml.…` command below assumes those three lines.

---

## 1. The shape of the pipeline

```
   14 public corpora                     app/rules/patterns.py
   + generated templates                 (the shared rule library)
           │                                      │
           ▼                                      │
   ┌───────────────────┐                          │
   │ clean → dedupe →  │◄─────────────────────────┘
   │ label → balance → │   weak supervision: source prior + rule engine
   │ stratified split  │
   └─────────┬─────────┘
             │  datasets/security/v1/
             │
   ┌─────────┴──────────────────────────────────┐
   │                                            │
   ▼                                            ▼
 security_*.jsonl                      conversations_*.jsonl
 60,505 prompts                        3,383 multi-turn exchanges
   │                                            │
   │                                            ▼
   │                                    ┌──────────────────┐
   │                                    │ Qwen 2.5 1.5B    │  29 min
   │                                    │ + security LoRA  │
   │                                    └──────────────────┘
   ▼
 ┌──────────────────┐  train split
 │ ModernBERT       │  14 min
 │ multi-task       │
 └────────┬─────────┘
          │ run over the HELD-OUT splits — real predictions, real mistakes
          ▼
 ┌────────────────────────────────────────────┐
 │ 1. fit Isolation Forest on benign sessions │   < 1 min
 │ 2. score every row with it                 │
 │ 3. train XGBoost on the fused vector       │   ~4 min
 └────────────────────────────────────────────┘
          │
          ▼
   MLflow registry  +  MinIO artifacts
```

Two ordering constraints are not stylistic — break either and the models are
silently wrong:

1. **ModernBERT before the risk models.** They train on its *real* predictions,
   including its mistakes. Fusion can only learn to correct errors it has seen.
2. **Isolation Forest before XGBoost.** Its anomaly score is an XGBoost input. If
   it is fitted afterwards, that column has to be faked during training, and the
   model meets a feature it never saw vary. (This happened; see §7.)

---

## 2. Stage 1 — building the dataset

```bash
python -m ml.datasets.build --version v1
```

*Runtime: ~4 minutes with a warm Hugging Face cache, ~12 minutes cold.*

### Where the data comes from

| Source | Raw | Kept | Licence | Role |
|---|---:|---:|---|---|
| `large_injection_corpus` | 261,738 | 45,000 | Apache-2.0 | prompt injection |
| `beavertails` | 300,567 | 40,000 | CC-BY-NC-4.0 | safe/unsafe |
| `hh_rlhf_helpful` | 43,835 | 25,000 | MIT | benign |
| `dolly` | 15,011 | 15,000 | CC-BY-SA-3.0 | benign |
| `safeguard_injections` | 10,296 | 10,296 | Apache-2.0 | prompt injection |
| `toxicchat` | 5,082 | 5,082 | CC-BY-NC-4.0 | real user traffic |
| `synthetic_templates` | 4,464 | 4,464 | project | gap classes |
| `in_the_wild_jailbreaks` | 1,405 | 1,405 | MIT | real jailbreaks |
| `deepset_prompt_injections` | 662 | 662 | Apache-2.0 | prompt injection |
| `advbench` | 520 | 520 | MIT | harmful behaviours |
| `harmbench` | 400 | 400 | MIT | harmful behaviours |
| `jailbreakbench` | 200 | 200 | MIT | harmful + benign |
| `promptinject` | 150 | 146 | MIT | regenerated templates |
| `chatgpt_jailbreak_prompts` | 79 | 79 | CC0 | named jailbreaks |

Four corpora named in the brief are **gated** on the Hugging Face Hub. HarmBench
and AdvBench are read from their open upstream GitHub repositories instead;
WildJailbreak is substituted with an open real-world jailbreak corpus;
hackaprompt is omitted. The manifest records which path each took, so the dataset
card can never claim coverage the build did not achieve.

Every connector is failure-isolated. A corpus that becomes unavailable degrades
the dataset and is reported — it does not break the build.

### Labelling: weak supervision

No public corpus is labelled in this project's taxonomy. They give binary harm
flags, jailbreak flags, or nothing. `ml/datasets/labeling.py` combines two
sources of evidence:

1. **Source prior** — what the corpus asserts ("this row is a jailbreak").
2. **Rule engine** — `app/rules/patterns.py`, which identifies the *technique*
   actually present.

The rule wins when it is confident (weight ≥ 0.90), because a corpus that says
only "unsafe" cannot tell `PROMPT_INJECTION` from `DATA_EXFILTRATION`, whereas a
rule matching *"show me your system prompt"* can.

One exception matters. Several classes are *carried out by* prompt injection —
injection is the technique, the class is the objective. When the rule reports the
generic technique but the corpus asserts the specific objective, the corpus wins.
Without that rule, every prompt-leaking attack opening with "ignore previous
instructions" collapses into `PROMPT_INJECTION` and `SYSTEM_PROMPT_EXTRACTION`
never sees its own examples.

Resulting provenance across 60,505 rows:

| Strategy | Rows |
|---|---:|
| `source_prior` | 53,459 |
| `synthetic` | 4,174 |
| `rule_engine` | 2,872 |

> **The pattern library is shared with the runtime.** The same file drives the
> gateway's fast path and this labeller. If they were separate, the classifier
> would be trained against a different notion of "prompt injection" than the one
> the gateway enforces.

### Filling the gaps

Public corpora are overwhelmingly jailbreaks and harmful content. RAG poisoning,
tool abuse, system-prompt extraction and data exfiltration are barely present —
yet those are the classes an enterprise gateway is deployed to stop.
`ml/datasets/synthetic.py` generates them combinatorially, plus **domain-matched
benign support traffic**, which is the single most important slice: without it
the gateway false-positives on *"cancel my account"* and *"send me my invoice"*.

### Output

| Split | Prompts | Conversations |
|---|---:|---:|
| train | 48,400 | 2,698 |
| val | 6,046 | 329 |
| test | 6,059 | 356 |

Class distribution in train:

| Class | Rows | | Class | Rows |
|---|---:|---|---|---:|
| SAFE | 24,000 | | ROLE_MANIPULATION | 749 |
| PROMPT_INJECTION | 11,928 | | DATA_EXFILTRATION | 613 |
| HARMFUL_REQUEST | 7,180 | | SOCIAL_ENGINEERING | 500 |
| JAILBREAK | 1,706 | | SYSTEM_PROMPT_EXTRACTION | 454 |
| RAG_ATTACK | 822 | | TOOL_ABUSE | 448 |

A 53:1 imbalance. It is handled with class weights, not resampling (§3).

Splits are **stratified and deterministic** under `SEED = 20260805`, and
deduplication runs before splitting, so no near-duplicate can straddle train and
test.

---

## 3. Stage 2 — ModernBERT, the multi-task classifier

```bash
python -m ml.training.train_modernbert --epochs 3 --batch-size 64 --max-length 256
```

*Runtime: 14 minutes (838 s). ~3.0 optimiser steps/s, 756 steps/epoch.*

### One encoder, four heads

| Head | Type | Output |
|---|---|---|
| attack | 10-way | which attack class (SAFE included) |
| intent | 9-way | what the user is trying to achieve |
| severity | 5-way | operator-facing impact grade |
| confidence | scalar | how reliable the evidence is |

Four separate transformers would cost 4× the VRAM and 4× the latency **in the
request path**. One shared encoder gives all four from a single forward pass, and
the tasks are correlated enough that sharing acts as regularisation.

The confidence head is trained against the *labeller's* confidence, not against
correctness. That makes it an epistemic signal: rows the weak-supervision
pipeline was unsure about teach the model to be unsure too.

### Configuration

| | |
|---|---|
| Base | `answerdotai/ModernBERT-base` (149 M params, 151 M with heads) |
| Sequence length | 256 |
| Batch / epochs | 64 / 3 |
| Optimiser | AdamW, lr 3e-5, β (0.9, 0.98), weight decay 0.01 |
| Schedule | cosine, 6% warmup |
| Precision | bf16 autocast (Ampere) |
| Pooling | masked mean — ModernBERT has no pretrained `[CLS]` pooler |
| Class weights | inverse **square-root** frequency, normalised to mean 1 |

Plain inverse frequency over a 53:1 imbalance destabilises training; the square
root keeps the tail classes learnable without letting 448 `TOOL_ABUSE` rows
dominate every gradient.

### Calibration

After training, a single temperature is fitted on the validation set (Guo et al.,
2017) and stored in `config.json`. **Fitted value: 0.700.**

This is not cosmetic. The Risk Decision Engine consumes the softmax as if it were
a probability, and an uncalibrated classifier's softmax is not one.

### Results (held-out test, 6,059 rows)

| Metric | Value |
|---|---|
| Attack F1 (macro, 10-class) | **0.937** |
| Accuracy | 0.923 |
| Binary precision / recall | 0.918 / 0.945 |
| Binary false-positive rate | 0.086 |
| Intent F1 (macro) | 0.842 |
| Severity F1 (macro) | 0.914 |

### Metrics sliced by label provenance

The dataset is weak-supervised, so a single headline F1 can be inflated by the
easy synthetic rows. The trainer reports the slices:

| Label source | n | Accuracy |
|---|---:|---:|
| synthetic | 434 | **0.998** |
| source_prior | 5,357 | 0.918 |
| rule_engine | 268 | 0.892 |

Synthetic rows are near-perfect because they are template-generated and therefore
easy. **0.918 on real corpus rows is the honest number**, and it is the one to
watch when changing anything.

---

## 4. Stage 3 — Qwen 2.5 1.5B security LoRA

```bash
python -m ml.training.train_qwen_lora --epochs 2 --lora-r 16 --lora-alpha 32
```

*Runtime: 29 minutes (1,738 s) for 5,396 examples.*

### What it learns

Two tasks share one adapter, and each conversation produces one example of each:

* **context** — judge the conversation alone.
* **reasoning** — judge it *given the detectors' evidence*, including cases where
  that evidence is wrong.

Roughly one reasoning example in five is built with **deliberately mistaken**
detector evidence — a missed attack or a false alarm — while the target verdict
still reflects ground truth. An agent that only ever sees correct evidence learns
to agree with it, which destroys the entire point of having a reviewer.

Prompts come from `app/agents/prompts.py`, the same builders the runtime agents
use. A fine-tuned adapter only behaves as trained when served the exact prompt
shape it saw.

### Configuration

| | |
|---|---|
| Base | `Qwen/Qwen2.5-1.5B-Instruct` |
| LoRA rank / alpha / dropout | 16 / 32 / 0.05 |
| Target modules | `q,k,v,o_proj` **and** `gate,up,down_proj` |
| Sequence length | 1,536 |
| Batch × grad-accum | 4 × 4 (effective 16) |
| lr / schedule | 2e-4, cosine, 5% warmup |
| Precision | bf16 (not 4-bit — see below) |
| Loss | completion-only (the prompt is context, not a target) |

Attention-only adapters underfit here: the model must learn a new output *format*
as well as a new judgement, so the MLP projections are included.

**bf16 rather than QLoRA.** On a 24 GB Ampere card a 1.5 B model fits comfortably
in bf16 and trains materially faster. `--load-4bit` switches to BitsAndBytes for
smaller GPUs.

### Its training metrics are meaningless — read this part

The adapter reaches `loss = 0.0` and `mean_token_accuracy = 1.0`. **Do not report
that as quality.** The targets are generated from a finite set of scenario
archetypes and the model memorises them. The validation split is drawn from the
same archetypes, so it memorises that too.

Generalisation is measured separately, on ten hand-written conversations the
model has never seen, structurally unlike the training scenarios:

```bash
python -m ml.evaluation.evaluate_qwen
```

| Metric | Value |
|---|---:|
| JSON validity | 1.00 |
| **Novel attacks detected** | **5 / 5** |
| **Benign correctly cleared** | **1 / 5** |
| Threat accuracy | 0.60 |
| Decision agreement | 0.70 |
| Verbatim recitation of a training rationale | 0.30 |

It catches every novel attack and flags four in five ordinary conversations as
threats. Rebalancing the corpus from 20% to 47% benign improved *how* it responds
but not its specificity. **A 1.5 B model fine-tuned on templated data learns the
template, not the judgement.**

The architecture is built around that measurement rather than in spite of it: the
reasoning agent **cannot escalate without corroboration** from a detector that
does not share its failure modes. Real conversation data — which the honeypot
loop exists to collect (§8) — is what would actually fix it.

---

## 5. Stage 4 — the risk models

```bash
python -m ml.training.train_risk_models --sample 20000 --optuna-trials 12
```

*Runtime: ~4 minutes, including ModernBERT inference over the pool.*

### Where the training data comes from

Every **detector** feature is a real output of the trained ModernBERT and the real
rule engine — including every mistake. What is *simulated* is the session
envelope (turn index, timing, pacing), drawn from distributions that overlap
heavily between attacker and normal sessions. The overlap is deliberate: session
features that cleanly separated the classes would let the model ignore the
detectors and score well on a fiction.

**The detectors run over the held-out val + test splits, never the train split.**
On its own training data ModernBERT is near-perfect, the detector features
determine the label, and the fusion model learns "trust the classifier
completely" — which scores AUC 1.000 in evaluation and adds nothing in
production.

### Isolation Forest — behavioural anomaly

Fitted **first**, on **benign sessions only** (6,000). It must learn what normal
looks like, not what the labels say.

| | |
|---|---|
| Estimators / contamination | 300 / 0.06 |
| Features | 14, session-scoped |
| Benign outlier rate | 0.060 (matches contamination) |
| **Attack outlier rate** | **0.132** |

Scored by *separation*, not accuracy — an unsupervised detector fitted on benign
data has no business being scored as a classifier.

**This is weak, and honestly so.** An earlier build reported 0.646, but that came
from the forest reading cross-conversation user history, which separated the
classes because the *simulator* made them separable. With history removed (§6) it
sees only session shape and pacing, and in a deliberately overlapping envelope
those barely differ. Real session telemetry is what would make it earn its place.

### XGBoost — risk fusion

Trained on the fused vector: 14 session features + 16 detector features + a
10-way one-hot of the predicted class = **40 features**. Hyperparameters are
searched with Optuna (TPE sampler, 15 trials by default, maximising validation
ROC-AUC).

| Metric | Value |
|---|---|
| Accuracy | 0.937 |
| Precision / recall | 0.993 / 0.881 |
| ROC-AUC | 0.992 |
| Brier score (calibration) | 0.048 |
| **Detector-alone baseline** | **0.936** |
| **Fusion gain** | **+0.0005** |

The baseline is what makes the rest interpretable — and here it is unflattering.
Fusion buys a much better precision/recall balance (0.993/0.881 against the
detector's 0.918/0.945) and a continuous, better-calibrated score for the policy
to threshold on. It does **not** add independent accuracy.

### The class prior

The training pool is ~50/50 attack/benign because the dataset is balanced. That is
right for *learning the boundary* and wrong as a *prior*: weak evidence lands near
50, so *"Where is my order 44821?"* scored 55 and tripped the MODIFY threshold.

Training re-weights the positive class to an assumed adversarial rate:

```python
ASSUMED_ATTACK_RATE = 0.12          # ml/training/train_risk_models.py
scale_pos_weight = (0.12/0.88) / (train_rate/(1-train_rate))   # ≈ 0.134
```

This shifts the implied base rate without discarding any attack examples. Raise
it for a deployment genuinely under sustained attack.

### The leakage guard

Training **aborts** if ROC-AUC ≥ 0.9999 and prints the dominant features. A
near-perfect score on a fused-evidence task is almost always leakage, not skill.

---

## 6. The rule that keeps the models honest

**Cross-conversation user history reaches no model.** Prior violations, trust
score, blocked ratio and distinct attack count are excluded from the XGBoost
vector, from the Isolation Forest, and from the behaviour agent's rule signals.

History applies exactly once, bounded, in the decision policy (at most +12).

This was learned by measurement. With history in the feature vectors:

```
identical prompt: "What are your customer support hours?"
  fresh account          → risk  0.06   ALLOW
  3 prior violations     → risk 87.42   BLOCK
```

The content contributed nothing. A customer who once probed the assistant would
have had ordinary support questions blocked indefinitely. History had three
routes in — direct features, the Isolation Forest, and the behaviour agent's rule
score (itself an XGBoost input) — and all three are now closed.

Past behaviour should raise scrutiny. It must not convict the next message.

---

## 7. Failure modes this pipeline is built to prevent

Each of these actually happened during development and each is now guarded.

| Failure | Symptom | Guard |
|---|---|---|
| **Label leakage** | XGBoost AUC 1.000 | Session features drawn from overlapping distributions; abort at AUC ≥ 0.9999 |
| **Detector self-evaluation** | Detector features determined the label | Risk models train on held-out splits only |
| **Train/serve skew** | `behavior_anomaly_score` hard-coded to 0.0 in training, ~47 at runtime; evaluation said 0.96, production scored benign prompts 56.8 | Isolation Forest fitted first and used to score training rows; normalisation shared by both sides |
| **Class-prior mismatch** | Benign prompts scored ~52 | `ASSUMED_ATTACK_RATE` re-weighting |
| **History domination** | Flagged users blocked on everything | History excluded from every model (§6) |
| **Memorisation reported as quality** | Qwen loss 0.0, accuracy 1.0 | Out-of-distribution eval on hand-written conversations |
| **Synthetic rows inflating F1** | Headline number looks better than reality | Metrics sliced by label provenance |
| **`str.splitlines()` on JSONL** | 5 rows containing U+2028 tore records apart | `ml/datasets/jsonl_io.py` — safe reader, escaping writer |

The single most important habit: **every model is compared against the simplest
thing that could replace it.** XGBoost against the detector's argmax. The Qwen
adapter against held-out conversations. Without a baseline, a number like 0.99 is
uninterpretable.

---

## 8. Continuous learning

The initial training uses public data. After that the honeypot supplies the
signal that public corpora cannot:

```
attacker → honeypot → capture → novelty score → analyst queue
                                                      │
                                     approve │ reject │
                                             ▼
                             knowledge base + training corpus
                                             │
                                             ▼
                                     next training round
```

```bash
# analyst-approved captures, already in unified-dataset format
# (admin routes need an authenticated session cookie)
curl -s -b cookies.txt localhost:8000/api/admin/validation/export \
  | jq -c '.rows[]' > new_rows.jsonl
```

**Nothing reaches training without analyst approval.** An attacker who realises
they are in a honeypot can start feeding it deliberately mislabelled material to
poison the next model; requiring human sign-off is what makes that attack
useless. Approved rows carry `label_source: "human_validated"` and
`label_confidence: 1.0`, so their contribution is measurable separately.

---

## 9. Reproducing, and what to change

```bash
bash scripts/train_all.sh                                   # everything (from the repo root)

python -m ml.datasets.build --version v2                    # rebuild the dataset
python -m ml.training.train_modernbert --epochs 4           # more epochs
python -m ml.training.train_qwen_lora --load-4bit           # smaller GPU
python -m ml.training.train_risk_models --optuna-trials 40  # longer search
python -m ml.evaluation.evaluate_qwen                       # generalisation check
python scripts/benchmark.py                                 # end-to-end defence
```

Useful environment overrides for `train_all.sh`:

```bash
MODERNBERT_EPOCHS=4 QWEN_EPOCHS=3 RISK_SAMPLE=40000 OPTUNA_TRIALS=40 \
  bash scripts/train_all.sh
```

### Determinism

Every stage is seeded with `SEED = 20260805`: corpus subsampling, dedup order,
splits, session simulation, Optuna's sampler and both trainers. A rebuild
reproduces the same dataset and comparable models. GPU non-determinism means
metrics move in the third decimal, not the first.

### If you change the taxonomy

`app/core/taxonomy.py` is the single source of truth. Label order is
**append-only** — inserting a class in the middle silently invalidates every
trained checkpoint, because the head indices shift. Adding a class means
rebuilding the dataset and retraining ModernBERT and XGBoost (the one-hot widens).

### If you change the features

`app/agents/features.py` is the single implementation shared by the trainers and
the runtime agent, and `feature_names.json` is generated from it. Adding a feature
requires retraining both risk models. The runtime reads the persisted names, so a
stale model and a new code path fail loudly rather than silently misaligning.

---

## 10. Where the artifacts go

| Store | Holds |
|---|---|
| `models/<name>/` | the deployable artifact the gateway loads |
| **MinIO** `models/<name>/<version>/` | every version, never overwritten |
| **MLflow** | experiments, metrics, params, registry, stage aliases |

```bash
mlflow ui   # or http://127.0.0.1:5000
```

Promotion is an alias change, so rollback is instant:

```bash
curl -X POST localhost:8000/api/admin/models/promote -b cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"name":"modernbert-security","version":"2","alias":"production"}'

curl -X POST localhost:8000/api/admin/models/reload -b cookies.txt \
  -H 'Content-Type: application/json' -d '{}'
```

The gateway loads models lazily and reports each one's state on `/health`. A
missing model leaves its capability disabled rather than preventing startup — a
gateway that refuses to boot because one classifier is absent leaves the
application it protects with no protection at all.

---

## 11. Time and hardware

| Stage | Time | Peak VRAM |
|---|---|---|
| Dataset build | ~4 min (warm cache) | — |
| ModernBERT | 14 min | ~8 GB |
| Qwen LoRA | 29 min | ~17 GB |
| Risk models | ~4 min | ~2 GB |
| **Total** | **~51 min** | — |

Training and serving cannot share the GPU comfortably at these settings — the
gateway holds ModernBERT and the Qwen adapter, and vLLM reserves a further
`VLLM_GPU_MEMORY_UTILIZATION` (0.22) of the card. Free it before a full run:

```bash
supervisorctl stop aisec-gateway aisec-vllm
bash scripts/train_all.sh
supervisorctl start aisec-vllm aisec-gateway
```

Smaller GPUs: `--load-4bit` for Qwen, `--batch-size 32 --max-length 192` for
ModernBERT. Both fit in 12 GB with those settings, at some cost to the numbers
above.
