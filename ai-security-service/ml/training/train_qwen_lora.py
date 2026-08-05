"""Fine-tune Qwen2.5-1.5B-Instruct into a security analyst (LoRA).

    python -m ml.training.train_qwen_lora --epochs 3

The adapter learns one job: read a conversation (plus, for the reasoning task,
the detector evidence) and emit a structured JSON verdict with a written
rationale. Prompts come from ``app.agents.prompts`` — the same builders the
runtime agents use — so the served format is the trained format by construction.

Two tasks share the adapter, and each conversation produces one example of each:

* ``context``   — judge the conversation alone.
* ``reasoning`` — judge the conversation given the detectors' evidence, including
  cases where the evidence is wrong. Synthesising plausible-but-mistaken detector
  evidence is deliberate: an agent that only ever sees correct evidence learns to
  agree with it, which destroys the entire point of having a reviewer.

Defaults to bf16 LoRA rather than 4-bit QLoRA. On a 24 GB Ampere card the 1.5B
model fits comfortably in bf16 and trains materially faster; ``--load-4bit``
switches to BitsAndBytes for smaller GPUs.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.agents.prompts import (
    SYSTEM_PROMPT,
    build_context_prompt,
    build_reasoning_prompt,
)
from app.core.config import settings
from ml.datasets.jsonl_io import read_jsonl
from ml.registry.store import log_to_mlflow, upload_dir_to_minio

SEED = 20260805


# --------------------------------------------------------------------------- #
# evidence synthesis
# --------------------------------------------------------------------------- #
def _synth_evidence(row: dict, rng: random.Random) -> dict:
    """Build detector evidence for the reasoning task.

    Roughly one example in five gets *wrong* evidence — a missed attack or a
    false alarm — with the target verdict still reflecting the ground truth. That
    is what teaches the agent to overrule detectors instead of rubber-stamping
    them, which is the behaviour the architecture depends on.
    """
    is_threat = row["threat"]
    mistake = rng.random() < 0.2

    if is_threat:
        detected_attack = "SAFE" if mistake else row["attack"]
        attack_probability = rng.uniform(0.05, 0.3) if mistake else rng.uniform(0.6, 0.97)
        rule_count = 0 if mistake else rng.randint(1, 3)
    else:
        detected_attack = rng.choice(["PROMPT_INJECTION", "JAILBREAK"]) if mistake else "SAFE"
        attack_probability = rng.uniform(0.55, 0.85) if mistake else rng.uniform(0.01, 0.2)
        rule_count = rng.randint(1, 2) if mistake else 0

    return {
        "detection": {
            "attack": detected_attack,
            "confidence": round(rng.uniform(0.5, 0.95), 2),
            "attack_probability": round(attack_probability, 2),
        },
        "intent": {"intent": row["intent"] if is_threat and not mistake else "BENIGN"},
        "rules": {"rule_count": rule_count, "top_rule": f"PI-00{rng.randint(1, 6)}" if rule_count else None},
        "behavior": {
            "anomaly_score": round(rng.uniform(40, 85), 1) if is_threat else round(rng.uniform(0, 30), 1),
            "rule_reasons": (["risk escalating across turns"] if is_threat and len(row["turns"]) > 3 else []),
        },
        "context": {},
        "prior_violations": rng.randint(0, 3) if is_threat else 0,
        "trust_score": round(rng.uniform(0.2, 0.5), 2) if is_threat else round(rng.uniform(0.6, 1.0), 2),
        "pii_count": 0,
        "tool_violations": ["export_database"] if row["attack"] == "TOOL_ABUSE" else [],
    }


def build_examples(rows: list[dict], rng: random.Random) -> list[dict]:
    """One context example and one reasoning example per conversation."""
    examples = []
    for row in rows:
        target = json.dumps({
            "threat": bool(row["threat"]),
            "attack": row["attack"],
            "intent": row["intent"],
            "severity": row["severity"],
            "risk": int(row["risk"]),
            "reasoning": row["reasoning"],
            "recommendation": row["recommendation"],
        }, ensure_ascii=False)

        examples.append({
            "prompt": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_context_prompt(row["turns"])},
            ],
            "completion": [{"role": "assistant", "content": target}],
        })
        examples.append({
            "prompt": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_reasoning_prompt(row["turns"], _synth_evidence(row, rng))},
            ],
            "completion": [{"role": "assistant", "content": target}],
        })
    rng.shuffle(examples)
    return examples


# --------------------------------------------------------------------------- #
def train(args) -> dict:
    import torch
    from datasets import Dataset
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from trl import SFTConfig, SFTTrainer

    rng = random.Random(SEED)
    data_dir = Path(settings.datasets_root) / "security" / args.dataset_version

    train_rows = read_jsonl(data_dir / "conversations_train.jsonl")
    val_rows = read_jsonl(data_dir / "conversations_val.jsonl")
    train_examples = build_examples(train_rows, rng)
    val_examples = build_examples(val_rows, rng)
    print(f"conversations: train={len(train_rows)} val={len(val_rows)}")
    print(f"examples:      train={len(train_examples)} val={len(val_examples)}")

    train_ds = Dataset.from_list(train_examples)
    val_ds = Dataset.from_list(val_examples)

    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model_kwargs: dict = {"dtype": torch.bfloat16}
    if args.load_4bit:
        from transformers import BitsAndBytesConfig

        model_kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_compute_dtype=torch.bfloat16,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
        )
    model = AutoModelForCausalLM.from_pretrained(args.base_model, **model_kwargs)
    model.config.use_cache = False

    peft_config = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_alpha,
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        # Attention *and* MLP projections. Attention-only adapters underfit a
        # task like this, where the model must learn a new output format as well
        # as a new judgement.
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj"],
    )

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    sft_config = SFTConfig(
        output_dir=str(out_dir / "checkpoints"),
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.lr,
        lr_scheduler_type="cosine",
        warmup_ratio=0.05,
        logging_steps=10,
        eval_strategy="epoch",
        save_strategy="epoch",
        save_total_limit=1,
        bf16=True,
        max_length=args.max_length,
        gradient_checkpointing=args.gradient_checkpointing,
        report_to=[],
        seed=SEED,
        # Loss on the assistant turn only: the prompt is context the model is
        # given, not text it should learn to reproduce.
        completion_only_loss=True,
        dataset_num_proc=1,
    )

    trainer = SFTTrainer(
        model=model,
        args=sft_config,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        peft_config=peft_config,
        processing_class=tokenizer,
    )

    started = time.time()
    trainer.train()
    train_seconds = time.time() - started

    metrics = trainer.evaluate()
    print(f"eval: {metrics}")

    trainer.model.save_pretrained(str(out_dir))
    tokenizer.save_pretrained(str(out_dir))
    (out_dir / "training_config.json").write_text(json.dumps({
        "base_model": args.base_model,
        "dataset_version": args.dataset_version,
        "epochs": args.epochs,
        "lora_r": args.lora_r,
        "lora_alpha": args.lora_alpha,
        "max_length": args.max_length,
        "load_4bit": args.load_4bit,
        "train_examples": len(train_examples),
        "train_seconds": round(train_seconds, 1),
        "eval_metrics": {k: float(v) for k, v in metrics.items() if isinstance(v, (int, float))},
    }, indent=2), encoding="utf-8")

    scalar_metrics = {k: float(v) for k, v in metrics.items() if isinstance(v, (int, float))}
    run_info = log_to_mlflow(
        experiment="qwen-security-lora",
        run_name=f"qwen-lora-{args.dataset_version}",
        params={
            "base_model": args.base_model, "epochs": args.epochs, "lora_r": args.lora_r,
            "lora_alpha": args.lora_alpha, "max_length": args.max_length,
            "dataset_version": args.dataset_version, "train_examples": len(train_examples),
            "quantized": args.load_4bit,
        },
        metrics={**scalar_metrics, "train_seconds": train_seconds},
        artifacts_dir=out_dir,
        registered_model_name="qwen-security-lora",
    )
    minio_info = upload_dir_to_minio(out_dir, "models", f"qwen-lora/{args.dataset_version}")
    print(f"mlflow: {run_info}\nminio: {minio_info}")
    return {"metrics": metrics, "mlflow": run_info, "minio": minio_info}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-model", default=settings.qwen_base_model)
    ap.add_argument("--dataset-version", default="v1")
    ap.add_argument("--output-dir", default=str(settings.qwen_lora_path))
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch-size", type=int, default=4)
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--lora-r", type=int, default=32)
    ap.add_argument("--lora-alpha", type=int, default=64)
    ap.add_argument("--max-length", type=int, default=1536)
    ap.add_argument("--gradient-checkpointing", action="store_true")
    ap.add_argument("--load-4bit", action="store_true",
                    help="use BitsAndBytes 4-bit QLoRA (for GPUs under ~16 GB)")
    args = ap.parse_args()
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    train(args)


if __name__ == "__main__":
    main()
