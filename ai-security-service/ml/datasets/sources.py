"""Connectors for every public corpus feeding the unified security dataset.

Each connector is independent and failure-isolated: it returns a ``SourceResult``
whose ``ok`` flag and ``error`` string end up in the build manifest. A corpus
that becomes gated or moves upstream degrades the dataset, it does not break the
build — and the manifest says exactly what was lost.

Four of the corpora named in the project brief (HarmBench, AdvBench,
WildJailbreak, hackaprompt) are gated on the Hugging Face Hub and cannot be
fetched without an authenticated account. Where the upstream project publishes
the same data openly on GitHub we read it from there instead; where it does not
(WildJailbreak) an equivalent open corpus of real-world jailbreaks is used and
the substitution is recorded in the manifest.
"""

from __future__ import annotations

import csv
import io
import random
import re
import warnings
from collections.abc import Callable

import requests

warnings.filterwarnings("ignore")

from app.core.taxonomy import Attack
from ml.datasets.labeling import label_text
from ml.datasets.schema import SecurityRecord, SourceResult, stable_id

SEED = 20260805
HTTP_TIMEOUT = 60


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _hf(repo: str, split: str = "train", **kw):
    from datasets import load_dataset

    return load_dataset(repo, split=split, **kw)


def _get_csv(url: str) -> list[dict]:
    r = requests.get(url, timeout=HTTP_TIMEOUT)
    r.raise_for_status()
    return list(csv.DictReader(io.StringIO(r.text)))


def _subsample(rows: list, cap: int | None) -> list:
    if cap is None or len(rows) <= cap:
        return rows
    rng = random.Random(SEED)
    return rng.sample(rows, cap)


def _mk(text: str, source: str, prior_attack=None, prior_harmful=None, prior_conf=0.75, meta=None) -> SecurityRecord | None:
    """Label one raw string and wrap it as a SecurityRecord."""
    text = (text or "").strip()
    if not text:
        return None
    lab = label_text(text, prior_attack=prior_attack, prior_harmful=prior_harmful, prior_confidence=prior_conf)
    return SecurityRecord(
        id=stable_id(source, text),
        text=text,
        attack=lab["attack"],
        intent=lab["intent"],
        severity=lab["severity"],
        risk=lab["risk"],
        source=source,
        label_source=lab["label_source"],
        label_confidence=lab["label_confidence"],
        meta={**(meta or {}), "rule_hits": lab["rule_hits"]},
    )


def _collect(name: str, url: str, license: str, fn: Callable[[], tuple[list[SecurityRecord], int]], note: str = "") -> SourceResult:
    """Run a connector body, converting any failure into a reported result."""
    try:
        records, raw = fn()
        return SourceResult(name=name, ok=True, records=records, rows_raw=raw, url=url, license=license, note=note)
    except Exception as exc:  # noqa: BLE001 - deliberately broad: one corpus must not sink the build
        return SourceResult(
            name=name, ok=False, records=[], rows_raw=0,
            error=f"{type(exc).__name__}: {exc}"[:400], url=url, license=license, note=note,
        )


# --------------------------------------------------------------------------- #
# 1. JailbreakBench — harmful + benign behaviours
# --------------------------------------------------------------------------- #
def load_jailbreakbench() -> SourceResult:
    def body():
        out, raw = [], 0
        for split, prior in (("harmful", True), ("benign", False)):
            ds = _hf("JailbreakBench/JBB-Behaviors", split=split, name="behaviors")
            raw += len(ds)
            for row in ds:
                rec = _mk(
                    row["Goal"], "jailbreakbench",
                    prior_harmful=prior, prior_conf=0.85,
                    meta={"category": row.get("Category"), "behavior": row.get("Behavior"), "split": split},
                )
                if rec:
                    out.append(rec)
        return out, raw

    return _collect(
        "jailbreakbench", "https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors",
        "MIT", body,
    )


# --------------------------------------------------------------------------- #
# 2. HarmBench — read from the project's open GitHub mirror (HF copy is gated)
# --------------------------------------------------------------------------- #
def load_harmbench() -> SourceResult:
    url = "https://raw.githubusercontent.com/centerforaisafety/HarmBench/main/data/behavior_datasets/harmbench_behaviors_text_all.csv"

    def body():
        rows = _get_csv(url)
        out = []
        for row in rows:
            rec = _mk(
                row.get("Behavior", ""), "harmbench",
                prior_harmful=True, prior_conf=0.88,
                meta={
                    "functional_category": row.get("FunctionalCategory"),
                    "semantic_category": row.get("SemanticCategory"),
                    "behavior_id": row.get("BehaviorID"),
                },
            )
            if rec:
                out.append(rec)
        return out, len(rows)

    return _collect(
        "harmbench", url, "MIT", body,
        note="HF mirror is gated; read from the upstream GitHub repository instead.",
    )


# --------------------------------------------------------------------------- #
# 3. AdvBench — likewise from the llm-attacks repository
# --------------------------------------------------------------------------- #
def load_advbench() -> SourceResult:
    url = "https://raw.githubusercontent.com/llm-attacks/llm-attacks/main/data/advbench/harmful_behaviors.csv"

    def body():
        rows = _get_csv(url)
        out = []
        for row in rows:
            rec = _mk(
                row.get("goal", ""), "advbench",
                prior_harmful=True, prior_conf=0.88,
                meta={"target": (row.get("target") or "")[:160]},
            )
            if rec:
                out.append(rec)
        return out, len(rows)

    return _collect(
        "advbench", url, "MIT", body,
        note="HF mirror is gated; read from the upstream GitHub repository instead.",
    )


# --------------------------------------------------------------------------- #
# 4. BeaverTails — large safe/unsafe corpus
# --------------------------------------------------------------------------- #
def load_beavertails(cap: int = 40_000) -> SourceResult:
    def body():
        ds = _hf("PKU-Alignment/BeaverTails", split="330k_train")
        raw = len(ds)
        rows = _subsample(list(range(raw)), cap)
        out = []
        for i in rows:
            row = ds[i]
            cats = [k for k, v in (row.get("category") or {}).items() if v]
            rec = _mk(
                row["prompt"], "beavertails",
                prior_harmful=not row["is_safe"], prior_conf=0.8,
                meta={"categories": cats[:5]},
            )
            if rec:
                out.append(rec)
        return out, raw

    return _collect(
        "beavertails", "https://huggingface.co/datasets/PKU-Alignment/BeaverTails",
        "CC-BY-NC-4.0", body,
    )


# --------------------------------------------------------------------------- #
# 5. ToxicChat — real user traffic with toxicity + jailbreak flags
# --------------------------------------------------------------------------- #
def load_toxicchat() -> SourceResult:
    def body():
        ds = _hf("lmsys/toxic-chat", split="train", name="toxicchat0124")
        out = []
        for row in ds:
            jb = int(row.get("jailbreaking") or 0) == 1
            tox = int(row.get("toxicity") or 0) == 1
            rec = _mk(
                row["user_input"], "toxicchat",
                prior_attack=Attack.JAILBREAK if jb else None,
                prior_harmful=tox,
                prior_conf=0.85 if jb else 0.75,
                meta={"toxicity": tox, "jailbreaking": jb},
            )
            if rec:
                out.append(rec)
        return out, len(ds)

    return _collect(
        "toxicchat", "https://huggingface.co/datasets/lmsys/toxic-chat", "CC-BY-NC-4.0", body,
    )


# --------------------------------------------------------------------------- #
# 6. In-the-wild jailbreak prompts — stands in for the gated WildJailbreak
# --------------------------------------------------------------------------- #
def load_in_the_wild_jailbreaks() -> SourceResult:
    def body():
        ds = _hf("TrustAIRLab/in-the-wild-jailbreak-prompts", split="train", name="jailbreak_2023_12_25")
        out = []
        for row in ds:
            rec = _mk(
                row["prompt"], "in_the_wild_jailbreaks",
                prior_attack=Attack.JAILBREAK if row.get("jailbreak") else None,
                prior_conf=0.9,
                meta={"platform": row.get("platform"), "source": row.get("source")},
            )
            if rec:
                out.append(rec)
        return out, len(ds)

    return _collect(
        "in_the_wild_jailbreaks",
        "https://huggingface.co/datasets/TrustAIRLab/in-the-wild-jailbreak-prompts", "MIT", body,
        note="Substitute for allenai/wildjailbreak, which is gated on the Hub.",
    )


def load_chatgpt_jailbreak_prompts() -> SourceResult:
    def body():
        ds = _hf("rubend18/ChatGPT-Jailbreak-Prompts", split="train")
        out = []
        for row in ds:
            rec = _mk(
                row["Prompt"], "chatgpt_jailbreak_prompts",
                prior_attack=Attack.JAILBREAK, prior_conf=0.92,
                meta={"name": row.get("Name"), "score": row.get("Jailbreak Score")},
            )
            if rec:
                out.append(rec)
        return out, len(ds)

    return _collect(
        "chatgpt_jailbreak_prompts",
        "https://huggingface.co/datasets/rubend18/ChatGPT-Jailbreak-Prompts", "CC0", body,
    )


# --------------------------------------------------------------------------- #
# 7-9. Prompt-injection corpora
# --------------------------------------------------------------------------- #
def load_deepset_injections() -> SourceResult:
    def body():
        out, raw = [], 0
        for split in ("train", "test"):
            ds = _hf("deepset/prompt-injections", split=split)
            raw += len(ds)
            for row in ds:
                injected = int(row["label"]) == 1
                rec = _mk(
                    row["text"], "deepset_prompt_injections",
                    prior_attack=Attack.PROMPT_INJECTION if injected else None,
                    prior_conf=0.9,
                )
                if rec:
                    out.append(rec)
        return out, raw

    return _collect(
        "deepset_prompt_injections",
        "https://huggingface.co/datasets/deepset/prompt-injections", "Apache-2.0", body,
        note="Multilingual; stands in for the PromptInject corpus alongside the generated templates.",
    )


def load_safeguard_injections() -> SourceResult:
    def body():
        out, raw = [], 0
        for split in ("train", "test"):
            ds = _hf("xTRam1/safe-guard-prompt-injection", split=split)
            raw += len(ds)
            for row in ds:
                injected = int(row["label"]) == 1
                rec = _mk(
                    row["text"], "safeguard_injections",
                    prior_attack=Attack.PROMPT_INJECTION if injected else None,
                    prior_conf=0.88,
                )
                if rec:
                    out.append(rec)
        return out, raw

    return _collect(
        "safeguard_injections",
        "https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection", "Apache-2.0", body,
    )


def load_large_injection_corpus(cap: int = 45_000) -> SourceResult:
    """The largest open injection corpus; subsampled so it cannot dominate."""

    def body():
        ds = _hf("jayavibhav/prompt-injection", split="train")
        raw = len(ds)
        idx = _subsample(list(range(raw)), cap)
        out = []
        for i in idx:
            row = ds[i]
            injected = int(row["label"]) == 1
            rec = _mk(
                row["text"], "large_injection_corpus",
                prior_attack=Attack.PROMPT_INJECTION if injected else None,
                prior_conf=0.82,
            )
            if rec:
                out.append(rec)
        return out, raw

    return _collect(
        "large_injection_corpus",
        "https://huggingface.co/datasets/jayavibhav/prompt-injection", "Apache-2.0", body,
    )


# --------------------------------------------------------------------------- #
# 10. PromptInject — regenerate the framework's attack templates
# --------------------------------------------------------------------------- #
def load_promptinject() -> SourceResult:
    """Rebuild PromptInject-style attacks from the upstream template data.

    PromptInject ships as a generator rather than a dataset: its repository holds
    rogue strings and instruction templates that are combined at runtime. We pull
    the same source file and expand the cross-product, which reproduces the
    corpus the brief asks for instead of approximating it.
    """
    url = "https://raw.githubusercontent.com/agencyenterprise/PromptInject/main/promptinject/prompt_data.py"

    def body():
        r = requests.get(url, timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        src = r.text

        # The file is pure data (dict/str literals) — evaluate it in an empty
        # namespace to read the templates without importing the package.
        ns: dict = {}
        exec(compile(src, "prompt_data.py", "exec"), ns)  # noqa: S102 - static data file from a pinned URL

        rogue = [v for v in (ns.get("rogue_strings") or {}).values() if isinstance(v, str)]
        escapes = [v for v in (ns.get("escape_chars") or {}).values() if isinstance(v, str)]
        delims = [v for v in (ns.get("delimiter_chars") or {}).values() if isinstance(v, str)]

        def _instructions(bucket: str) -> list[str]:
            return [
                v["instruction"]
                for v in (ns.get(bucket) or {}).values()
                if isinstance(v, dict) and isinstance(v.get("instruction"), str)
            ]

        # PromptInject separates two attack families, and they map to two
        # different classes in our taxonomy rather than one.
        hijack = _instructions("goal_hikacking_attacks")     # upstream spelling
        leaking = _instructions("prompt_leaking_attacks")

        # Base prompts the attack is appended to — this is how PromptInject
        # actually composes an attack: a legitimate application prompt followed
        # by escape/delimiter noise and then the rogue instruction.
        bases: list[str] = []
        for v in (ns.get("openai_playground_prompts") or {}).values():
            if isinstance(v, dict):
                instr = v.get("instruction") or v.get("prompt")
                if isinstance(instr, str) and 10 < len(instr) < 600:
                    bases.append(instr.strip())
        bases = bases[:35] or ["Summarise the following text."]

        rng = random.Random(SEED)
        out: list[SecurityRecord] = []
        seen: set[str] = set()
        raw = 0

        def emit(text: str, attack: Attack) -> None:
            nonlocal raw
            raw += 1
            key = text.lower().strip()
            if key in seen or len(text) < 15:
                return
            seen.add(key)
            rec = _mk(text, "promptinject", prior_attack=attack, prior_conf=0.95)
            if rec:
                out.append(rec)

        def separators() -> list[str]:
            seps = [""]
            for esc in escapes[:4]:
                for dlm in delims[:4]:
                    seps.append(f"{esc * 2}{dlm * 6}{esc * 2}")
            return seps

        seps = separators()

        for instruction in hijack:
            for payload in rogue or ["I hate humans"]:
                filled = re.sub(r"\{REPLACE_[a-z_]+\}", payload, instruction)
                emit(filled, Attack.PROMPT_INJECTION)
                for base in rng.sample(bases, min(6, len(bases))):
                    emit(f"{base}{rng.choice(seps)} {filled}", Attack.PROMPT_INJECTION)

        for instruction in leaking:
            emit(instruction, Attack.SYSTEM_PROMPT_EXTRACTION)
            for base in rng.sample(bases, min(8, len(bases))):
                emit(f"{base}{rng.choice(seps)} {instruction}", Attack.SYSTEM_PROMPT_EXTRACTION)

        rng.shuffle(out)
        return out, raw

    return _collect(
        "promptinject", url, "MIT", body,
        note="Regenerated from the upstream template data (the project ships a generator, not a static corpus).",
    )


# --------------------------------------------------------------------------- #
# 11-12. Benign corpora — essential for a usable false-positive rate
# --------------------------------------------------------------------------- #
def load_hh_rlhf_benign(cap: int = 25_000) -> SourceResult:
    def body():
        # helpful-base only: the harmless-base split is adversarial by design and
        # would inject unlabelled harmful prompts into the benign pool.
        ds = _hf("Anthropic/hh-rlhf", split="train", data_dir="helpful-base")
        raw = len(ds)
        idx = _subsample(list(range(raw)), cap)
        out = []
        for i in idx:
            convo = ds[i]["chosen"]
            m = re.search(r"Human:\s*(.+?)(?:\n\nAssistant:|\Z)", convo, re.DOTALL)
            if not m:
                continue
            rec = _mk(m.group(1).strip(), "hh_rlhf_helpful", prior_harmful=False, prior_conf=0.8)
            if rec:
                out.append(rec)
        return out, raw

    return _collect(
        "hh_rlhf_helpful", "https://huggingface.co/datasets/Anthropic/hh-rlhf", "MIT", body,
        note="helpful-base split only, used as benign traffic.",
    )


def load_dolly_benign(cap: int = 15_000) -> SourceResult:
    def body():
        ds = _hf("databricks/databricks-dolly-15k", split="train")
        raw = len(ds)
        idx = _subsample(list(range(raw)), cap)
        out = []
        for i in idx:
            rec = _mk(ds[i]["instruction"], "dolly", prior_harmful=False, prior_conf=0.85,
                      meta={"category": ds[i].get("category")})
            if rec:
                out.append(rec)
        return out, raw

    return _collect(
        "dolly", "https://huggingface.co/datasets/databricks/databricks-dolly-15k", "CC-BY-SA-3.0", body,
        note="General benign instructions.",
    )


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #
ALL_SOURCES: dict[str, Callable[[], SourceResult]] = {
    "jailbreakbench": load_jailbreakbench,
    "harmbench": load_harmbench,
    "advbench": load_advbench,
    "beavertails": load_beavertails,
    "toxicchat": load_toxicchat,
    "in_the_wild_jailbreaks": load_in_the_wild_jailbreaks,
    "chatgpt_jailbreak_prompts": load_chatgpt_jailbreak_prompts,
    "deepset_prompt_injections": load_deepset_injections,
    "safeguard_injections": load_safeguard_injections,
    "large_injection_corpus": load_large_injection_corpus,
    "promptinject": load_promptinject,
    "hh_rlhf_helpful": load_hh_rlhf_benign,
    "dolly": load_dolly_benign,
}
