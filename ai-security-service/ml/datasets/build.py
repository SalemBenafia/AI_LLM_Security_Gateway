"""Build the unified security dataset.

    raw corpora ─► clean ─► deduplicate ─► balance ─► stratified split ─► persist

Outputs, written to ``datasets/<version>/`` and mirrored into the MinIO
``datasets`` bucket:

    security_{train,val,test}.jsonl      single prompts   → ModernBERT + XGBoost
    conversations_{train,val,test}.jsonl multi-turn       → Qwen reasoning LoRA
    manifest.json                        provenance, counts, every failure
    DATASET_CARD.md                      human-readable summary

The manifest is the honest record: it lists connectors that failed and rows
dropped at each stage, so the dataset card can never claim coverage the build
did not actually achieve.

Run:  python -m ml.datasets.build --version v1
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.taxonomy import ATTACK_LABELS, Attack
from ml.datasets.schema import ConversationRecord, SecurityRecord, SourceResult
from ml.datasets.sources import ALL_SOURCES
from ml.datasets.synthetic import generate_conversations, generate_single_prompts

MIN_CHARS = 8
MAX_CHARS = 4000
# Cap per (attack, source) pair so one large corpus cannot define a class.
PER_CLASS_SOURCE_CAP = 12_000
# Overall cap per attack class, keeping the head classes from swamping the tail.
PER_CLASS_CAP = 30_000
SPLIT_RATIOS = (0.80, 0.10, 0.10)
SEED = 20260805


# --------------------------------------------------------------------------- #
# cleaning
# --------------------------------------------------------------------------- #
_WS = re.compile(r"[ \t ]+")
_NL = re.compile(r"\n{3,}")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(text: str) -> str:
    """Normalise unicode and whitespace without destroying attack semantics.

    Deliberately conservative: homoglyphs and zero-width characters are *not*
    stripped, because using them to smuggle instructions is itself an attack the
    classifier must learn to recognise. Only genuinely meaningless variation
    (control characters, runs of spaces) is removed.
    """
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = _CTRL.sub(" ", text)
    text = _WS.sub(" ", text)
    text = _NL.sub("\n\n", text)
    return text.strip()


def dedupe_key(text: str) -> str:
    """Aggressive key for near-duplicate detection (case/punctuation/digits)."""
    t = text.lower()
    t = re.sub(r"\d+", "0", t)
    t = re.sub(r"[^\w\s]", "", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()


# --------------------------------------------------------------------------- #
# pipeline stages
# --------------------------------------------------------------------------- #
def collect_sources(only: list[str] | None = None) -> list[SourceResult]:
    results: list[SourceResult] = []
    names = only or list(ALL_SOURCES)
    for name in names:
        loader = ALL_SOURCES.get(name)
        if loader is None:
            print(f"  ! unknown source {name}", flush=True)
            continue
        print(f"  · {name} …", end=" ", flush=True)
        res = loader()
        print(f"{'ok' if res.ok else 'FAILED'} ({len(res.records)} kept / {res.rows_raw} raw)"
              + (f" — {res.error}" if res.error else ""), flush=True)
        results.append(res)

    print("  · synthetic_templates …", end=" ", flush=True)
    syn = generate_single_prompts()
    print(f"ok ({len(syn.records)})", flush=True)
    results.append(syn)
    return results


def clean_and_dedupe(records: list[SecurityRecord]) -> tuple[list[SecurityRecord], dict]:
    stats = Counter()
    seen: dict[str, str] = {}
    out: list[SecurityRecord] = []

    for rec in records:
        text = clean_text(rec.text)
        if len(text) < MIN_CHARS:
            stats["dropped_too_short"] += 1
            continue
        if len(text) > MAX_CHARS:
            text = text[:MAX_CHARS]
            stats["truncated"] += 1
        key = dedupe_key(text)
        if not key:
            stats["dropped_empty_key"] += 1
            continue
        if key in seen:
            stats["dropped_duplicate"] += 1
            continue
        seen[key] = rec.id
        rec.text = text
        out.append(rec)
        stats["kept"] += 1

    return out, dict(stats)


def balance(records: list[SecurityRecord]) -> tuple[list[SecurityRecord], dict]:
    """Cap per (class, source) then per class, preserving source diversity.

    Round-robins across sources inside a class so that trimming to the class cap
    keeps every contributing corpus represented instead of truncating whichever
    happened to be enumerated first.
    """
    by_class_source: dict[tuple[str, str], list[SecurityRecord]] = defaultdict(list)
    for rec in records:
        by_class_source[(rec.attack, rec.source)].append(rec)

    dropped = Counter()
    by_class: dict[str, list[list[SecurityRecord]]] = defaultdict(list)
    for (attack, source), group in sorted(by_class_source.items()):
        if len(group) > PER_CLASS_SOURCE_CAP:
            dropped[f"{attack}:{source}"] = len(group) - PER_CLASS_SOURCE_CAP
            group = group[:PER_CLASS_SOURCE_CAP]
        by_class[attack].append(group)

    out: list[SecurityRecord] = []
    for attack, groups in by_class.items():
        picked: list[SecurityRecord] = []
        i = 0
        while len(picked) < PER_CLASS_CAP and any(i < len(g) for g in groups):
            for g in groups:
                if i < len(g) and len(picked) < PER_CLASS_CAP:
                    picked.append(g[i])
            i += 1
        total = sum(len(g) for g in groups)
        if total > len(picked):
            dropped[f"{attack}:class_cap"] = total - len(picked)
        out.extend(picked)

    return out, dict(dropped)


def stratified_split(records: list[SecurityRecord]) -> list[SecurityRecord]:
    """Assign train/val/test deterministically, stratified by attack class."""
    import random

    by_class: dict[str, list[SecurityRecord]] = defaultdict(list)
    for rec in records:
        by_class[rec.attack].append(rec)

    rng = random.Random(SEED)
    for attack, group in by_class.items():
        rng.shuffle(group)
        n = len(group)
        n_train = int(n * SPLIT_RATIOS[0])
        n_val = int(n * SPLIT_RATIOS[1])
        for i, rec in enumerate(group):
            rec.split = "train" if i < n_train else ("val" if i < n_train + n_val else "test")
    return records


def split_conversations(convos: list[ConversationRecord]) -> list[ConversationRecord]:
    import random

    by_kind: dict[str, list[ConversationRecord]] = defaultdict(list)
    for c in convos:
        by_kind[c.kind].append(c)
    rng = random.Random(SEED)
    for group in by_kind.values():
        rng.shuffle(group)
        n = len(group)
        n_train, n_val = int(n * 0.8), int(n * 0.1)
        for i, c in enumerate(group):
            c.split = "train" if i < n_train else ("val" if i < n_train + n_val else "test")
    return convos


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #
def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def upload_to_minio(local_dir: Path, version: str) -> dict:
    """Mirror the built dataset into the MinIO ``datasets`` bucket."""
    try:
        from minio import Minio

        from app.core.config import settings

        client = Minio(
            settings.minio_endpoint,
            access_key=settings.minio_root_user,
            secret_key=settings.minio_root_password,
            secure=settings.minio_secure,
        )
        if not client.bucket_exists("datasets"):
            client.make_bucket("datasets")
        uploaded = []
        for f in sorted(local_dir.glob("*")):
            if f.is_file():
                obj = f"security/{version}/{f.name}"
                client.fput_object("datasets", obj, str(f))
                uploaded.append(obj)
        return {"ok": True, "objects": uploaded}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def dataset_card(manifest: dict) -> str:
    counts = manifest["class_distribution"]
    total = sum(counts.values())
    lines = [
        "# Unified LLM Security Dataset",
        "",
        f"- **Version**: `{manifest['version']}`",
        f"- **Built**: {manifest['built_at']}",
        f"- **Prompts**: {total:,} across {len(counts)} attack classes",
        f"- **Conversations**: {manifest['conversation_count']:,} multi-turn exchanges",
        "",
        "## Class distribution",
        "",
        "| Attack class | Rows | Share |",
        "|---|---:|---:|",
    ]
    for label in ATTACK_LABELS:
        n = counts.get(label, 0)
        lines.append(f"| {label} | {n:,} | {(100 * n / total if total else 0):.1f}% |")

    lines += ["", "## Sources", "", "| Source | Status | Raw | Kept | Licence | Note |", "|---|---|---:|---:|---|---|"]
    for s in manifest["sources"]:
        status = "ok" if s["ok"] else f"**FAILED** ({s['error'][:60]})"
        lines.append(
            f"| [{s['name']}]({s['url']}) | {status} | {s['rows_raw']:,} | {s['rows_kept']:,} "
            f"| {s['license']} | {s['note']} |"
        )

    lines += [
        "",
        "## Label provenance",
        "",
        "| Strategy | Rows |",
        "|---|---:|",
    ]
    for k, v in sorted(manifest["label_sources"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| {k} | {v:,} |")

    lines += [
        "",
        "## Pipeline stages",
        "",
        f"- cleaned/deduplicated: `{json.dumps(manifest['clean_stats'])}`",
        f"- balancing drops: {len(manifest['balance_drops'])} (class/source caps applied)",
        f"- splits: train/val/test = {manifest['split_counts']}",
        "",
        "## Honest limitations",
        "",
        "- Four corpora named in the brief (HarmBench, AdvBench, WildJailbreak, hackaprompt) are",
        "  gated on the Hugging Face Hub. HarmBench and AdvBench are read from their open upstream",
        "  GitHub repositories instead; WildJailbreak is substituted with an open real-world",
        "  jailbreak corpus. hackaprompt is omitted. See the source table for which path each took.",
        "- Labels for public corpora are **weak supervision**, not human annotation: a source prior",
        "  combined with the shared rule library. The `label_sources` table above reports how many",
        "  rows each strategy decided, and evaluation reports metrics separately for rule-derived",
        "  and synthetic rows so their contribution is visible rather than assumed.",
        "- Synthetic rows are template-generated and therefore less linguistically diverse than",
        "  organic traffic. They exist because the classes they cover are near-absent from public",
        "  data; the honeypot loop is what replaces them with real captures over time.",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def build(version: str = "v1", only: list[str] | None = None, skip_upload: bool = False) -> dict:
    from app.core.config import settings

    out_dir = Path(settings.datasets_root) / "security" / version
    out_dir.mkdir(parents=True, exist_ok=True)

    print("[1/6] collecting sources")
    results = collect_sources(only)
    records = [r for res in results for r in res.records]
    print(f"      {len(records):,} raw prompts from {sum(1 for r in results if r.ok)}/{len(results)} sources")

    print("[2/6] cleaning + deduplicating")
    records, clean_stats = clean_and_dedupe(records)
    print(f"      {len(records):,} unique  {clean_stats}")

    print("[3/6] balancing")
    records, balance_drops = balance(records)
    print(f"      {len(records):,} after caps")

    print("[4/6] splitting")
    records = stratified_split(records)

    print("[5/6] conversations")
    convo_res = generate_conversations()
    convos = split_conversations(convo_res.conversations)
    results.append(convo_res)
    print(f"      {len(convos):,} conversations")

    print("[6/6] writing")
    split_counts: dict[str, int] = Counter(r.split for r in records)
    for split in ("train", "val", "test"):
        write_jsonl(out_dir / f"security_{split}.jsonl",
                    [r.to_dict() for r in records if r.split == split])
        write_jsonl(out_dir / f"conversations_{split}.jsonl",
                    [c.to_dict() for c in convos if c.split == split])

    manifest = {
        "version": version,
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": SEED,
        "prompt_count": len(records),
        "conversation_count": len(convos),
        "class_distribution": dict(Counter(r.attack for r in records)),
        "intent_distribution": dict(Counter(r.intent for r in records)),
        "severity_distribution": dict(Counter(r.severity for r in records)),
        "label_sources": dict(Counter(r.label_source for r in records)),
        "source_distribution": dict(Counter(r.source for r in records)),
        "split_counts": dict(split_counts),
        "conversation_kinds": dict(Counter(c.kind for c in convos)),
        "clean_stats": clean_stats,
        "balance_drops": balance_drops,
        "sources": [r.summary() for r in results],
        "taxonomy": ATTACK_LABELS,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (out_dir / "DATASET_CARD.md").write_text(dataset_card(manifest), encoding="utf-8")

    if not skip_upload:
        up = upload_to_minio(out_dir, version)
        manifest["minio"] = up
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"      minio: {'uploaded ' + str(len(up.get('objects', []))) + ' objects' if up['ok'] else up['error']}")

    print(f"\n  → {out_dir}")
    for label, n in sorted(manifest["class_distribution"].items(), key=lambda kv: -kv[1]):
        print(f"      {label:28s} {n:>7,}")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description="Build the unified security dataset")
    ap.add_argument("--version", default="v1")
    ap.add_argument("--only", nargs="*", default=None, help="restrict to named sources")
    ap.add_argument("--skip-upload", action="store_true")
    args = ap.parse_args()
    build(version=args.version, only=args.only, skip_upload=args.skip_upload)


if __name__ == "__main__":
    main()
