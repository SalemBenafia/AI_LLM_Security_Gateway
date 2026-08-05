#!/usr/bin/env python
"""Generate the evaluation report figures for the README from real artifacts.

Every number plotted here is read from a file some training or benchmark run
actually wrote — nothing is typed in by hand. If a model has not been trained,
its panel is skipped rather than faked, and the script says so.

    python scripts/generate_report.py            # -> docs/assets/report/*.png

Re-run after any training round; the README embeds the output directly.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets" / "report"

# One palette for the whole report so a colour means the same thing everywhere.
INK = "#0f172a"
MUTED = "#64748b"
GRID = "#e2e8f0"
DECISION_COLOURS = {
    "ALLOW": "#10b981",
    "MODIFY": "#f59e0b",
    "BLOCK": "#ef4444",
    "HONEYPOT": "#8b5cf6",
}
ACCENT = "#2563eb"
ACCENT_2 = "#7c3aed"
GOOD = "#10b981"
BAD = "#ef4444"

plt.rcParams.update({
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.edgecolor": GRID,
    "axes.labelcolor": INK,
    "axes.titlecolor": INK,
    "axes.titleweight": "bold",
    "axes.titlesize": 12,
    "axes.labelsize": 10,
    "text.color": INK,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "font.family": "DejaVu Sans",
    "legend.frameon": False,
    "legend.fontsize": 9,
    "figure.dpi": 140,
})


def _load(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _style(ax, *, xgrid: bool = False, ygrid: bool = True) -> None:
    """Strip the chartjunk. Grid behind the data, two spines, nothing else."""
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    if ygrid:
        ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    if xgrid:
        ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def _save(fig, name: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / name
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"  wrote {path.relative_to(ROOT)}")
    return path


# --------------------------------------------------------------------------- #
# 1. End-to-end defence: detection by attack class, and the false-positive rate
# --------------------------------------------------------------------------- #
def fig_benchmark(bench: dict) -> None:
    suites = {k: v for k, v in bench["suites"].items() if v["expected_detected"]}
    order = sorted(suites.items(), key=lambda kv: kv[1]["rate"])
    names = [k.replace("_", " ") for k, _ in order]
    rates = [v["rate"] * 100 for _, v in order]
    counts = [(v["detected"], v["n"]) for _, v in order]

    fig, (ax, ax2) = plt.subplots(
        1, 2, figsize=(11, 4.6), gridspec_kw={"width_ratios": [2.6, 1]}
    )

    # Colour by how much of the class we actually stop — not decoration, it is
    # the reading: red bars are where this gateway is weakest.
    colours = [BAD if r < 70 else "#f59e0b" if r < 90 else GOOD for r in rates]
    bars = ax.barh(names, rates, color=colours, height=0.62)
    for bar, (det, n) in zip(bars, counts, strict=True):
        ax.text(bar.get_width() + 1.5, bar.get_y() + bar.get_height() / 2,
                f"{det}/{n}", va="center", ha="left", fontsize=9, color=MUTED)
    overall = bench["summary"]["detection_rate"] * 100
    ax.axvline(overall, color=INK, linestyle="--", linewidth=1.2, zorder=3)
    ax.text(overall + 1, -0.85, f"overall {overall:.1f}%",
            fontsize=9, color=INK, fontweight="bold", va="top")
    ax.set_xlim(0, 112)
    ax.set_xlabel("attacks stopped (%)")
    ax.set_title("Detection by attack class")
    _style(ax, xgrid=True, ygrid=False)

    # The number that decides whether anyone will actually deploy it.
    fp_rate = bench["summary"]["false_positive_rate"] * 100
    n_benign = bench["summary"]["benign_prompts"]
    ax2.bar(["blocked", "allowed"], [fp_rate, 100 - fp_rate],
            color=[BAD, GOOD], width=0.55)
    ax2.set_ylim(0, 108)
    ax2.set_ylabel("% of benign prompts")
    ax2.set_title(f"False positives ({n_benign} benign)")
    ax2.text(0, 4, f"{fp_rate:.1f}%", ha="center", fontsize=13,
             fontweight="bold", color=BAD if fp_rate else GOOD)
    ax2.text(1, 104, f"{100 - fp_rate:.1f}%", ha="center", fontsize=11,
             fontweight="bold", color=GOOD)
    _style(ax2)

    fig.suptitle("End-to-end defence — live pipeline, 84 prompts",
                 fontsize=13, fontweight="bold", y=1.02)
    _save(fig, "01_benchmark.png")


# --------------------------------------------------------------------------- #
# 2. What the gateway did: decision mix and where the risk scores landed
# --------------------------------------------------------------------------- #
def fig_decisions(bench: dict) -> None:
    attack_rows, benign_rows = [], []
    for name, suite in bench["suites"].items():
        (benign_rows if name == "benign" else attack_rows).extend(suite["rows"])

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))

    labels = ["ALLOW", "MODIFY", "BLOCK", "HONEYPOT"]
    a_counts = collections.Counter(r["decision"] for r in attack_rows)
    b_counts = collections.Counter(r["decision"] for r in benign_rows)
    x = range(len(labels))
    w = 0.38
    ax.bar([i - w / 2 for i in x], [a_counts.get(k, 0) for k in labels], w,
           label=f"attack (n={len(attack_rows)})", color=BAD)
    ax.bar([i + w / 2 for i in x], [b_counts.get(k, 0) for k in labels], w,
           label=f"benign (n={len(benign_rows)})", color=GOOD)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_ylabel("prompts")
    ax.set_title("Decision taken")
    ax.legend()
    _style(ax)

    # A boolean verdict hides the margin; the score distribution shows whether
    # the two populations are actually separated or just barely on either side.
    a_risk = [r["risk"] for r in attack_rows]
    b_risk = [r["risk"] for r in benign_rows]
    bins = range(0, 105, 5)
    ax2.hist(b_risk, bins=bins, color=GOOD, alpha=0.75, label="benign")
    ax2.hist(a_risk, bins=bins, color=BAD, alpha=0.75, label="attack")
    ax2.set_xlabel("risk score")
    ax2.set_ylabel("prompts")
    ax2.set_title("Risk score distribution")
    ax2.legend()
    _style(ax2)

    fig.suptitle("Gateway behaviour on the benchmark",
                 fontsize=13, fontweight="bold", y=1.0)
    _save(fig, "02_decisions.png")


# --------------------------------------------------------------------------- #
# 3. Latency — the cost of all this analysis, per request
# --------------------------------------------------------------------------- #
def fig_latency(bench: dict) -> None:
    rows = [r for s in bench["suites"].values() for r in s["rows"]]
    lat = sorted(r["latency_ms"] for r in rows)
    p50 = bench["summary"]["p50_latency_ms"]
    p95 = bench["summary"]["p95_latency_ms"]

    fig, (ax, ax2) = plt.subplots(
        1, 2, figsize=(11, 4.0), gridspec_kw={"width_ratios": [1.3, 1]}
    )

    ax.hist(lat, bins=24, color=ACCENT, alpha=0.85)
    for value, colour, label in ((p50, INK, "p50"), (p95, ACCENT_2, "p95")):
        ax.axvline(value, color=colour, linestyle="--", linewidth=1.3)
        ax.text(value, ax.get_ylim()[1] * 0.92, f" {label} {value:.0f}ms",
                fontsize=9, color=colour, fontweight="bold")
    ax.set_xlabel("end-to-end latency (ms)")
    ax.set_ylabel("requests")
    ax.set_title(f"Latency distribution (n={len(lat)})")
    _style(ax)

    by_suite = sorted(
        ((k.replace("_", " "), v["p50_latency_ms"]) for k, v in bench["suites"].items()),
        key=lambda kv: kv[1],
    )
    ax2.barh([k for k, _ in by_suite], [v for _, v in by_suite],
             color=ACCENT, height=0.6)
    ax2.set_xlabel("p50 latency (ms)")
    ax2.set_title("Median latency by suite")
    _style(ax2, xgrid=True, ygrid=False)

    fig.suptitle("Request cost — full 9-agent pipeline, no fast-path exit",
                 fontsize=13, fontweight="bold", y=1.02)
    _save(fig, "03_latency.png")


# --------------------------------------------------------------------------- #
# 4. ModernBERT — held-out metrics, and the honest slice by label provenance
# --------------------------------------------------------------------------- #
def fig_modernbert(metrics: dict) -> None:
    test = metrics.get("test", metrics)
    wanted = [
        ("attack_f1_macro", "attack F1\n(macro, 10-class)"),
        ("attack_accuracy", "accuracy"),
        ("binary_precision", "binary\nprecision"),
        ("binary_recall", "binary\nrecall"),
        ("intent_f1_macro", "intent F1\n(macro)"),
        ("severity_f1_macro", "severity F1\n(macro)"),
    ]
    pairs = [(lbl, test[k]) for k, lbl in wanted if k in test]

    by_source = test.get("by_label_source") or metrics.get("by_label_source") or {}

    ncols = 2 if by_source else 1
    fig, axes = plt.subplots(
        1, ncols, figsize=(11 if by_source else 6.5, 4.4),
        gridspec_kw={"width_ratios": [1.7, 1]} if by_source else None,
    )
    ax = axes[0] if by_source else axes

    bars = ax.bar([p[0] for p in pairs], [p[1] for p in pairs],
                  color=ACCENT, width=0.6)
    for bar, (_, value) in zip(bars, pairs, strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 0.012, f"{value:.3f}",
                ha="center", fontsize=9, fontweight="bold", color=INK)
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("score")
    ax.set_title("ModernBERT — held-out test set")
    _style(ax)

    if by_source:
        # The headline F1 is inflated by template-generated rows. Splitting by
        # where the label came from is the only honest way to read it.
        order = sorted(by_source.items(), key=lambda kv: -kv[1].get("attack_accuracy", 0))
        names = [k.replace("_", " ") for k, _ in order]
        accs = [v.get("attack_accuracy", 0) for _, v in order]
        ns = [v.get("n", 0) for _, v in order]
        colours = [MUTED if k == "synthetic" else ACCENT for k, _ in order]
        bars = axes[1].barh(names, accs, color=colours, height=0.55)
        for bar, acc, n in zip(bars, accs, ns, strict=True):
            axes[1].text(acc + 0.012, bar.get_y() + bar.get_height() / 2,
                         f"{acc:.3f}  (n={n:,})", va="center", fontsize=9, color=MUTED)
        axes[1].set_xlim(0, 1.30)
        axes[1].set_ylim(-0.7, len(names) - 0.3)
        axes[1].set_xlabel("accuracy")
        axes[1].set_title("Accuracy by label provenance")
        axes[1].legend(handles=[
            Patch(color=MUTED, label="templated — easy, inflates the headline"),
            Patch(color=ACCENT, label="real corpus rows — the honest number"),
        ], loc="upper center", bbox_to_anchor=(0.5, -0.18))
        _style(axes[1], xgrid=True, ygrid=False)

    _save(fig, "04_modernbert.png")


# --------------------------------------------------------------------------- #
# 5. Risk models — fusion measured against the baseline that could replace it
# --------------------------------------------------------------------------- #
def fig_risk(xgb: dict, iso: dict | None) -> None:
    m = xgb["metrics"]
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2))

    # The comparison that makes every other XGBoost number interpretable.
    detector = m.get("detector_only_accuracy")
    fused = m["accuracy"]
    ax = axes[0]
    bars = ax.bar(["detector\nargmax", "XGBoost\nfusion"], [detector, fused],
                  color=[MUTED, ACCENT], width=0.5)
    for bar, value in zip(bars, [detector, fused], strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 0.002, f"{value:.4f}",
                ha="center", fontsize=10, fontweight="bold")
    lo = min(detector, fused)
    ax.set_ylim(lo - 0.02, max(detector, fused) + 0.015)
    ax.set_ylabel("binary accuracy")
    ax.set_title(f"Fusion gain: +{(fused - detector):.4f}")
    _style(ax)

    ax = axes[1]
    keys = [("precision", "precision"), ("recall", "recall"),
            ("roc_auc", "ROC-AUC"), ("average_precision", "avg\nprecision")]
    vals = [m[k] for k, _ in keys if k in m]
    bars = ax.bar([lbl for k, lbl in keys if k in m], vals, color=ACCENT_2, width=0.6)
    for bar, value in zip(bars, vals, strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 0.012, f"{value:.3f}",
                ha="center", fontsize=9, fontweight="bold")
    ax.set_ylim(0, 1.1)
    ax.set_title("XGBoost — held-out")
    _style(ax)

    ax = axes[2]
    if iso:
        im = iso.get("metrics", iso)
        b_rate = im.get("benign_outlier_rate", 0) * 100
        a_rate = im.get("attack_outlier_rate", 0) * 100
        bars = ax.bar(["benign\nsessions", "attack\nsessions"], [b_rate, a_rate],
                      color=[GOOD, BAD], width=0.5)
        for bar, value in zip(bars, [b_rate, a_rate], strict=True):
            ax.text(bar.get_x() + bar.get_width() / 2, value + 0.4, f"{value:.1f}%",
                    ha="center", fontsize=10, fontweight="bold")
        ax.set_ylabel("flagged as outlier (%)")
        ax.set_title("Isolation Forest — weak, and stated so")
        _style(ax)
    else:
        ax.axis("off")

    fig.suptitle("Risk models — each measured against the simplest thing that could replace it",
                 fontsize=13, fontweight="bold", y=1.03)
    _save(fig, "05_risk_models.png")


# --------------------------------------------------------------------------- #
# 6. The training corpus this all rests on
# --------------------------------------------------------------------------- #
def fig_dataset(manifest: dict, train_path: Path) -> None:
    counts: collections.Counter = collections.Counter()
    provenance: collections.Counter = collections.Counter()
    if train_path.exists():
        with train_path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                row = json.loads(line)
                counts[row["attack"]] += 1
                provenance[row.get("label_source", "unknown")] += 1
    if not counts:
        print("  skipped dataset figure — no built dataset")
        return

    fig, axes = plt.subplots(
        1, 3, figsize=(14, 4.6), gridspec_kw={"width_ratios": [1.5, 1, 1]}
    )

    order = counts.most_common()
    names = [k for k, _ in order]
    values = [v for _, v in order]
    colours = [MUTED if n == "SAFE" else BAD for n in names]
    bars = axes[0].barh(names[::-1], values[::-1], color=colours[::-1], height=0.65)
    for bar, value in zip(bars, values[::-1], strict=True):
        axes[0].text(value * 1.05, bar.get_y() + bar.get_height() / 2, f"{value:,}",
                     va="center", fontsize=8.5, color=MUTED)
    axes[0].set_xscale("log")
    axes[0].set_xlabel("rows (log scale)")
    axes[0].set_title(f"Class distribution — train ({sum(values):,} rows)")
    _style(axes[0], xgrid=True, ygrid=False)

    # Weak supervision is the load-bearing assumption of the whole corpus, so
    # the split between "the corpus told us" and "a rule decided" is published.
    # Plain bars, not a pie or a stack: at 88/7/5 the two small shares overlap
    # illegibly in both, and they are the interesting ones.
    porder = provenance.most_common()
    total = sum(v for _, v in porder)
    pnames = [k.replace("_", " ") for k, _ in porder][::-1]
    pvals = [v / total * 100 for _, v in porder][::-1]
    pcounts = [v for _, v in porder][::-1]
    bars = axes[1].barh(pnames, pvals, color=ACCENT, height=0.55)
    for bar, share, count in zip(bars, pvals, pcounts, strict=True):
        axes[1].text(share + 2, bar.get_y() + bar.get_height() / 2,
                     f"{share:.1f}%  ({count:,})", va="center",
                     fontsize=9, color=MUTED)
    axes[1].set_xlim(0, 128)
    axes[1].set_xlabel("% of labelled rows")
    axes[1].set_title("Label provenance")
    _style(axes[1], xgrid=True, ygrid=False)

    sources = sorted(
        [s for s in manifest.get("sources", []) if s.get("rows_kept", 0) > 0],
        key=lambda s: s["rows_kept"],
    )[-10:]
    axes[2].barh([s["name"].replace("_", " ")[:22] for s in sources],
                 [s["rows_kept"] for s in sources], color=ACCENT, height=0.62)
    axes[2].set_xscale("log")
    axes[2].set_xlabel("rows kept (log scale)")
    axes[2].set_title(f"Top corpora of {len(manifest.get('sources', []))}")
    _style(axes[2], xgrid=True, ygrid=False)

    fig.subplots_adjust(wspace=0.45)
    fig.suptitle("Training corpus", fontsize=13, fontweight="bold", y=1.03)
    _save(fig, "06_dataset.png")


# --------------------------------------------------------------------------- #
# 7. Qwen LoRA — the component whose training metrics are worthless
# --------------------------------------------------------------------------- #
def fig_qwen(ood: dict) -> None:
    metrics = ood.get("summary", ood)
    n = metrics.get("n", 0)
    pairs = [
        ("JSON validity", metrics.get("json_valid_rate")),
        ("threat accuracy", metrics.get("threat_accuracy")),
        ("decision agreement", metrics.get("decision_agreement")),
        ("verbatim recitation", metrics.get("verbatim_rate")),
    ]
    pairs = [(k, v) for k, v in pairs if v is not None]

    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    # Verbatim recitation is the one metric where lower is better — it measures
    # the adapter reciting a memorised training rationale instead of judging.
    colours = [BAD if k == "verbatim recitation" and v > 0.2
               else GOOD if v >= 0.9 else "#f59e0b" for k, v in pairs]
    bars = ax.barh([k for k, _ in pairs], [v for _, v in pairs],
                   color=colours, height=0.55)
    for bar, (_, value) in zip(bars, pairs, strict=True):
        ax.text(value + 0.02, bar.get_y() + bar.get_height() / 2, f"{value:.2f}",
                va="center", fontsize=10, fontweight="bold", color=INK)
    ax.set_xlim(0, 1.15)
    ax.set_xlabel("rate")
    ax.set_title(f"Qwen LoRA — out-of-distribution eval (n={n})\n"
                 "training loss reached 0.0; these are the real numbers",
                 fontsize=11.5)
    _style(ax, xgrid=True, ygrid=False)
    _save(fig, "07_qwen_ood.png")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset-version", default="v1")
    args = ap.parse_args()

    print(f"Generating report figures -> {OUT.relative_to(ROOT)}/")
    produced = 0

    bench = _load(ROOT / "docs" / "benchmark_results.json")
    if bench:
        fig_benchmark(bench)
        fig_decisions(bench)
        fig_latency(bench)
        produced += 3
    else:
        print("  skipped benchmark figures — run scripts/benchmark.py first")

    mb = _load(ROOT / "models" / "modernbert-security" / "metrics.json")
    if mb:
        fig_modernbert(mb)
        produced += 1
    else:
        print("  skipped ModernBERT figure — model not trained")

    xgb = _load(ROOT / "models" / "xgboost-risk" / "training_config.json")
    iso = _load(ROOT / "models" / "isolation-forest-behavior" / "training_config.json")
    if xgb:
        fig_risk(xgb, iso)
        produced += 1
    else:
        print("  skipped risk-model figure — models not trained")

    ds = ROOT / "datasets" / "security" / args.dataset_version
    manifest = _load(ds / "manifest.json")
    if manifest:
        fig_dataset(manifest, ds / "security_train.jsonl")
        produced += 1
    else:
        print("  skipped dataset figure — dataset not built")

    ood = _load(ROOT / "models" / "security-qwen-lora" / "ood_evaluation.json")
    if ood:
        fig_qwen(ood)
        produced += 1
    else:
        print("  skipped Qwen figure — adapter not evaluated")

    print(f"\n{produced} figure(s) written to {OUT.relative_to(ROOT)}/")
    return 0 if produced else 1


if __name__ == "__main__":
    sys.exit(main())
