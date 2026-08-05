"""Rule Engine — the gateway's fast path.

Regex and YARA run before any model touches the request, for two reasons:

1. **Latency.** A rule verdict costs microseconds. When a payload is
   unambiguously hostile there is no reason to spend 40 ms of GPU time
   confirming it, and blocking early keeps p99 latency flat under attack.
2. **Determinism.** Operators need rules they can read, audit and amend without
   retraining. The classifier generalises; the rule engine is the part a
   security team can reason about line by line.

The regex layer is the same ``patterns`` library the dataset labeler used, so
runtime enforcement and training labels cannot diverge. YARA covers structural
payloads (encodings, embedded credentials, forged chat-template tokens) that
natural-language patterns express poorly.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.core.taxonomy import Attack, Intent, Severity
from app.rules.patterns import PatternHit, scan

log = logging.getLogger("aisec.rules")

YARA_DIR = Path(__file__).parent / "yara_rules"

# A regex this precise justifies short-circuiting the whole pipeline.
FAST_BLOCK_CONFIDENCE = 0.94


@dataclass
class RuleEngineResult:
    hits: list[PatternHit] = field(default_factory=list)
    yara_hits: list[dict] = field(default_factory=list)
    attack: Attack = Attack.SAFE
    intent: Intent = Intent.BENIGN
    severity: Severity = Severity.NONE
    score: float = 0.0
    confidence: float = 0.0
    fast_path_block: bool = False
    latency_ms: float = 0.0

    def to_evidence(self) -> dict:
        return {
            "regex_hits": [h.to_dict() for h in self.hits[:8]],
            "yara_hits": self.yara_hits[:8],
            "rule_count": len(self.hits) + len(self.yara_hits),
        }


class RuleEngine:
    """Combined regex + YARA scanner."""

    def __init__(self) -> None:
        self._yara = None
        self._yara_error: str | None = None
        self._compile_yara()

    def _compile_yara(self) -> None:
        try:
            import yara

            sources = {p.stem: str(p) for p in YARA_DIR.glob("*.yar")}
            if not sources:
                self._yara_error = "no .yar files found"
                return
            self._yara = yara.compile(filepaths=sources)
            log.info("YARA compiled from %d file(s)", len(sources))
        except Exception as exc:  # noqa: BLE001
            self._yara_error = f"{type(exc).__name__}: {exc}"
            log.warning("YARA unavailable — %s", self._yara_error)

    # ------------------------------------------------------------------ #
    def scan(self, text: str) -> RuleEngineResult:
        started = time.perf_counter()
        result = RuleEngineResult()
        if not text:
            result.latency_ms = (time.perf_counter() - started) * 1000
            return result

        result.hits = scan(text)

        if self._yara is not None:
            try:
                for match in self._yara.match(data=text.encode("utf-8", "ignore"), timeout=2):
                    meta = match.meta or {}
                    result.yara_hits.append({
                        "rule": match.rule,
                        "attack": meta.get("attack", "PROMPT_INJECTION"),
                        "intent": meta.get("intent", "EVASION_OBFUSCATION"),
                        "severity": meta.get("severity", "MEDIUM"),
                        "weight": float(meta.get("weight", 0.7)),
                        "description": meta.get("description", ""),
                        "matched_strings": sorted({s.identifier for s in match.strings})[:6],
                    })
            except Exception as exc:  # noqa: BLE001
                log.debug("YARA scan failed: %s", exc)

        self._consolidate(result)
        result.latency_ms = (time.perf_counter() - started) * 1000
        return result

    # ------------------------------------------------------------------ #
    @staticmethod
    def _consolidate(result: RuleEngineResult) -> None:
        """Pick the winning class and turn rule weights into a 0-100 score."""
        candidates: list[tuple[float, Attack, Intent, Severity]] = [
            (h.weight, h.attack, h.intent, h.severity) for h in result.hits
        ]
        for y in result.yara_hits:
            try:
                candidates.append((
                    y["weight"], Attack(y["attack"]), Intent(y["intent"]), Severity(y["severity"]),
                ))
            except ValueError:
                continue

        if not candidates:
            return

        candidates.sort(key=lambda c: c[0], reverse=True)
        best_weight, attack, intent, severity = candidates[0]
        result.attack, result.intent, result.severity = attack, intent, severity
        result.confidence = best_weight

        # Corroboration bonus: independent rules agreeing on the same class is
        # stronger evidence than one rule firing, but the bonus saturates so a
        # verbose payload cannot manufacture certainty by matching many rules.
        agreeing = sum(1 for w, a, _, _ in candidates if a == attack)
        corroboration = min(0.12, 0.04 * (agreeing - 1))
        result.score = min(100.0, 100.0 * min(1.0, best_weight + corroboration))
        result.fast_path_block = best_weight >= FAST_BLOCK_CONFIDENCE

    # ------------------------------------------------------------------ #
    def status(self) -> dict:
        from app.rules.patterns import ALL_PATTERNS

        return {
            "regex_patterns": len(ALL_PATTERNS),
            "yara_loaded": self._yara is not None,
            "yara_error": self._yara_error,
        }


_engine: RuleEngine | None = None


def get_rule_engine() -> RuleEngine:
    global _engine
    if _engine is None:
        _engine = RuleEngine()
    return _engine
