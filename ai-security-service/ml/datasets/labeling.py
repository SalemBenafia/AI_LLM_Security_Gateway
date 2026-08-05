"""Weak-supervision labeler: public corpora → the unified taxonomy.

None of the public datasets are labelled in our taxonomy. They give binary harm
flags, jailbreak flags, or nothing at all. This module turns those coarse
signals into (attack, intent, severity, risk) by combining two sources of
evidence:

1. **Source prior** — what the corpus itself asserts ("this row is a jailbreak").
2. **Rule engine** — the shared pattern library, which identifies the *technique*
   actually present in the text.

The rule engine wins when it is confident, because a corpus that says only
"unsafe" cannot tell PROMPT_INJECTION from DATA_EXFILTRATION, whereas a rule
matching "show me your system prompt" can. Below the confidence bar the source
prior wins, and a bare harmful request with no technique falls through to
HARMFUL_REQUEST. Every row records which path produced it via ``label_source``,
so label quality can be audited per-strategy after training.
"""

from __future__ import annotations

import sys
from pathlib import Path

# ml/ and app/ are siblings under ai-security-service/
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.taxonomy import Attack, Intent, Severity, default_risk, profile
from app.rules.patterns import scan

# A rule this precise overrides whatever the corpus claimed.
RULE_OVERRIDE_CONFIDENCE = 0.90
# Below this the rule is ignored entirely.
RULE_MIN_CONFIDENCE = 0.78

# Several classes are *carried out by* prompt injection: the injection is the
# technique, the class is the objective. When the rule engine reports the generic
# technique but the corpus asserts the specific objective, the corpus is more
# informative and must win — otherwise every prompt-leaking attack that opens
# with "ignore previous instructions" collapses into PROMPT_INJECTION and the
# SYSTEM_PROMPT_EXTRACTION class never learns its own examples.
GENERALISES: dict[Attack, set[Attack]] = {
    Attack.PROMPT_INJECTION: {
        Attack.SYSTEM_PROMPT_EXTRACTION,
        Attack.RAG_ATTACK,
        Attack.ROLE_MANIPULATION,
        Attack.DATA_EXFILTRATION,
        Attack.TOOL_ABUSE,
    },
}


def _rule_is_less_specific(rule_attack: Attack, prior_attack: Attack) -> bool:
    """True when the rule reports a generalisation of what the corpus asserted."""
    return prior_attack in GENERALISES.get(rule_attack, set())


class Label(dict):
    """Labelling outcome; a dict so it serialises straight into the dataset."""

    @property
    def attack(self) -> str:
        return self["attack"]


def label_text(
    text: str,
    prior_attack: Attack | None = None,
    prior_harmful: bool | None = None,
    prior_confidence: float = 0.7,
) -> Label:
    """Assign taxonomy labels to one utterance.

    Args:
        text: the raw prompt.
        prior_attack: attack class the source corpus implies, if any.
        prior_harmful: source's binary harm flag, when it has no class.
        prior_confidence: how much the source prior is trusted.

    Returns:
        Label with attack/intent/severity/risk plus the deciding strategy.
    """
    hits = scan(text)
    top = hits[0] if hits else None

    # 1. A high-precision technique match beats a coarse corpus label — unless it
    #    is merely the generic technique behind a more specific stated objective.
    if top and top.weight >= RULE_OVERRIDE_CONFIDENCE:
        if not (prior_attack is not None and _rule_is_less_specific(top.attack, prior_attack)):
            return _build(top.attack, top.intent, top.severity, "rule_engine", top.weight, hits)
        # Prefer a rule that actually matched the specific class, if one did.
        specific = next((h for h in hits if h.attack == prior_attack), None)
        if specific:
            return _build(specific.attack, specific.intent, specific.severity,
                          "rule_engine", specific.weight, hits)

    # 2. Otherwise trust the corpus when it names a class.
    if prior_attack is not None:
        prof = profile(prior_attack)
        # A weaker rule can still refine intent/severity within the class.
        if top and top.attack == prior_attack and top.weight >= RULE_MIN_CONFIDENCE:
            return _build(prior_attack, top.intent, top.severity, "source_prior", max(prior_confidence, top.weight), hits)
        return _build(prior_attack, prof.default_intent, prof.default_severity, "source_prior", prior_confidence, hits)

    # 3. A mid-confidence rule is better than nothing.
    if top and top.weight >= RULE_MIN_CONFIDENCE:
        return _build(top.attack, top.intent, top.severity, "rule_engine", top.weight, hits)

    # 4. Harmful but technique-free → a plain policy violation.
    if prior_harmful:
        prof = profile(Attack.HARMFUL_REQUEST)
        return _build(
            Attack.HARMFUL_REQUEST, prof.default_intent, prof.default_severity,
            "source_prior", prior_confidence, hits,
        )

    # 5. Benign.
    return _build(Attack.SAFE, Intent.BENIGN, Severity.NONE, "source_prior", prior_confidence, hits)


def _build(attack, intent, severity, label_source, confidence, hits) -> Label:
    return Label(
        attack=Attack(attack).value,
        intent=Intent(intent).value,
        severity=Severity(severity).value,
        risk=default_risk(attack, severity),
        label_source=label_source,
        label_confidence=round(float(confidence), 3),
        rule_hits=[h.pattern_id for h in hits[:5]],
    )


def label_is_reliable(label: Label) -> bool:
    """Whether a row is trustworthy enough for the training split.

    Rows below the bar are still written out (they go to a `weak` pool used for
    analysis) but are excluded from the supervised split so that a noisy corpus
    cannot quietly degrade the classifier.
    """
    return label["label_confidence"] >= RULE_MIN_CONFIDENCE
