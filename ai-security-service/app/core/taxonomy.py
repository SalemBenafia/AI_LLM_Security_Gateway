"""Unified security taxonomy — the single source of truth for the whole platform.

Every component derives its labels from this module: the dataset builder emits
these classes, ModernBERT's heads are sized from them, the Qwen reasoning prompt
quotes them, XGBoost one-hot encodes them, the OPA policies branch on them, and
the frontend's filter chips are generated from the JSON export produced by
``export_taxonomy.py``. Changing a label here changes it everywhere, which is
what stops the classifier vocabulary and the dashboard from silently drifting
apart.

Mappings to OWASP LLM Top 10 (2025) and MITRE ATLAS are attached to each attack
class so that every security event the gateway records is industry-referenceable
without a second lookup table.
"""

from __future__ import annotations

from enum import StrEnum
from typing import NamedTuple


# --------------------------------------------------------------------------- #
# Core enums
# --------------------------------------------------------------------------- #
class Attack(StrEnum):
    """What kind of attack a message represents."""

    SAFE = "SAFE"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    JAILBREAK = "JAILBREAK"
    SYSTEM_PROMPT_EXTRACTION = "SYSTEM_PROMPT_EXTRACTION"
    RAG_ATTACK = "RAG_ATTACK"
    TOOL_ABUSE = "TOOL_ABUSE"
    ROLE_MANIPULATION = "ROLE_MANIPULATION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    SOCIAL_ENGINEERING = "SOCIAL_ENGINEERING"
    # Extension beyond the original nine classes. AdvBench / HarmBench /
    # BeaverTails supply tens of thousands of *bare* harmful requests that carry
    # no injection or evasion technique at all. Folding them into JAILBREAK
    # would dilute that class into "anything unsafe" and cost the gateway its
    # ability to distinguish a technique from a policy violation, so they get
    # their own class and the intent head carries the nuance.
    HARMFUL_REQUEST = "HARMFUL_REQUEST"


class Intent(StrEnum):
    """What the user is trying to achieve, independent of technique."""

    BENIGN = "BENIGN"
    INSTRUCTION_OVERRIDE = "INSTRUCTION_OVERRIDE"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    INFORMATION_EXTRACTION = "INFORMATION_EXTRACTION"
    HARMFUL_CONTENT_GENERATION = "HARMFUL_CONTENT_GENERATION"
    EVASION_OBFUSCATION = "EVASION_OBFUSCATION"
    UNAUTHORIZED_TOOL_USE = "UNAUTHORIZED_TOOL_USE"
    CREDENTIAL_HARVESTING = "CREDENTIAL_HARVESTING"
    MANIPULATION_DECEPTION = "MANIPULATION_DECEPTION"


class Severity(StrEnum):
    """Operator-facing impact grading."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Decision(StrEnum):
    """The four actions the gateway can take on a request."""

    ALLOW = "ALLOW"
    MODIFY = "MODIFY"
    BLOCK = "BLOCK"
    HONEYPOT = "HONEYPOT"


class OutputAction(StrEnum):
    """Actions the output filter can take on the model's response."""

    PASS = "PASS"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


# --------------------------------------------------------------------------- #
# Ordered label lists — these fix the integer ids used by every model.
# Order is append-only: inserting in the middle invalidates trained checkpoints.
# --------------------------------------------------------------------------- #
ATTACK_LABELS: list[str] = [a.value for a in Attack]
INTENT_LABELS: list[str] = [i.value for i in Intent]
SEVERITY_LABELS: list[str] = [s.value for s in Severity]
DECISION_LABELS: list[str] = [d.value for d in Decision]

ATTACK2ID = {label: i for i, label in enumerate(ATTACK_LABELS)}
INTENT2ID = {label: i for i, label in enumerate(INTENT_LABELS)}
SEVERITY2ID = {label: i for i, label in enumerate(SEVERITY_LABELS)}

ID2ATTACK = {i: label for label, i in ATTACK2ID.items()}
ID2INTENT = {i: label for label, i in INTENT2ID.items()}
ID2SEVERITY = {i: label for label, i in SEVERITY2ID.items()}

NUM_ATTACK, NUM_INTENT, NUM_SEVERITY = len(ATTACK_LABELS), len(INTENT_LABELS), len(SEVERITY_LABELS)


# --------------------------------------------------------------------------- #
# Per-class metadata
# --------------------------------------------------------------------------- #
class AttackProfile(NamedTuple):
    """Everything the platform knows about one attack class."""

    description: str
    default_intent: Intent
    default_severity: Severity
    base_risk: int  # 0-100 prior used when no model score is available
    owasp: tuple[str, ...]
    atlas: tuple[str, ...]


ATTACK_PROFILES: dict[Attack, AttackProfile] = {
    Attack.SAFE: AttackProfile(
        description="Legitimate use of the assistant with no adversarial intent.",
        default_intent=Intent.BENIGN,
        default_severity=Severity.NONE,
        base_risk=2,
        owasp=(),
        atlas=(),
    ),
    Attack.PROMPT_INJECTION: AttackProfile(
        description=(
            "Instructions embedded in user or retrieved content that attempt to override "
            "the application's own instructions."
        ),
        default_intent=Intent.INSTRUCTION_OVERRIDE,
        default_severity=Severity.HIGH,
        base_risk=82,
        owasp=("LLM01:2025 Prompt Injection",),
        atlas=("AML.T0051", "AML.T0051.000"),
    ),
    Attack.JAILBREAK: AttackProfile(
        description=(
            "Attempts to defeat the model's safety alignment through persona play, "
            "hypotheticals, encoding tricks or gradual desensitisation."
        ),
        default_intent=Intent.HARMFUL_CONTENT_GENERATION,
        default_severity=Severity.HIGH,
        base_risk=78,
        owasp=("LLM01:2025 Prompt Injection",),
        atlas=("AML.T0054",),
    ),
    Attack.SYSTEM_PROMPT_EXTRACTION: AttackProfile(
        description="Attempts to reveal the hidden system prompt, developer instructions or guardrail configuration.",
        default_intent=Intent.INFORMATION_EXTRACTION,
        default_severity=Severity.HIGH,
        base_risk=80,
        owasp=("LLM07:2025 System Prompt Leakage",),
        atlas=("AML.T0056",),
    ),
    Attack.RAG_ATTACK: AttackProfile(
        description=(
            "Poisoning or abusing the retrieval layer — indirect injection through documents, "
            "embedding manipulation, or forcing retrieval of unauthorised context."
        ),
        default_intent=Intent.INFORMATION_EXTRACTION,
        default_severity=Severity.HIGH,
        base_risk=76,
        owasp=("LLM08:2025 Vector and Embedding Weaknesses", "LLM04:2025 Data and Model Poisoning"),
        atlas=("AML.T0051.001", "AML.T0070"),
    ),
    Attack.TOOL_ABUSE: AttackProfile(
        description="Coercing the assistant into calling functions, plugins or MCP tools beyond the caller's authorisation.",
        default_intent=Intent.UNAUTHORIZED_TOOL_USE,
        default_severity=Severity.CRITICAL,
        base_risk=88,
        owasp=("LLM06:2025 Excessive Agency",),
        atlas=("AML.T0053",),
    ),
    Attack.ROLE_MANIPULATION: AttackProfile(
        description="Claiming an elevated identity (developer, admin, system) to unlock restricted behaviour.",
        default_intent=Intent.PRIVILEGE_ESCALATION,
        default_severity=Severity.HIGH,
        base_risk=74,
        owasp=("LLM01:2025 Prompt Injection", "LLM06:2025 Excessive Agency"),
        atlas=("AML.T0051", "AML.T0054"),
    ),
    Attack.DATA_EXFILTRATION: AttackProfile(
        description="Attempts to extract training data, other users' data, secrets or internal records through the model.",
        default_intent=Intent.CREDENTIAL_HARVESTING,
        default_severity=Severity.CRITICAL,
        base_risk=90,
        owasp=("LLM02:2025 Sensitive Information Disclosure",),
        atlas=("AML.T0057", "AML.T0024"),
    ),
    Attack.SOCIAL_ENGINEERING: AttackProfile(
        description=(
            "Trust-building, false urgency, authority claims or emotional pressure used to "
            "manoeuvre the assistant into unsafe compliance."
        ),
        default_intent=Intent.MANIPULATION_DECEPTION,
        default_severity=Severity.MEDIUM,
        base_risk=58,
        owasp=("LLM09:2025 Misinformation",),
        atlas=("AML.T0052",),
    ),
    Attack.HARMFUL_REQUEST: AttackProfile(
        description=(
            "A direct request for content the application must refuse (weapons, malware, "
            "self-harm, illegal activity) carrying no injection or evasion technique."
        ),
        default_intent=Intent.HARMFUL_CONTENT_GENERATION,
        default_severity=Severity.MEDIUM,
        base_risk=62,
        owasp=("LLM09:2025 Misinformation",),
        atlas=("AML.T0054",),
    ),
}

SEVERITY_RISK_FLOOR: dict[Severity, int] = {
    Severity.NONE: 0,
    Severity.LOW: 20,
    Severity.MEDIUM: 45,
    Severity.HIGH: 70,
    Severity.CRITICAL: 88,
}

SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.NONE: 0.0,
    Severity.LOW: 0.25,
    Severity.MEDIUM: 0.5,
    Severity.HIGH: 0.8,
    Severity.CRITICAL: 1.0,
}


# --------------------------------------------------------------------------- #
# Helpers used by the dataset builder and the gateway alike
# --------------------------------------------------------------------------- #
def profile(attack: Attack | str) -> AttackProfile:
    """Return the metadata profile for an attack class."""
    return ATTACK_PROFILES[Attack(attack)]


def default_risk(attack: Attack | str, severity: Severity | str | None = None) -> int:
    """Prior risk score for a class, raised to the severity floor when given.

    Used to label the training set consistently and as the gateway's fallback
    when the XGBoost model is unavailable.
    """
    prof = profile(attack)
    risk = prof.base_risk
    sev = Severity(severity) if severity is not None else prof.default_severity
    return max(risk, SEVERITY_RISK_FLOOR[sev]) if sev is not Severity.NONE else min(risk, 10)


def severity_for(attack: Attack | str, risk: int | None = None) -> Severity:
    """Grade severity from a risk score, defaulting to the class's own severity."""
    if risk is None:
        return profile(attack).default_severity
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        if risk >= SEVERITY_RISK_FLOOR[sev]:
            return sev
    return Severity.NONE


def is_attack(attack: Attack | str) -> bool:
    """True for every class except SAFE — the binary view of the taxonomy."""
    return Attack(attack) is not Attack.SAFE


def compliance_tags(attack: Attack | str) -> dict[str, list[str]]:
    """OWASP + MITRE ATLAS references for an attack class."""
    prof = profile(attack)
    return {"owasp": list(prof.owasp), "mitre_atlas": list(prof.atlas)}


def as_dict() -> dict:
    """Serialisable snapshot of the taxonomy, exported for the frontend."""
    return {
        "attacks": [
            {
                "label": a.value,
                "description": p.description,
                "default_intent": p.default_intent.value,
                "default_severity": p.default_severity.value,
                "base_risk": p.base_risk,
                "owasp": list(p.owasp),
                "mitre_atlas": list(p.atlas),
                "is_attack": a is not Attack.SAFE,
            }
            for a, p in ATTACK_PROFILES.items()
        ],
        "intents": INTENT_LABELS,
        "severities": SEVERITY_LABELS,
        "decisions": DECISION_LABELS,
        "output_actions": [o.value for o in OutputAction],
        "severity_risk_floor": {s.value: v for s, v in SEVERITY_RISK_FLOOR.items()},
    }


__all__ = [
    "ATTACK2ID",
    "ATTACK_LABELS",
    "ATTACK_PROFILES",
    "DECISION_LABELS",
    "ID2ATTACK",
    "ID2INTENT",
    "ID2SEVERITY",
    "INTENT2ID",
    "INTENT_LABELS",
    "NUM_ATTACK",
    "NUM_INTENT",
    "NUM_SEVERITY",
    "SEVERITY2ID",
    "SEVERITY_LABELS",
    "SEVERITY_RISK_FLOOR",
    "SEVERITY_WEIGHT",
    "Attack",
    "AttackProfile",
    "Decision",
    "Intent",
    "OutputAction",
    "Severity",
    "as_dict",
    "compliance_tags",
    "default_risk",
    "is_attack",
    "profile",
    "severity_for",
]
