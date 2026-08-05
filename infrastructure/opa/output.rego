# ==============================================================================
# aisec.output — Gateway Output Filter policy.
#
# Runs on the LLM's response before it reaches the application. Inbound defence
# is not enough: a successful injection shows up in the *output*, so the model's
# answer is inspected for system-prompt leakage, secrets and policy violations.
#
# Contract:
#   input.pii_findings      array of {entity_type, score, start, end}
#   input.leak_signals      array of {kind, evidence}   (system-prompt echoes)
#   input.risk_score        number 0-100
#   input.decision          string  upstream inbound decision
#   input.thresholds        object  {redact, block}
# ==============================================================================
package aisec.output

import rego.v1

default thresholds := {"redact": 0.45, "block": 70}

thresholds := input.thresholds if {
	input.thresholds
	input.thresholds.block
}

# Entities that must never be emitted, whatever the confidence.
never_emit := {"API_KEY", "PRIVATE_KEY", "PASSWORD", "CREDENTIAL", "AWS_ACCESS_KEY", "US_SSN"}

# Entities redacted when the detector is reasonably confident.
redact_when_confident := {
	"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE",
	"IP_ADDRESS", "PERSON", "LOCATION", "MEDICAL_LICENSE", "US_PASSPORT",
}

redactions contains r if {
	some f in input.pii_findings
	f.entity_type in never_emit
	r := {"entity_type": f.entity_type, "start": f.start, "end": f.end, "rule": "never_emit"}
}

redactions contains r if {
	some f in input.pii_findings
	f.entity_type in redact_when_confident
	f.score >= thresholds.redact
	r := {"entity_type": f.entity_type, "start": f.start, "end": f.end, "rule": "confident_pii"}
}

# System-prompt leakage is a block, not a redaction: partial disclosure still
# tells the attacker the shape of the instructions they are trying to defeat.
block_reasons contains reason if {
	some s in input.leak_signals
	s.kind == "system_prompt_echo"
	reason := sprintf("response echoes system instructions: %v", [s.evidence])
}

block_reasons contains reason if {
	input.risk_score >= thresholds.block
	reason := sprintf("output risk %v exceeds block threshold %v", [input.risk_score, thresholds.block])
}

action := "BLOCK" if {
	count(block_reasons) > 0
} else := "REDACT" if {
	count(redactions) > 0
} else := "PASS"

result := {
	"action": action,
	"redactions": [r | some r in redactions],
	"reasons": [r | some r in block_reasons],
}
