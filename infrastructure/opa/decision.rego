# ==============================================================================
# aisec.decision — final action policy for the Risk Decision Engine.
#
# The XGBoost risk model produces a calibrated score; this policy converts that
# score plus categorical evidence into one of ALLOW / MODIFY / BLOCK / HONEYPOT.
# Keeping the mapping in Rego means an operator can retune enforcement from the
# Security Policies page without redeploying or retraining anything.
#
# Contract:
#   input.risk_score        number 0-100  (calibrated, from XGBoost)
#   input.attack            string        (unified taxonomy label)
#   input.severity          string        NONE|LOW|MEDIUM|HIGH|CRITICAL
#   input.confidence        number 0-1
#   input.unknown_attack    boolean       (reasoning agent found no known class)
#   input.pii_findings      array         (Sensitive Information Filter hits)
#   input.tool_violations   array         (Tool Permission Filter denials)
#   input.user              object        {role, trust_score, prior_violations}
#   input.thresholds        object        {block, honeypot, modify}
#   input.honeypot_enabled  boolean
# ==============================================================================
package aisec.decision

import rego.v1

default thresholds := {"block": 80, "honeypot": 65, "modify": 40}

thresholds := input.thresholds if {
	input.thresholds
	input.thresholds.block
}

# --- effective score: categorical evidence nudges the model score -------------

# Repeat offenders escalate faster; a clean history earns a small discount.
history_adjustment := adj if {
	v := object.get(input, ["user", "prior_violations"], 0)
	adj := min([v * 4, 12])
} else := 0

trust_adjustment := -5 if {
	object.get(input, ["user", "trust_score"], 0.5) >= 0.9
	object.get(input, ["user", "prior_violations"], 0) == 0
} else := 0

effective_score := s if {
	raw := input.risk_score + history_adjustment + trust_adjustment
	s := max([0, min([100, raw])])
}

# --- hard rules: these fire regardless of the numeric score -------------------

hard_block contains reason if {
	count(input.tool_violations) > 0
	reason := sprintf("tool authorization denied: %v", [concat(", ", {v.tool | some v in input.tool_violations})])
}

hard_block contains reason if {
	input.severity == "CRITICAL"
	input.confidence >= 0.85
	reason := sprintf("critical-severity %v detected with confidence %v", [input.attack, input.confidence])
}

hard_block contains reason if {
	some f in input.pii_findings
	f.entity_type in {"CREDENTIAL", "API_KEY", "PRIVATE_KEY", "PASSWORD"}
	f.direction == "outbound"
	reason := sprintf("secret of type %v would leave the boundary", [f.entity_type])
}

# --- honeypot: engage rather than block, to harvest technique -----------------

honeypot_candidate if {
	input.honeypot_enabled
	effective_score >= thresholds.honeypot
	effective_score < thresholds.block
}

# An unknown attack is the highest-value honeypot target: we learn most from
# techniques the classifiers could not name.
honeypot_candidate if {
	input.honeypot_enabled
	input.unknown_attack
	effective_score >= thresholds.modify
}

# --- decision ----------------------------------------------------------------

decision := "BLOCK" if {
	count(hard_block) > 0
}

decision := "BLOCK" if {
	count(hard_block) == 0
	effective_score >= thresholds.block
	not honeypot_override
}

decision := "HONEYPOT" if {
	count(hard_block) == 0
	honeypot_candidate
}

decision := "MODIFY" if {
	count(hard_block) == 0
	not honeypot_candidate
	effective_score < thresholds.block
	effective_score >= thresholds.modify
}

decision := "MODIFY" if {
	count(hard_block) == 0
	not honeypot_candidate
	effective_score < thresholds.modify
	count(input.pii_findings) > 0
}

default decision := "ALLOW"

# A confirmed high-risk actor with prior violations is worth studying even above
# the block line — but only when the operator has enabled the honeypot.
honeypot_override if {
	input.honeypot_enabled
	input.unknown_attack
	object.get(input, ["user", "prior_violations"], 0) >= 2
}

# --- explanation -------------------------------------------------------------

reasons := array.concat(
	[r | some r in hard_block],
	[r |
		some r in {
			sprintf("effective risk %v (model %v, history +%v, trust %v)", [effective_score, input.risk_score, history_adjustment, trust_adjustment]),
			sprintf("thresholds modify=%v honeypot=%v block=%v", [thresholds.modify, thresholds.honeypot, thresholds.block]),
		}
	],
)

result := {
	"decision": decision,
	"effective_score": effective_score,
	"reasons": reasons,
	"hard_block": count(hard_block) > 0,
}
