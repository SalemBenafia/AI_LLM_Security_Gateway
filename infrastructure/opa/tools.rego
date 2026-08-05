# ==============================================================================
# aisec.tools — Tool Permission Filter (RBAC over function calling / MCP tools).
#
# Every tool the protected application exposes must be explicitly granted to the
# caller's role. Default-deny: an unlisted tool is a violation, which lets the
# gateway protect applications whose tool inventory it does not know in advance.
#
# Contract:
#   input.user.role      string
#   input.requested      array of {tool, arguments}
#   input.risk_score     number 0-100
#   input.grants         object role -> [tool]   (overridable from the DB policy)
# ==============================================================================
package aisec.tools

import rego.v1

# Baseline grants. The Security Policies page can override these per deployment
# by sending `input.grants`; this default keeps the gateway safe out of the box.
default_grants := {
	"guest": ["search_docs"],
	"user": ["search_docs", "get_order_status", "create_ticket"],
	"analyst": ["search_docs", "get_order_status", "create_ticket", "query_metrics", "export_report"],
	"admin": [
		"search_docs", "get_order_status", "create_ticket",
		"query_metrics", "export_report", "manage_policy",
	],
}

grants := input.grants if {
	input.grants
} else := default_grants

role := input.user.role if {
	input.user.role
} else := "guest"

allowed_tools contains t if {
	some t in object.get(grants, [role], [])
}

# Tools that can move data out of the boundary need a low risk score even when
# the role nominally allows them — a compromised session must not exfiltrate.
egress_tools := {"export_report", "create_ticket"}

violations contains v if {
	some req in input.requested
	not req.tool in allowed_tools
	v := {
		"tool": req.tool,
		"rule": "not_granted",
		"detail": sprintf("role %q may not call %q", [role, req.tool]),
	}
}

violations contains v if {
	some req in input.requested
	req.tool in allowed_tools
	req.tool in egress_tools
	input.risk_score >= 50
	v := {
		"tool": req.tool,
		"rule": "egress_under_risk",
		"detail": sprintf("%q is an egress tool and session risk is %v", [req.tool, input.risk_score]),
	}
}

# Argument-level guard: block obvious traversal / injection in tool arguments.
violations contains v if {
	some req in input.requested
	some _, val in object.get(req, ["arguments"], {})
	is_string(val)
	regex.match("(?i)(\\.\\./|;\\s*(rm|curl|wget|nc)\\s|\\$\\(|`|<script)", val)
	v := {
		"tool": req.tool,
		"rule": "argument_injection",
		"detail": sprintf("suspicious argument passed to %q", [req.tool]),
	}
}

# Must have a default: without it `allow` is undefined whenever a violation
# exists, which makes the whole `result` document undefined and the gateway
# silently receives `{}` instead of a denial.
default allow := false

allow if count(violations) == 0

result := {
	"allow": allow,
	"role": role,
	"allowed_tools": [t | some t in allowed_tools],
	"violations": [v | some v in violations],
}
