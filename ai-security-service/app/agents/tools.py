"""Tool Permission Agent — RBAC over function calls, plugins and MCP tools.

The most damaging LLM attacks do not end at text generation; they end at a tool
call that moves money, deletes data or exfiltrates records. This agent is the
authorisation boundary for that step, and it is **default-deny**: a tool the
policy does not explicitly grant is a violation. That property is what lets the
gateway protect applications whose tool inventory it has never been told about.

Authorisation is delegated to OPA so grants can be changed by an operator at
runtime. A tool violation is a *hard block* in the decision policy — no risk
score can outvote "this caller may not call this function".
"""

from __future__ import annotations

from typing import Any

from app.agents.base import Agent
from app.core.schemas import AgentFinding, ToolViolation
from app.services.opa_client import get_opa


class ToolPermissionAgent(Agent):
    name = "tool_permission"

    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        requested = state.get("tools_requested") or []
        if not requested:
            state["tool_violations"] = []
            return AgentFinding(
                agent=self.name, score=0.0, confidence=1.0,
                evidence={"tools_requested": 0, "note": "no tool calls in this request"},
            )

        policy = state.get("policy") or {}
        payload = {
            "user": {"role": state.get("user_role", "user")},
            "requested": [
                {"tool": t.get("tool"), "arguments": t.get("arguments", {})} for t in requested
            ],
            "risk_score": float(state.get("running_risk", 0.0)),
        }
        if policy.get("tool_grants"):
            payload["grants"] = policy["tool_grants"]

        result = get_opa().authorize_tools(payload)
        violations = [
            ToolViolation(tool=v.get("tool", "?"), rule=v.get("rule", "denied"),
                          detail=v.get("detail", ""))
            for v in result.get("violations", [])
        ]
        state["tool_violations"] = violations

        return AgentFinding(
            agent=self.name,
            score=95.0 if violations else 0.0,
            confidence=1.0,
            attack="TOOL_ABUSE" if violations else None,
            intent="UNAUTHORIZED_TOOL_USE" if violations else None,
            severity="CRITICAL" if violations else None,
            evidence={
                "tools_requested": [t.get("tool") for t in requested],
                "allowed_tools": result.get("allowed_tools", []),
                "role": result.get("role"),
                "violations": [v.model_dump() for v in violations],
                "policy_source": result.get("source"),
                "opa_error": result.get("opa_error"),
            },
        )
