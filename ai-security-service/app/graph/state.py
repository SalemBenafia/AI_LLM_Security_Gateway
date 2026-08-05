"""Shared state for the LangGraph orchestration.

One mutable dict flows through every node. Using a plain ``TypedDict`` (rather
than passing agent outputs around explicitly) is what lets the ModernBERT
forward pass be computed once by the detection node and reused by the intent
node, and lets the reasoning agent see the complete evidence chain without every
edge having to declare it.
"""

from __future__ import annotations

from typing import Annotated, Any, TypedDict

from app.core.schemas import AgentFinding, PIIFinding, ToolViolation


def _merge_findings(left: list[AgentFinding], right: list[AgentFinding]) -> list[AgentFinding]:
    """Reducer so parallel branches can both append findings without clobbering."""
    combined = list(left or [])
    seen = {f.agent for f in combined}
    for finding in right or []:
        if finding.agent not in seen:
            combined.append(finding)
            seen.add(finding.agent)
    return combined


class GatewayState(TypedDict, total=False):
    # ---- request ----
    request_id: str
    messages: list[dict[str, str]]
    user: str | None
    user_role: str
    conversation_id: str | None
    session_id: str | None
    tools_requested: list[dict[str, Any]]
    retrieved_context: list[str]

    # ---- configuration ----
    policy: dict[str, Any]

    # ---- accumulated evidence ----
    findings: Annotated[list[AgentFinding], _merge_findings]
    rule_result: Any
    detection_result: dict[str, Any]
    session_features: dict[str, float]
    conversation_history: list[dict[str, Any]]
    user_profile: dict[str, Any]
    pii_findings: list[PIIFinding]
    tool_violations: list[ToolViolation]
    context_verdict: dict[str, Any]
    reasoning_verdict: dict[str, Any]

    # ---- outcome ----
    risk_score: float
    effective_score: float
    decision: str
    policy_reasons: list[str]
    unknown_attack: bool
    fast_path: bool
    running_risk: float
    started_at: float
