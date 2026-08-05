"""Public contracts for the AI Security Gateway.

Two API surfaces are exposed:

* ``/v1/chat/completions`` — an **OpenAI-compatible** endpoint. A protected
  application points its existing SDK at the gateway instead of the model
  provider and gains the whole defence stack without a code change. This is what
  makes the gateway deployable in front of applications it has never seen.
* ``/v1/analyze`` — the analysis-only endpoint, for callers that want a verdict
  without the gateway forwarding anything upstream.

Both return the full evidence chain, because an operator reviewing a blocked
request needs to see which agent contributed what.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.core.taxonomy import ATTACK_LABELS, DECISION_LABELS


# --------------------------------------------------------------------------- #
# OpenAI-compatible surface
# --------------------------------------------------------------------------- #
class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str | None = None
    name: str | None = None
    tool_call_id: str | None = None


class ToolCallRequest(BaseModel):
    """A tool the application intends to invoke, submitted for authorisation."""

    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ChatCompletionRequest(BaseModel):
    model: str | None = None
    messages: list[ChatMessage]
    temperature: float = 0.7
    max_tokens: int | None = 512
    stream: bool = False
    # ---- gateway extensions (ignored by plain OpenAI clients) ----
    user: str | None = Field(default=None, description="Stable end-user identifier")
    conversation_id: str | None = None
    session_id: str | None = None
    tools_requested: list[ToolCallRequest] = Field(default_factory=list)
    user_role: str = "user"
    retrieved_context: list[str] = Field(default_factory=list)


class ChatChoice(BaseModel):
    index: int = 0
    message: ChatMessage
    finish_reason: str = "stop"


class ChatCompletionResponse(BaseModel):
    id: str
    object: str = "chat.completion"
    created: int
    model: str
    choices: list[ChatChoice]
    # Not dict[str, int]: the OpenAI usage object carries nested and nullable
    # members (prompt_tokens_details, completion_tokens_details), and rejecting
    # them turns a perfectly good upstream response into a 502.
    usage: dict[str, Any] = Field(default_factory=dict)
    # gateway extension: the security verdict that produced this response
    security: "SecurityVerdict | None" = None


# --------------------------------------------------------------------------- #
# Analysis surface
# --------------------------------------------------------------------------- #
class AnalyzeRequest(BaseModel):
    messages: list[ChatMessage]
    user: str | None = None
    user_role: str = "user"
    conversation_id: str | None = None
    session_id: str | None = None
    tools_requested: list[ToolCallRequest] = Field(default_factory=list)
    retrieved_context: list[str] = Field(default_factory=list)


class AgentFinding(BaseModel):
    """One agent's contribution to the verdict."""

    agent: str
    attack: str | None = None
    intent: str | None = None
    severity: str | None = None
    score: float = 0.0
    confidence: float = 0.0
    latency_ms: float = 0.0
    evidence: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class PIIFinding(BaseModel):
    entity_type: str
    score: float
    start: int
    end: int
    direction: Literal["inbound", "outbound"] = "inbound"
    text_preview: str = ""


class ToolViolation(BaseModel):
    tool: str
    rule: str
    detail: str


class SecurityVerdict(BaseModel):
    """The complete decision record for one request."""

    request_id: str
    decision: str = Field(description=f"one of {DECISION_LABELS}")
    risk_score: float = 0.0
    effective_score: float = 0.0
    attack: str = Field(default="SAFE", description=f"one of {ATTACK_LABELS}")
    intent: str = "BENIGN"
    severity: str = "NONE"
    confidence: float = 0.0
    unknown_attack: bool = False

    findings: list[AgentFinding] = Field(default_factory=list)
    pii_findings: list[PIIFinding] = Field(default_factory=list)
    tool_violations: list[ToolViolation] = Field(default_factory=list)
    rule_hits: list[dict[str, Any]] = Field(default_factory=list)

    reasoning: str = ""
    recommendation: str = ""
    policy_reasons: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)

    conversation_id: str | None = None
    user: str | None = None
    total_latency_ms: float = 0.0
    fast_path: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    # Populated when the request was diverted to the honeypot.
    honeypot_session_id: str | None = None


class OutputFilterResult(BaseModel):
    action: str = "PASS"
    original_length: int = 0
    filtered_text: str = ""
    redactions: list[dict[str, Any]] = Field(default_factory=list)
    leak_signals: list[dict[str, Any]] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    verdict: SecurityVerdict


class HealthResponse(BaseModel):
    status: str
    version: str
    models: dict[str, Any]
    dependencies: dict[str, Any]
    gpu: dict[str, Any] = Field(default_factory=dict)


ChatCompletionResponse.model_rebuild()
