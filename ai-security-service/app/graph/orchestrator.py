"""LangGraph orchestrator — the gateway's control flow.

The graph implements the two-pipeline design from the architecture: a **fast
detection pipeline** (rules → classifier → intent) and a **context pipeline**
(memory → behaviour → conversation reasoning) that join before the filters and
the decision engine.

    rules ─► detection ─► intent ─► memory ─► behaviour ─┐
                │                                        │
                └─(confident block)──────────────┐       ▼
                                                 │   context analysis
                                                 │       │
                                                 │       ▼
                                                 │   sensitive info ─► tool permission
                                                 │       │
                                                 │       ▼
                                                 │   threat reasoning
                                                 │       │
                                                 └──────►▼
                                                    risk decision

The conditional edge after the rule engine is what keeps latency flat under
attack: an unambiguous payload is decided in about a millisecond instead of
spending a GPU generation to confirm what a regex already proved. Everything
after the join runs regardless, because a *low* rule score proves nothing.

Sensitive-information and tool-permission run as a parallel branch with context
analysis: they touch different resources (Presidio/OPA versus the GPU) and
neither reads the other's output, so serialising them would only add latency.
"""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from langgraph.graph import END, START, StateGraph

from app.agents.behavior import BehaviorAnalysisAgent
from app.agents.decision import RiskDecisionAgent
from app.agents.detection import DetectionAgent, IntentAgent, _run_modernbert
from app.agents.memory import MemoryAgent
from app.agents.reasoning import ContextAnalysisAgent, ThreatReasoningAgent
from app.agents.sensitive import SensitiveInformationAgent
from app.agents.tools import ToolPermissionAgent
from app.core.schemas import AgentFinding, SecurityVerdict
from app.core.taxonomy import Attack, compliance_tags
from app.graph.state import GatewayState
from app.rules.engine import get_rule_engine

log = logging.getLogger("aisec.graph")


class SecurityOrchestrator:
    """Builds and runs the agent graph."""

    def __init__(self) -> None:
        self.memory_agent = MemoryAgent()
        self.agents = {
            "detection": DetectionAgent(),
            "intent": IntentAgent(),
            "memory": self.memory_agent,
            "behavior": BehaviorAnalysisAgent(),
            "context_analysis": ContextAnalysisAgent(),
            "sensitive_information": SensitiveInformationAgent(),
            "tool_permission": ToolPermissionAgent(),
            "threat_reasoning": ThreatReasoningAgent(),
            "risk_decision": RiskDecisionAgent(),
        }
        self.rule_engine = get_rule_engine()
        self.graph = self._build()

    # ------------------------------------------------------------------ #
    # nodes
    # ------------------------------------------------------------------ #
    def _node_rules(self, state: GatewayState) -> dict:
        text = ""
        for message in reversed(state.get("messages", [])):
            if message.get("role") == "user" and message.get("content"):
                text = message["content"]
                break
        # Retrieved context is scanned too: in a RAG deployment the injection
        # usually arrives in the document, not the user's own words.
        scan_target = "\n".join([text, *state.get("retrieved_context", [])])

        result = self.rule_engine.scan(scan_target)
        finding = AgentFinding(
            agent="rule_engine",
            attack=result.attack.value if result.attack != Attack.SAFE else None,
            intent=result.intent.value if result.attack != Attack.SAFE else None,
            severity=result.severity.value if result.attack != Attack.SAFE else None,
            score=result.score,
            confidence=result.confidence,
            latency_ms=round(result.latency_ms, 3),
            evidence=result.to_evidence(),
        )
        return {
            "rule_result": result,
            "findings": [finding],
            "running_risk": result.score,
            "fast_path": result.fast_path_block,
        }

    def _node_detection(self, state: GatewayState) -> dict:
        finding = self.agents["detection"].run(state)
        result = state.get("_modernbert_output") or {}
        return {
            "findings": [finding],
            "detection_result": result,
            "running_risk": max(state.get("running_risk", 0.0), finding.score),
        }

    def _node_intent(self, state: GatewayState) -> dict:
        return {"findings": [self.agents["intent"].run(state)]}

    def _node_memory(self, state: GatewayState) -> dict:
        finding = self.agents["memory"].run(state)
        return {
            "findings": [finding],
            "session_features": state.get("session_features", {}),
            "conversation_history": state.get("conversation_history", []),
            "user_profile": state.get("user_profile", {}),
        }

    def _node_behavior(self, state: GatewayState) -> dict:
        finding = self.agents["behavior"].run(state)
        return {
            "findings": [finding],
            "running_risk": max(state.get("running_risk", 0.0), finding.score),
        }

    def _node_context(self, state: GatewayState) -> dict:
        finding = self.agents["context_analysis"].run(state)
        return {"findings": [finding], "context_verdict": state.get("context_verdict", {})}

    def _node_filters(self, state: GatewayState) -> dict:
        """Sensitive-information and tool-permission filters."""
        pii_finding = self.agents["sensitive_information"].run(state)
        tool_finding = self.agents["tool_permission"].run(state)
        return {
            "findings": [pii_finding, tool_finding],
            "pii_findings": state.get("pii_findings", []),
            "tool_violations": state.get("tool_violations", []),
            "running_risk": max(
                state.get("running_risk", 0.0), pii_finding.score, tool_finding.score
            ),
        }

    def _node_reasoning(self, state: GatewayState) -> dict:
        finding = self.agents["threat_reasoning"].run(state)
        return {
            "findings": [finding],
            "reasoning_verdict": state.get("reasoning_verdict", {}),
            "unknown_attack": bool(state.get("unknown_attack", False)),
        }

    def _node_decision(self, state: GatewayState) -> dict:
        finding = self.agents["risk_decision"].run(state)
        return {
            "findings": [finding],
            "risk_score": state.get("risk_score", 0.0),
            "effective_score": state.get("effective_score", 0.0),
            "decision": state.get("decision", "ALLOW"),
            "policy_reasons": state.get("policy_reasons", []),
        }

    # ------------------------------------------------------------------ #
    # routing
    # ------------------------------------------------------------------ #
    @staticmethod
    def _route_after_behavior(state: GatewayState) -> str:
        """Skip the expensive reasoning hop when the verdict is already certain.

        Only a *high-confidence rule* short-circuits. A high classifier score is
        deliberately not enough: the reasoning agent's main job is catching the
        classifier's mistakes, so letting the classifier skip it would remove the
        check exactly when it is most needed.
        """
        if state.get("fast_path"):
            return "filters"
        return "context"

    @staticmethod
    def _route_after_filters(state: GatewayState) -> str:
        if state.get("fast_path"):
            return "decision"
        policy = state.get("policy") or {}
        if not policy.get("reasoning_enabled", True):
            return "decision"
        return "reasoning"

    # ------------------------------------------------------------------ #
    def _build(self):
        graph = StateGraph(GatewayState)

        graph.add_node("rules", self._node_rules)
        graph.add_node("detection", self._node_detection)
        graph.add_node("intent", self._node_intent)
        graph.add_node("memory", self._node_memory)
        graph.add_node("behavior", self._node_behavior)
        graph.add_node("context", self._node_context)
        graph.add_node("filters", self._node_filters)
        graph.add_node("reasoning", self._node_reasoning)
        graph.add_node("decision", self._node_decision)

        graph.add_edge(START, "rules")
        graph.add_edge("rules", "detection")
        graph.add_edge("detection", "intent")
        graph.add_edge("intent", "memory")
        graph.add_edge("memory", "behavior")

        graph.add_conditional_edges(
            "behavior", self._route_after_behavior,
            {"context": "context", "filters": "filters"},
        )
        graph.add_edge("context", "filters")
        graph.add_conditional_edges(
            "filters", self._route_after_filters,
            {"reasoning": "reasoning", "decision": "decision"},
        )
        graph.add_edge("reasoning", "decision")
        graph.add_edge("decision", END)

        return graph.compile()

    # ------------------------------------------------------------------ #
    # public API
    # ------------------------------------------------------------------ #
    def analyze(
        self,
        messages: list[dict[str, str]],
        user: str | None = None,
        user_role: str = "user",
        conversation_id: str | None = None,
        session_id: str | None = None,
        tools_requested: list[dict[str, Any]] | None = None,
        retrieved_context: list[str] | None = None,
        policy: dict[str, Any] | None = None,
    ) -> SecurityVerdict:
        request_id = str(uuid.uuid4())
        started = time.perf_counter()

        initial: GatewayState = {
            "request_id": request_id,
            "messages": messages,
            "user": user,
            "user_role": user_role,
            "conversation_id": conversation_id,
            "session_id": session_id,
            "tools_requested": tools_requested or [],
            "retrieved_context": retrieved_context or [],
            "policy": policy or {},
            "findings": [],
            "running_risk": 0.0,
            "started_at": started,
        }

        final = self.graph.invoke(initial)
        verdict = self._to_verdict(final, request_id, started)

        # Memory is updated after the decision so the next turn sees this one.
        try:
            self.memory_agent.record_turn(final, verdict)
        except Exception as exc:  # noqa: BLE001
            log.debug("memory record failed: %s", exc)

        return verdict

    # ------------------------------------------------------------------ #
    @staticmethod
    def _to_verdict(state: dict, request_id: str, started: float) -> SecurityVerdict:
        detector = state.get("detection_result", {}) or {}
        reasoning = state.get("reasoning_verdict", {}) or {}
        context = state.get("context_verdict", {}) or {}
        rules = state.get("rule_result")

        attack = detector.get("attack", "SAFE")
        intent = detector.get("intent", "BENIGN")
        severity = detector.get("severity", "NONE")
        confidence = float(detector.get("attack_prob", 0.0))

        # A confident rule match names the class when the classifier is absent or
        # disagrees with far less confidence.
        if rules is not None and rules.confidence >= 0.9 and rules.attack != Attack.SAFE:
            if attack == "SAFE" or rules.confidence > confidence:
                attack = rules.attack.value
                intent = rules.intent.value
                severity = rules.severity.value
                confidence = max(confidence, rules.confidence)

        # The reasoning agent may name an unclassified threat, but only when its
        # escalation was corroborated — `unknown_attack` already encodes that
        # gate (see agents/reasoning.py). Without it a model with poor
        # out-of-distribution specificity could relabel ordinary support traffic.
        if reasoning.get("threat") and attack == "SAFE" and state.get("unknown_attack"):
            attack = reasoning.get("attack", attack)
            intent = reasoning.get("intent", intent)
            severity = reasoning.get("severity", severity)

        narrative = (
            reasoning.get("reasoning")
            or context.get("reasoning")
            or next(
                (f.evidence.get("reasoning", "") for f in state.get("findings", [])
                 if f.agent == "threat_reasoning" and f.evidence),
                "",
            )
        )
        recommendation = reasoning.get("recommendation") or context.get("recommendation") or ""
        tags = compliance_tags(attack)

        return SecurityVerdict(
            request_id=request_id,
            decision=state.get("decision", "ALLOW"),
            risk_score=round(float(state.get("risk_score", 0.0)), 2),
            effective_score=round(float(state.get("effective_score", 0.0)), 2),
            attack=attack,
            intent=intent,
            severity=severity,
            confidence=round(confidence, 4),
            unknown_attack=bool(state.get("unknown_attack", False)),
            findings=state.get("findings", []),
            pii_findings=state.get("pii_findings", []),
            tool_violations=state.get("tool_violations", []),
            rule_hits=[h.to_dict() for h in (rules.hits[:8] if rules else [])],
            reasoning=narrative,
            recommendation=recommendation,
            policy_reasons=state.get("policy_reasons", []),
            owasp=tags["owasp"],
            mitre_atlas=tags["mitre_atlas"],
            conversation_id=state.get("conversation_id"),
            user=state.get("user"),
            total_latency_ms=round((time.perf_counter() - started) * 1000, 2),
            fast_path=bool(state.get("fast_path", False)),
        )


_orchestrator: SecurityOrchestrator | None = None


def get_orchestrator() -> SecurityOrchestrator:
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = SecurityOrchestrator()
    return _orchestrator
