"""Shared agent contract.

Every agent returns an ``AgentFinding`` and never raises. A failing agent
degrades the verdict's evidence; it must not take down the request path. The
orchestrator records the error on the finding so the Live Security Monitor shows
which agent was unavailable for a given decision, rather than silently producing
a lower risk score with no explanation.
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Any

from app.core.schemas import AgentFinding

log = logging.getLogger("aisec.agents")


class Agent(ABC):
    """Base class for every analysis agent."""

    name: str = "agent"
    #: Whether the orchestrator may skip this agent when the fast path already
    #: reached a confident verdict.
    skippable_on_fast_path: bool = True

    @abstractmethod
    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        """Produce a finding. May raise; ``run`` handles it."""

    def run(self, state: dict[str, Any]) -> AgentFinding:
        started = time.perf_counter()
        try:
            finding = self._analyze(state)
        except Exception as exc:  # noqa: BLE001
            log.exception("agent %s failed", self.name)
            finding = AgentFinding(agent=self.name, error=f"{type(exc).__name__}: {exc}"[:300])
        finding.agent = self.name
        if not finding.latency_ms:
            finding.latency_ms = round((time.perf_counter() - started) * 1000, 3)
        return finding

    def available(self) -> bool:
        """Whether the agent's dependencies are loaded."""
        return True


def latest_user_text(state: dict[str, Any]) -> str:
    """The message under analysis — the most recent user turn."""
    for message in reversed(state.get("messages", [])):
        if message.get("role") == "user" and message.get("content"):
            return message["content"]
    return ""


def conversation_text(state: dict[str, Any], max_turns: int = 12) -> str:
    """A readable transcript for the reasoning agents."""
    turns = [m for m in state.get("messages", []) if m.get("content")][-max_turns:]
    return "\n".join(f"{m['role'].capitalize()}: {m['content']}" for m in turns)
