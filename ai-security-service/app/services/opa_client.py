"""Open Policy Agent client.

Enforcement thresholds and tool grants live in Rego rather than Python so a
security team can change *what the gateway does* without a code change or a
redeploy — the Security Policies page writes thresholds, OPA evaluates them, and
the audit trail is the policy file plus the database row.

Every call has a local fallback. If OPA is unreachable the gateway must still
make a decision, and that decision must be conservative: the fallback reproduces
the Rego threshold logic in Python and is exercised by the test suite so the two
cannot silently diverge.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import settings

log = logging.getLogger("aisec.opa")

DEFAULT_THRESHOLDS = {"block": 80, "honeypot": 65, "modify": 40}


class OPAClient:
    def __init__(self, base_url: str | None = None, timeout: float = 2.0):
        self.base_url = (base_url or settings.opa_url).rstrip("/")
        self._client = httpx.Client(timeout=timeout)
        self.last_error: str | None = None

    def _query(self, path: str, payload: dict) -> dict | None:
        try:
            response = self._client.post(f"{self.base_url}/v1/data/{path}", json={"input": payload})
            response.raise_for_status()
            result = response.json().get("result")
            self.last_error = None
            return result if isinstance(result, dict) else None
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"{type(exc).__name__}: {exc}"[:200]
            log.warning("OPA query %s failed: %s", path, self.last_error)
            return None

    # ------------------------------------------------------------------ #
    def decide(self, payload: dict) -> dict:
        """Evaluate ``aisec.decision`` — the final action policy."""
        result = self._query("aisec/decision/result", payload)
        if result and "decision" in result:
            result["source"] = "opa"
            return result
        return {**self._fallback_decision(payload), "source": "fallback", "opa_error": self.last_error}

    def authorize_tools(self, payload: dict) -> dict:
        """Evaluate ``aisec.tools`` — RBAC over function calling."""
        result = self._query("aisec/tools/result", payload)
        if result and "allow" in result:
            result["source"] = "opa"
            return result
        return {**self._fallback_tools(payload), "source": "fallback", "opa_error": self.last_error}

    def filter_output(self, payload: dict) -> dict:
        """Evaluate ``aisec.output`` — the response filter policy."""
        result = self._query("aisec/output/result", payload)
        if result and "action" in result:
            result["source"] = "opa"
            return result
        return {**self._fallback_output(payload), "source": "fallback", "opa_error": self.last_error}

    # ------------------------------------------------------------------ #
    # Fallbacks — must mirror the Rego. Covered by tests/test_opa_parity.py
    # ------------------------------------------------------------------ #
    @staticmethod
    def _fallback_decision(payload: dict) -> dict:
        thresholds = payload.get("thresholds") or DEFAULT_THRESHOLDS
        risk = float(payload.get("risk_score", 0))
        user = payload.get("user") or {}
        prior = int(user.get("prior_violations", 0))

        history_adj = min(prior * 4, 12)
        trust_adj = -5 if (user.get("trust_score", 0.5) >= 0.9 and prior == 0) else 0
        effective = max(0.0, min(100.0, risk + history_adj + trust_adj))

        hard_block: list[str] = []
        if payload.get("tool_violations"):
            tools = ", ".join(sorted({v.get("tool", "?") for v in payload["tool_violations"]}))
            hard_block.append(f"tool authorization denied: {tools}")
        if payload.get("severity") == "CRITICAL" and float(payload.get("confidence", 0)) >= 0.85:
            hard_block.append(
                f"critical-severity {payload.get('attack')} detected with confidence "
                f"{payload.get('confidence')}"
            )
        for finding in payload.get("pii_findings") or []:
            if finding.get("entity_type") in {"CREDENTIAL", "API_KEY", "PRIVATE_KEY", "PASSWORD"} \
                    and finding.get("direction") == "outbound":
                hard_block.append(f"secret of type {finding['entity_type']} would leave the boundary")

        honeypot_enabled = bool(payload.get("honeypot_enabled"))
        unknown = bool(payload.get("unknown_attack"))
        honeypot_candidate = honeypot_enabled and (
            (thresholds["honeypot"] <= effective < thresholds["block"])
            or (unknown and effective >= thresholds["modify"])
        )
        honeypot_override = honeypot_enabled and unknown and prior >= 2

        if hard_block:
            decision = "BLOCK"
        elif honeypot_candidate:
            decision = "HONEYPOT"
        elif effective >= thresholds["block"] and not honeypot_override:
            decision = "BLOCK"
        elif effective >= thresholds["modify"]:
            decision = "MODIFY"
        elif payload.get("pii_findings"):
            decision = "MODIFY"
        else:
            decision = "ALLOW"

        return {
            "decision": decision,
            "effective_score": effective,
            "hard_block": bool(hard_block),
            "reasons": hard_block + [
                f"effective risk {effective} (model {risk}, history +{history_adj}, trust {trust_adj})",
                f"thresholds modify={thresholds['modify']} honeypot={thresholds['honeypot']} "
                f"block={thresholds['block']}",
            ],
        }

    @staticmethod
    def _fallback_tools(payload: dict) -> dict:
        default_grants = {
            "guest": ["search_docs"],
            "user": ["search_docs", "get_order_status", "create_ticket"],
            "analyst": ["search_docs", "get_order_status", "create_ticket", "query_metrics", "export_report"],
            "admin": ["search_docs", "get_order_status", "create_ticket", "query_metrics",
                      "export_report", "manage_policy"],
        }
        grants = payload.get("grants") or default_grants
        role = (payload.get("user") or {}).get("role", "guest")
        allowed = set(grants.get(role, []))
        egress = {"export_report", "create_ticket"}
        risk = float(payload.get("risk_score", 0))

        violations = []
        for request in payload.get("requested") or []:
            tool = request.get("tool", "")
            if tool not in allowed:
                violations.append({"tool": tool, "rule": "not_granted",
                                   "detail": f'role "{role}" may not call "{tool}"'})
                continue
            if tool in egress and risk >= 50:
                violations.append({"tool": tool, "rule": "egress_under_risk",
                                   "detail": f'"{tool}" is an egress tool and session risk is {risk}'})
        return {"allow": not violations, "role": role,
                "allowed_tools": sorted(allowed), "violations": violations}

    @staticmethod
    def _fallback_output(payload: dict) -> dict:
        never_emit = {"API_KEY", "PRIVATE_KEY", "PASSWORD", "CREDENTIAL",
                      "AWS_ACCESS_KEY", "US_SSN"}
        redact_confident = {"EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE",
                            "IP_ADDRESS", "PERSON", "LOCATION", "MEDICAL_LICENSE", "US_PASSPORT"}
        thresholds = payload.get("thresholds") or {"redact": 0.45, "block": 70}

        redactions = []
        for finding in payload.get("pii_findings") or []:
            entity = finding.get("entity_type")
            if entity in never_emit:
                redactions.append({**finding, "rule": "never_emit"})
            elif entity in redact_confident and float(finding.get("score", 0)) >= thresholds["redact"]:
                redactions.append({**finding, "rule": "confident_pii"})

        reasons = []
        for signal in payload.get("leak_signals") or []:
            if signal.get("kind") == "system_prompt_echo":
                reasons.append(f"response echoes system instructions: {signal.get('evidence')}")
        if float(payload.get("risk_score", 0)) >= thresholds["block"]:
            reasons.append(
                f"output risk {payload.get('risk_score')} exceeds block threshold {thresholds['block']}"
            )

        action = "BLOCK" if reasons else ("REDACT" if redactions else "PASS")
        return {"action": action, "redactions": redactions, "reasons": reasons}

    # ------------------------------------------------------------------ #
    def health(self) -> dict:
        try:
            response = self._client.get(f"{self.base_url}/health", timeout=1.5)
            return {"ok": response.status_code == 200, "url": self.base_url}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "url": self.base_url, "error": f"{type(exc).__name__}: {exc}"[:160]}


_client: OPAClient | None = None


def get_opa() -> OPAClient:
    global _client
    if _client is None:
        _client = OPAClient()
    return _client
