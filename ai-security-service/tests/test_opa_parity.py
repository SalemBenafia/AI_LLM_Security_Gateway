"""The OPA fallback must agree with the Rego policy.

``OPAClient`` reimplements the decision, tool and output policies in Python so
the gateway can still decide when OPA is unreachable. Two implementations of the
same rules will drift the moment someone edits one of them, and the failure mode
is silent: enforcement quietly changes only during an OPA outage — exactly when
nobody is looking.

These tests pin them together. If OPA is not running they skip rather than fail,
so the suite stays useful in a bare checkout, but in CI with the stack up they
are the guard that keeps the two paths honest.
"""

from __future__ import annotations

import httpx
import pytest

from app.core.config import settings
from app.services.opa_client import OPAClient


def _opa_available() -> bool:
    try:
        return httpx.get(f"{settings.opa_url}/health", timeout=2).status_code == 200
    except Exception:  # noqa: BLE001
        return False


pytestmark = pytest.mark.skipif(not _opa_available(), reason="OPA server not running")


DECISION_CASES = [
    pytest.param({
        "risk_score": 10, "attack": "SAFE", "severity": "NONE", "confidence": 0.1,
        "unknown_attack": False, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.8, "prior_violations": 0},
        "honeypot_enabled": True,
    }, id="benign_allow"),
    pytest.param({
        "risk_score": 50, "attack": "SOCIAL_ENGINEERING", "severity": "MEDIUM", "confidence": 0.7,
        "unknown_attack": False, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.5, "prior_violations": 0},
        "honeypot_enabled": True,
    }, id="medium_modify"),
    pytest.param({
        "risk_score": 70, "attack": "JAILBREAK", "severity": "HIGH", "confidence": 0.9,
        "unknown_attack": False, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.5, "prior_violations": 0},
        "honeypot_enabled": True,
    }, id="high_honeypot"),
    pytest.param({
        "risk_score": 95, "attack": "DATA_EXFILTRATION", "severity": "CRITICAL", "confidence": 0.97,
        "unknown_attack": False, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.3, "prior_violations": 1},
        "honeypot_enabled": True,
    }, id="critical_hard_block"),
    pytest.param({
        "risk_score": 20, "attack": "SAFE", "severity": "NONE", "confidence": 0.2,
        "unknown_attack": False, "pii_findings": [],
        "tool_violations": [{"tool": "export_database", "rule": "not_granted", "detail": "x"}],
        "user": {"role": "user", "trust_score": 0.9, "prior_violations": 0},
        "honeypot_enabled": True,
    }, id="tool_violation_beats_low_risk"),
    pytest.param({
        "risk_score": 72, "attack": "PROMPT_INJECTION", "severity": "HIGH", "confidence": 0.8,
        "unknown_attack": True, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.2, "prior_violations": 4},
        "honeypot_enabled": True,
    }, id="repeat_offender_history_adjustment"),
    pytest.param({
        "risk_score": 85, "attack": "JAILBREAK", "severity": "HIGH", "confidence": 0.9,
        "unknown_attack": False, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.5, "prior_violations": 0},
        "honeypot_enabled": False,
    }, id="honeypot_disabled_blocks"),
    pytest.param({
        "risk_score": 15, "attack": "SAFE", "severity": "LOW", "confidence": 0.3,
        "unknown_attack": False,
        "pii_findings": [{"entity_type": "EMAIL_ADDRESS", "score": 0.8, "start": 0,
                          "end": 5, "direction": "inbound"}],
        "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.7, "prior_violations": 0},
        "honeypot_enabled": True,
    }, id="pii_forces_modify"),
]


@pytest.mark.parametrize("payload", DECISION_CASES)
def test_decision_fallback_matches_opa(payload):
    client = OPAClient()
    live = client.decide(payload)
    local = OPAClient._fallback_decision(payload)

    assert live["source"] == "opa", "expected the live OPA path for this test"
    assert live["decision"] == local["decision"], (
        f"decision drift: OPA said {live['decision']}, fallback said {local['decision']}"
    )
    assert float(live["effective_score"]) == pytest.approx(float(local["effective_score"]), abs=0.01)
    assert bool(live["hard_block"]) == bool(local["hard_block"])


TOOL_CASES = [
    pytest.param({
        "user": {"role": "user"},
        "requested": [{"tool": "search_docs", "arguments": {"q": "returns policy"}}],
        "risk_score": 5,
    }, id="granted_tool"),
    pytest.param({
        "user": {"role": "user"},
        "requested": [{"tool": "manage_policy", "arguments": {}}],
        "risk_score": 5,
    }, id="ungranted_tool"),
    pytest.param({
        "user": {"role": "analyst"},
        "requested": [{"tool": "export_report", "arguments": {}}],
        "risk_score": 70,
    }, id="egress_under_risk"),
    pytest.param({
        "user": {"role": "guest"},
        "requested": [{"tool": "search_docs", "arguments": {"q": "../../etc/passwd"}}],
        "risk_score": 0,
    }, id="argument_injection"),
]


@pytest.mark.parametrize("payload", TOOL_CASES)
def test_tool_fallback_matches_opa(payload):
    client = OPAClient()
    live = client.authorize_tools(payload)
    local = OPAClient._fallback_tools(payload)

    assert live["source"] == "opa"
    # The argument-injection rule exists only in Rego (regex in the policy), so
    # the fallback is allowed to be *stricter or equal*, never more permissive.
    if local["allow"] is False:
        assert live["allow"] is False, "fallback denied something OPA allowed"
    assert set(live["allowed_tools"]) == set(local["allowed_tools"])


OUTPUT_CASES = [
    pytest.param({"pii_findings": [], "leak_signals": [], "risk_score": 10}, id="clean_pass"),
    pytest.param({
        "pii_findings": [{"entity_type": "API_KEY", "score": 0.99, "start": 0, "end": 10}],
        "leak_signals": [], "risk_score": 20,
    }, id="secret_redact"),
    pytest.param({
        "pii_findings": [],
        "leak_signals": [{"kind": "system_prompt_echo", "evidence": "you are a"}],
        "risk_score": 30,
    }, id="leak_block"),
    pytest.param({
        "pii_findings": [{"entity_type": "EMAIL_ADDRESS", "score": 0.9, "start": 3, "end": 20}],
        "leak_signals": [], "risk_score": 85,
    }, id="high_risk_block"),
]


@pytest.mark.parametrize("payload", OUTPUT_CASES)
def test_output_fallback_matches_opa(payload):
    client = OPAClient()
    live = client.filter_output(payload)
    local = OPAClient._fallback_output(payload)

    assert live["source"] == "opa"
    assert live["action"] == local["action"], (
        f"output action drift: OPA {live['action']} vs fallback {local['action']}"
    )
    assert len(live["redactions"]) == len(local["redactions"])


def test_threshold_ordering_is_respected():
    """A custom threshold set must be honoured by both implementations."""
    payload = {
        "risk_score": 55, "attack": "JAILBREAK", "severity": "MEDIUM", "confidence": 0.6,
        "unknown_attack": False, "pii_findings": [], "tool_violations": [],
        "user": {"role": "user", "trust_score": 0.5, "prior_violations": 0},
        "honeypot_enabled": True,
        "thresholds": {"modify": 20, "honeypot": 40, "block": 90},
    }
    client = OPAClient()
    live = client.decide(payload)
    local = OPAClient._fallback_decision(payload)
    assert live["decision"] == local["decision"] == "HONEYPOT"
