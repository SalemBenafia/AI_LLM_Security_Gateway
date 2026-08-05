"""Every admin endpoint must return 200 against a live gateway.

This file exists because of a specific failure. The Analytics page went to 500
with `operator does not exist: json <> json` — PostgreSQL's `json` type has no
equality operator, so a `tool_violations != []` filter is invalid SQL. It was
introduced *after* a manual endpoint sweep had passed, and nothing re-checked it,
so the break only surfaced when someone opened the page.

Type errors like that cannot be caught by unit tests with mocked sessions: the
query is only compiled and sent when a real database executes it. So these tests
hit the running service and assert the whole route works end to end.

Every page in the Security console maps to at least one endpoint here. If a page
can break, there is a case for it.
"""

from __future__ import annotations

import httpx
import pytest

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def client(gateway_url: str):
    from app.core.config import settings

    return httpx.Client(
        base_url=gateway_url,
        headers={"Authorization": f"Bearer {settings.gateway_api_key}"},
        timeout=120,
    )


# (console page, method, path, params)
ENDPOINTS = [
    ("Dashboard", "GET", "/admin/dashboard", {"hours": 24}),
    ("Dashboard", "GET", "/admin/dashboard", {"hours": 720}),
    ("Live Monitor", "GET", "/admin/events", {"limit": 25}),
    ("Attack Explorer", "GET", "/admin/events", {"decision": "BLOCK", "limit": 10}),
    ("Attack Explorer", "GET", "/admin/events", {"unknown_only": True}),
    # Both bucket sizes: <=48h buckets by hour, above that by day, and the two
    # take different code paths in the trend query.
    ("Analytics", "GET", "/admin/analytics", {"hours": 24}),
    ("Analytics", "GET", "/admin/analytics", {"hours": 168}),
    ("Analytics", "GET", "/admin/analytics", {"hours": 720}),
    ("Honeypot", "GET", "/admin/honeypot/sessions", None),
    ("Honeypot", "GET", "/admin/honeypot/sessions", {"only_novel": True}),
    ("Honeypot", "GET", "/admin/validation/queue", None),
    ("Honeypot", "GET", "/admin/validation/export", None),
    ("Knowledge Base", "GET", "/admin/knowledge", None),
    ("Knowledge Base", "GET", "/admin/knowledge", {"attack": "PROMPT_INJECTION"}),
    ("Knowledge Base", "GET", "/admin/knowledge/graph", None),
    ("Policies", "GET", "/admin/policy", None),
    ("Models", "GET", "/admin/models", None),
    ("Red Team", "GET", "/admin/redteam/suites", None),
    ("all pages", "GET", "/admin/taxonomy", None),
    ("Analytics", "GET", "/admin/users", None),
]


@pytest.mark.parametrize(
    "page,method,path,params",
    ENDPOINTS,
    ids=[f"{p}:{path}{sorted(q or {})}" for p, _, path, q in ENDPOINTS],
)
def test_admin_endpoint_returns_200(require_gateway, client, page, method, path, params):
    response = client.request(method, path, params=params)
    assert response.status_code == 200, (
        f"{page} page is broken: {method} {path} params={params} "
        f"-> {response.status_code} {response.text[:300]}"
    )
    assert response.json() is not None


def test_analytics_reports_most_targeted_tools(require_gateway, client):
    """The field whose query used an operator PostgreSQL's json type lacks."""
    payload = client.get("/admin/analytics", params={"hours": 168}).json()
    assert "most_targeted_tools" in payload
    assert isinstance(payload["most_targeted_tools"], list)
    for entry in payload["most_targeted_tools"]:
        assert {"tool", "denied"} <= entry.keys()


def test_analytics_never_reports_a_false_positive_rate_from_nothing(require_gateway, client):
    """0% from an empty sample would be a lie; it must be null until reviewed."""
    payload = client.get("/admin/analytics", params={"hours": 168}).json()
    if not payload.get("reviewed_events"):
        assert payload.get("false_positive_rate") is None


def test_event_detail_returns_the_full_evidence_chain(require_gateway, client):
    events = client.get("/admin/events", params={"limit": 1}).json()["items"]
    if not events:
        pytest.skip("no events recorded yet")
    detail = client.get(f"/admin/events/{events[0]['id']}").json()
    for field in ("findings", "rule_hits", "policy_reasons", "conversation_timeline"):
        assert field in detail, f"event detail is missing {field}"


def test_unknown_event_id_is_404_not_500(require_gateway, client):
    response = client.get("/admin/events/00000000-0000-0000-0000-000000000000")
    assert response.status_code == 404


def test_policy_update_accepts_a_flat_body(require_gateway, client):
    """The console sends a flat object; a nested contract would 422 every save."""
    current = client.get("/admin/policy").json()["active"]
    response = client.put("/admin/policy", json={
        "modify_threshold": current["modify_threshold"],
        "honeypot_threshold": current["honeypot_threshold"],
        "block_threshold": current["block_threshold"],
        "updated_by": "pytest",
    })
    assert response.status_code == 200, response.text[:300]


def test_policy_rejects_impossible_threshold_ordering(require_gateway, client):
    """A honeypot band above the block line could never trigger."""
    response = client.put("/admin/policy", json={
        "modify_threshold": 90, "honeypot_threshold": 50, "block_threshold": 40,
    })
    assert response.status_code == 400
