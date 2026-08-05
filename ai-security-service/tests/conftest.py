"""Shared pytest configuration.

The suite is layered so it stays useful whatever is running:

* **unit** — taxonomy, patterns, features, output filter, honeypot. No models, no
  services, runs in about a second.
* **integration** — OPA parity and the live gateway. Skips cleanly when the
  service is not up rather than failing, so a bare checkout still gets a green
  run on the parts that do not need infrastructure.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "integration: needs a running service")
    config.addinivalue_line("markers", "slow: loads a model")


@pytest.fixture(scope="session")
def gateway_url() -> str:
    from app.core.config import settings

    return settings.gateway_url


@pytest.fixture(scope="session")
def gateway_available(gateway_url: str) -> bool:
    import httpx

    try:
        return httpx.get(f"{gateway_url}/health", timeout=3).status_code == 200
    except Exception:  # noqa: BLE001
        return False


@pytest.fixture
def require_gateway(gateway_available: bool) -> None:
    if not gateway_available:
        pytest.skip("gateway not running")
