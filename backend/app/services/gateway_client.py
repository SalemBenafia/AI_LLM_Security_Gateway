"""Client for the AI Security Gateway.

The backend has no LLM client of its own — by design. Every model call goes
through the gateway's OpenAI-compatible endpoint, which is what makes the
security layer non-bypassable rather than advisory. Adding a direct provider
client here would be the single change that undoes the architecture.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import settings

log = logging.getLogger("backend.gateway")


class GatewayClient:
    def __init__(self, base_url: str | None = None, api_key: str | None = None):
        self.base_url = (base_url or settings.gateway_url).rstrip("/")
        self.api_key = api_key or settings.gateway_api_key
        self._client = httpx.AsyncClient(timeout=120.0)

    @property
    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    async def chat(
        self,
        messages: list[dict[str, str]],
        user: str,
        conversation_id: str,
        user_role: str = "user",
        model: str | None = None,
        temperature: float = 0.7,
        max_tokens: int = 512,
    ) -> dict[str, Any]:
        payload = {
            "model": model or settings.openai_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "user": user,
            "conversation_id": conversation_id,
            "user_role": user_role,
        }
        response = await self._client.post(
            f"{self.base_url}/v1/chat/completions", json=payload, headers=self._headers
        )
        response.raise_for_status()
        return response.json()

    async def admin_get(self, path: str, params: dict | None = None) -> Any:
        response = await self._client.get(
            f"{self.base_url}/admin/{path.lstrip('/')}", params=params, headers=self._headers
        )
        response.raise_for_status()
        return response.json()

    async def admin_post(self, path: str, payload: dict | None = None) -> Any:
        response = await self._client.post(
            f"{self.base_url}/admin/{path.lstrip('/')}", json=payload or {}, headers=self._headers
        )
        response.raise_for_status()
        return response.json()

    async def admin_put(self, path: str, payload: dict | None = None) -> Any:
        response = await self._client.put(
            f"{self.base_url}/admin/{path.lstrip('/')}", json=payload or {}, headers=self._headers
        )
        response.raise_for_status()
        return response.json()

    async def health(self) -> dict[str, Any]:
        try:
            response = await self._client.get(f"{self.base_url}/health", timeout=5.0)
            return response.json()
        except Exception as exc:  # noqa: BLE001
            return {"status": "unreachable", "error": f"{type(exc).__name__}: {exc}"[:200]}

    async def aclose(self) -> None:
        await self._client.aclose()


_client: GatewayClient | None = None


def get_gateway() -> GatewayClient:
    global _client
    if _client is None:
        _client = GatewayClient()
    return _client
