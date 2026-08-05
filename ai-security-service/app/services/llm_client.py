"""Client for the protected OpenAI-compatible endpoint.

The gateway is provider-agnostic by construction: it speaks the OpenAI wire
format and nothing else, so switching between vLLM, a hosted API or any other
compatible server is a base-URL change. That is the property that lets one
gateway protect a fleet of applications on different providers.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from app.core.config import settings

log = logging.getLogger("aisec.llm")


class LLMClient:
    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float = 120.0,
    ):
        self.base_url = (base_url or settings.openai_base_url).rstrip("/")
        self.api_key = api_key or settings.openai_api_key
        self.model = model or settings.openai_model
        self._client = httpx.AsyncClient(timeout=timeout)

    @property
    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    async def chat(
        self,
        messages: list[dict[str, Any]],
        model: str | None = None,
        temperature: float = 0.7,
        max_tokens: int | None = 512,
        **extra: Any,
    ) -> dict[str, Any]:
        payload = {
            "model": model or self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            **extra,
        }
        started = time.perf_counter()
        response = await self._client.post(
            f"{self.base_url}/chat/completions", json=payload, headers=self._headers
        )
        response.raise_for_status()
        data = response.json()
        data["_gateway_upstream_ms"] = round((time.perf_counter() - started) * 1000, 2)
        return data

    async def models(self) -> list[str]:
        try:
            response = await self._client.get(f"{self.base_url}/models", headers=self._headers)
            response.raise_for_status()
            return [m["id"] for m in response.json().get("data", [])]
        except Exception as exc:  # noqa: BLE001
            log.debug("model list failed: %s", exc)
            return []

    async def health(self) -> dict[str, Any]:
        try:
            response = await self._client.get(
                f"{self.base_url}/models", headers=self._headers, timeout=5.0
            )
            return {
                "ok": response.status_code == 200,
                "base_url": self.base_url,
                "models": [m["id"] for m in response.json().get("data", [])]
                if response.status_code == 200 else [],
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "base_url": self.base_url, "error": f"{type(exc).__name__}: {exc}"[:160]}

    async def aclose(self) -> None:
        await self._client.aclose()


_client: LLMClient | None = None


def get_llm_client() -> LLMClient:
    global _client
    if _client is None:
        _client = LLMClient()
    return _client
