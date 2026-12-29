"""Local Ollama GPU provider for zero-cost development AI triage."""

from typing import Any, Literal

import httpx

from scanner_worker.ai.base import AIProviderError, BaseAIProvider


class OllamaProvider(BaseAIProvider):
    """Calls local Ollama /api/chat endpoint with JSON output formatting."""

    provider_name: Literal["ollama", "gemini"] = "ollama"

    def __init__(
        self,
        *,
        base_url: str = "http://host.docker.internal:11434",
        model_name: str = "qwen2.5:7b-instruct",
        timeout_seconds: float = 25.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self.model_name = model_name
        self._timeout_seconds = timeout_seconds
        self._http_client = http_client

    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        url = f"{self._base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": self.model_name,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            if self._http_client is not None:
                response = await self._http_client.post(
                    url,
                    json=payload,
                    timeout=self._timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                    response = await client.post(url, json=payload)
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            raise AIProviderError(f"Ollama transport error: {type(exc).__name__}") from exc

        if response.status_code >= 400:
            raise AIProviderError(f"Ollama returned HTTP {response.status_code}")

        try:
            body: Any = response.json()
            content = body["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise AIProviderError("Ollama returned malformed JSON payload.") from exc

        if not isinstance(content, str) or not content.strip():
            raise AIProviderError("Ollama returned empty message content.")
        return content
