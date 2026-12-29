"""Production Google Gemini API provider for evidence-anchored AI triage."""

from typing import Any, Literal

import httpx

from scanner_worker.ai.base import AIProviderError, BaseAIProvider

_GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


class GeminiProvider(BaseAIProvider):
    """Calls Gemini generateContent REST endpoint with structured JSON MIME type."""

    provider_name: Literal["ollama", "gemini"] = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model_name: str = "gemini-2.5-flash",
        timeout_seconds: float = 25.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key
        self.model_name = model_name
        self._timeout_seconds = timeout_seconds
        self._http_client = http_client

    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        url = f"{_GEMINI_API_BASE}/{self.model_name}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self._api_key,
        }
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "temperature": 0.2,
            },
        }
        try:
            if self._http_client is not None:
                response = await self._http_client.post(
                    url,
                    headers=headers,
                    json=payload,
                    timeout=self._timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                    response = await client.post(url, headers=headers, json=payload)
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            raise AIProviderError(f"Gemini transport error: {type(exc).__name__}") from exc

        if response.status_code >= 400:
            raise AIProviderError(f"Gemini returned HTTP {response.status_code}")

        try:
            body: Any = response.json()
            text = body["candidates"][0]["content"]["parts"][0]["text"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AIProviderError("Gemini returned malformed response structure.") from exc

        if not isinstance(text, str) or not text.strip():
            raise AIProviderError("Gemini returned empty candidate text.")
        return text
