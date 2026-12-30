"""Local RTX GPU Ollama provider v2 with preflight caching and robust JSON extraction."""

import json
import re
import time
from collections.abc import Callable
from typing import Any, Literal

import httpx

from scanner_worker.ai.base import (
    AIProviderError,
    AIProviderParseError,
    AIProviderUnavailableError,
    BaseAIProvider,
)
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*([\s\S]*?)\s*```\s*$", re.IGNORECASE)
_DEFAULT_HEALTH_TIMEOUT_SECONDS = 2.0
_DEFAULT_NEGATIVE_CACHE_TTL_SECONDS = 30.0
_DEFAULT_INFERENCE_TIMEOUT_SECONDS = 45.0


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Strip Markdown fences and stray prose to extract the outermost JSON object.

    Raises AIProviderParseError when no valid JSON object is found.
    """
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise AIProviderParseError("Ollama returned empty message content.")

    candidate = raw_text.strip()
    fence_match = _CODE_FENCE_RE.fullmatch(candidate)
    if fence_match is not None:
        candidate = fence_match.group(1).strip()

    # Fast path: clean JSON object without surrounding prose.
    try:
        direct: Any = json.loads(candidate)
    except json.JSONDecodeError:
        direct = None
    else:
        if isinstance(direct, dict):
            return direct
        raise AIProviderParseError("Ollama returned JSON that is not an object.")

    # Fallback: locate the outermost balanced { ... } object respecting quoted strings.
    start_idx = candidate.find("{")
    if start_idx == -1:
        raise AIProviderParseError("Ollama output does not contain a JSON object.")

    depth = 0
    in_string = False
    escaped = False
    end_idx = -1

    for idx in range(start_idx, len(candidate)):
        ch = candidate[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end_idx = idx
                break

    if end_idx == -1:
        raise AIProviderParseError("Ollama output contains an unterminated JSON object.")

    sliced = candidate[start_idx : end_idx + 1]
    try:
        parsed: Any = json.loads(sliced)
    except json.JSONDecodeError as exc:
        raise AIProviderParseError(f"Ollama returned invalid JSON object: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise AIProviderParseError("Ollama extracted JSON payload is not an object.")
    return parsed


def _model_matches_tag(target_model: str, installed_tag: str) -> bool:
    """Check whether an Ollama /api/tags entry satisfies target_model."""
    target_full = target_model.strip().lower()
    target_base = target_full.split(":", 1)[0]
    candidate_full = installed_tag.strip().lower()
    candidate_base = candidate_full.split(":", 1)[0]
    if not candidate_full:
        return False
    if candidate_full == target_full:
        return True
    if candidate_full == f"{target_full}:latest":
        return True
    if candidate_full == target_base:
        return True
    return ":" not in target_full and candidate_base == target_full


class OllamaProvider(BaseAIProvider):
    """Calls local Ollama /api/chat endpoint with preflight checks and structured JSON options."""

    provider_name: Literal["ollama", "gemini"] = "ollama"

    def __init__(
        self,
        *,
        base_url: str = "http://host.docker.internal:11434",
        model_name: str = "qwen2.5:7b-instruct",
        timeout_seconds: float = _DEFAULT_INFERENCE_TIMEOUT_SECONDS,
        health_timeout_seconds: float = _DEFAULT_HEALTH_TIMEOUT_SECONDS,
        negative_cache_ttl_seconds: float = _DEFAULT_NEGATIVE_CACHE_TTL_SECONDS,
        http_client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self.model = model_name
        self.model_name = model_name
        self._timeout_seconds = timeout_seconds
        self._health_timeout_seconds = health_timeout_seconds
        self._negative_cache_ttl_seconds = negative_cache_ttl_seconds
        self._http_client = http_client
        self._clock = clock
        self._unavailable_until: float | None = None

    def _is_negatively_cached(self) -> bool:
        return self._unavailable_until is not None and self._clock() < self._unavailable_until

    def _mark_unavailable(self, *, reason: str) -> None:
        was_cached = self._is_negatively_cached()
        self._unavailable_until = self._clock() + self._negative_cache_ttl_seconds
        if not was_cached:
            logger.warning(
                "ollama_unreachable_falling_back",
                base_url=self._base_url,
                model=self.model_name,
                reason=reason,
                cooldown_seconds=self._negative_cache_ttl_seconds,
                hint="Ensure Ollama is running on host with OLLAMA_HOST=0.0.0.0",
            )

    async def is_available(self) -> bool:
        """Fast 2s preflight against GET /api/tags verifying Ollama reachability and model."""
        if self._is_negatively_cached():
            return False

        tags_url = f"{self._base_url}/api/tags"
        timeout = httpx.Timeout(
            self._health_timeout_seconds,
            connect=self._health_timeout_seconds,
        )
        try:
            if self._http_client is not None:
                response = await self._http_client.get(tags_url, timeout=timeout)
            else:
                async with httpx.AsyncClient(timeout=timeout) as client:
                    response = await client.get(tags_url)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.HTTPError, OSError, TimeoutError):
            self._mark_unavailable(reason="connection_or_timeout")
            return False

        if response.status_code != 200:
            self._mark_unavailable(reason=f"http_{response.status_code}")
            return False

        try:
            body: Any = response.json()
            models = body.get("models") if isinstance(body, dict) else None
        except ValueError:
            self._mark_unavailable(reason="malformed_tags_json")
            return False

        if not isinstance(models, list):
            self._mark_unavailable(reason="missing_models_list")
            return False

        for entry in models:
            if not isinstance(entry, dict):
                continue
            name_val = entry.get("name") or entry.get("model") or ""
            if isinstance(name_val, str) and _model_matches_tag(self.model_name, name_val):
                self._unavailable_until = None
                return True

        self._mark_unavailable(reason="model_not_installed")
        return False

    async def check_available(self) -> bool:
        """Alias for is_available()."""
        return await self.is_available()

    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        """Generate structured JSON triage output via POST /api/chat with VRAM keep_alive."""
        if self._is_negatively_cached():
            raise AIProviderUnavailableError("Ollama is in negative availability cooldown.")

        url = f"{self._base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": self.model_name,
            "stream": False,
            "format": "json",
            "keep_alive": "10m",
            "options": {
                "temperature": 0.1,
                "num_predict": 900,
                "top_p": 0.9,
            },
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
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            self._mark_unavailable(reason=type(exc).__name__)
            raise AIProviderUnavailableError(
                f"Ollama unreachable or timed out: {type(exc).__name__}",
            ) from exc
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            raise AIProviderUnavailableError(
                f"Ollama transport error: {type(exc).__name__}",
            ) from exc

        if response.status_code >= 400:
            raise AIProviderError(f"Ollama returned HTTP {response.status_code}")

        try:
            body: Any = response.json()
            content = body["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise AIProviderParseError("Ollama returned malformed chat response envelope.") from exc

        if not isinstance(content, str) or not content.strip():
            raise AIProviderParseError("Ollama returned empty message content.")

        extracted = extract_json_object(content)
        # Preserve exact JSON text if already clean JSON object; normalize if wrapped in prose.
        try:
            if json.loads(content.strip()) == extracted:
                return content
        except json.JSONDecodeError:
            pass
        return json.dumps(extracted, ensure_ascii=False)
