"""AI triage orchestrator: semantic cache -> LLM -> CVE/schema validator -> retry -> fallback."""

from sqlalchemy.ext.asyncio import AsyncSession

from scanner_worker.ai.base import (
    AIProviderError,
    AITriageInput,
    AITriageResult,
    BaseAIProvider,
)
from scanner_worker.ai.cache import TwoTierAICache
from scanner_worker.ai.gemini_provider import GeminiProvider
from scanner_worker.ai.ollama_provider import OllamaProvider
from scanner_worker.ai.prompt_builder import build_triage_prompts
from scanner_worker.ai.templates import build_deterministic_fallback
from scanner_worker.ai.validator import AIValidationError, validate_ai_triage_output
from scanner_worker.config import WorkerSettingsConfig
from scanner_worker.logging import get_logger

logger = get_logger(__name__)


def build_ai_provider(settings: WorkerSettingsConfig) -> BaseAIProvider | None:
    """Instantiate the configured AI provider, or None when AI_PROVIDER='fallback'."""
    if settings.ai_provider == "ollama":
        return OllamaProvider(
            base_url=settings.ollama_base_url,
            model_name=settings.ollama_model,
            timeout_seconds=settings.ai_timeout_seconds,
        )
    if settings.ai_provider == "gemini":
        if not settings.gemini_api_key:
            raise ValueError("GEMINI_API_KEY is required when AI_PROVIDER='gemini'")
        return GeminiProvider(
            api_key=settings.gemini_api_key,
            model_name=settings.gemini_model,
            timeout_seconds=settings.ai_timeout_seconds,
        )
    return None


class AITriagePipeline:
    """Cache-first, evidence-anchored triage pipeline with single retry and guaranteed fallback."""

    def __init__(
        self,
        *,
        cache: TwoTierAICache,
        provider: BaseAIProvider | None = None,
    ) -> None:
        self._cache = cache
        self._provider = provider

    async def triage_finding(
        self,
        session: AsyncSession,
        inp: AITriageInput,
    ) -> AITriageResult:
        """Triage one finding, falling back deterministically on provider or validator errors."""
        cached = await self._cache.get(session, inp)
        if cached is not None:
            return cached

        if self._provider is None:
            return build_deterministic_fallback(inp)

        retry_feedback: str | None = None
        for attempt in range(2):
            system_prompt, user_prompt = build_triage_prompts(inp, retry_feedback=retry_feedback)
            try:
                raw_output = await self._provider.generate_triage(system_prompt, user_prompt)
                validated = validate_ai_triage_output(
                    raw_output,
                    inp,
                    provider_name=self._provider.provider_name,
                    model_name=self._provider.model_name,
                )
            except AIValidationError as exc:
                retry_feedback = str(exc)
                logger.warning(
                    "ai_triage_validation_failed",
                    attempt=attempt + 1,
                    plugin_id=inp.plugin_id,
                    check_id=inp.check_id,
                    error=retry_feedback,
                )
                continue
            except AIProviderError as exc:
                logger.warning(
                    "ai_triage_fallback_triggered",
                    reason="provider_error",
                    plugin_id=inp.plugin_id,
                    check_id=inp.check_id,
                    error=str(exc),
                )
                return build_deterministic_fallback(inp)

            await self._cache.set(session, inp, validated)
            return validated

        logger.warning(
            "ai_triage_fallback_triggered",
            reason="validation_exhausted",
            plugin_id=inp.plugin_id,
            check_id=inp.check_id,
        )
        return build_deterministic_fallback(inp)
