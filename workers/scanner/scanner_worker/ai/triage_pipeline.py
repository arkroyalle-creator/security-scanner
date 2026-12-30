"""AI triage orchestrator: semantic cache -> LLM -> CVE/schema validator -> retry -> fallback."""

from uuid import UUID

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
from scanner_worker.metrics import WorkerMetricsRecorder

logger = get_logger(__name__)


def build_ai_provider(settings: WorkerSettingsConfig) -> BaseAIProvider | None:
    """Instantiate the configured AI provider, or None when AI_PROVIDER='fallback'."""
    if settings.ai_provider == "ollama":
        return OllamaProvider(
            base_url=settings.ollama_base_url,
            model_name=settings.ollama_model,
            timeout_seconds=settings.ollama_timeout_seconds,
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
        metrics: WorkerMetricsRecorder | None = None,
    ) -> None:
        self._cache = cache
        self._provider = provider
        self._metrics = metrics

    async def is_live_provider_ready(self) -> bool:
        """Return True when a live LLM provider (ollama/gemini) is configured and reachable."""
        if self._provider is None:
            return False
        return await self._provider.is_available()

    async def triage_finding(
        self,
        session: AsyncSession,
        inp: AITriageInput,
        *,
        origin_org_id: UUID | None = None,
    ) -> AITriageResult:
        """Triage one finding, falling back deterministically on provider or validator errors."""
        cached_hit = await self._cache.get_with_tier(session, inp)
        if cached_hit is not None:
            cached_result, cache_tier = cached_hit
            if self._metrics is not None:
                await self._metrics.record_ai_triage(
                    source=cache_tier,
                    language=inp.report_language,
                )
            return cached_result

        if self._provider is None:
            if self._metrics is not None:
                await self._metrics.record_ai_triage(
                    source="deterministic_fallback",
                    language=inp.report_language,
                )
            return build_deterministic_fallback(inp)

        if not await self._provider.is_available():
            if self._metrics is not None:
                await self._metrics.record_ai_triage(
                    source="deterministic_fallback",
                    language=inp.report_language,
                )
            return build_deterministic_fallback(inp)

        validation_feedback: str | None = None
        for attempt in (1, 2):
            system_prompt, user_prompt = build_triage_prompts(
                inp,
                validation_feedback=validation_feedback,
            )
            try:
                raw_output = await self._provider.generate_triage(system_prompt, user_prompt)
                validated = validate_ai_triage_output(
                    raw_output,
                    inp,
                    provider_name=self._provider.provider_name,
                    model_name=self._provider.model_name,
                )
            except AIValidationError as exc:
                validation_feedback = str(exc)
                if self._metrics is not None:
                    await self._metrics.record_ai_hallucination_rejection(
                        self._provider.provider_name,
                    )
                if attempt == 1:
                    logger.warning(
                        "ai_triage_validation_retry",
                        attempt=1,
                        plugin_id=inp.plugin_id,
                        check_id=inp.check_id,
                        reason=validation_feedback,
                    )
                    continue
                logger.warning(
                    "ai_triage_fallback_after_validation_failure",
                    attempt=2,
                    plugin_id=inp.plugin_id,
                    check_id=inp.check_id,
                    reason=validation_feedback,
                )
                if self._metrics is not None:
                    await self._metrics.record_ai_triage(
                        source="deterministic_fallback",
                        language=inp.report_language,
                    )
                return build_deterministic_fallback(inp)
            except AIProviderError as exc:
                logger.warning(
                    "ai_triage_fallback_triggered",
                    reason="provider_error",
                    plugin_id=inp.plugin_id,
                    check_id=inp.check_id,
                    error=str(exc),
                )
                if self._metrics is not None:
                    await self._metrics.record_ai_triage(
                        source="deterministic_fallback",
                        language=inp.report_language,
                    )
                return build_deterministic_fallback(inp)

            await self._cache.set(session, inp, validated, origin_org_id=origin_org_id)
            if self._metrics is not None:
                await self._metrics.record_ai_triage(
                    source=self._provider.provider_name,
                    language=inp.report_language,
                )
            return validated

        if self._metrics is not None:
            await self._metrics.record_ai_triage(
                source="deterministic_fallback",
                language=inp.report_language,
            )
        return build_deterministic_fallback(inp)
