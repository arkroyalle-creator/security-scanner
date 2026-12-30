"""Base contracts for evidence-anchored AI triage providers and schemas (INV-05)."""

import re
from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

TriageSource = Literal["ollama", "gemini", "cache", "deterministic_fallback"]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
ReportLanguage = Literal["en", "ar", "ckb"]

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_TECH_STACK_ITEMS = 10
_MAX_TECH_ITEM_LEN = 40


class AIProviderError(Exception):
    """Raised when an upstream LLM provider fails (HTTP 429, 5xx, timeout, or bad transport)."""


class AIProviderUnavailableError(AIProviderError):
    """Raised when an LLM backend is unreachable, timed out, or lacks the requested model."""


class AIProviderParseError(AIProviderError):
    """Raised when an LLM backend returns non-JSON or non-object payload content."""


class AITriageInput(BaseModel):
    """Structured finding context supplied to the AI triage pipeline."""

    model_config = ConfigDict(frozen=True)

    plugin_id: str = Field(..., min_length=1)
    check_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: FindingSeverity
    asset_value: str = Field(..., min_length=1)
    location: str = Field(..., min_length=1)
    cve_ids: tuple[str, ...] = ()
    cwe_id: str | None = None
    owasp_category: str | None = None
    tech_stack: tuple[str, ...] = ()
    evidence: dict[str, Any] = Field(default_factory=dict)
    report_language: ReportLanguage = "en"

    @field_validator("tech_stack", mode="before")
    @classmethod
    def _sanitize_tech_stack(cls, value: Any) -> tuple[str, ...]:
        """Sanitize, deduplicate, and bound tech_stack (max 10 items, max 40 chars each)."""
        if value is None:
            return ()
        if isinstance(value, str):
            raw_items = [value]
        elif isinstance(value, (list, tuple, set)):
            raw_items = [str(item) for item in value]
        else:
            return ()

        cleaned: list[str] = []
        seen: set[str] = set()
        for item in raw_items:
            sanitized = _CONTROL_CHARS_RE.sub("", item).strip()[:_MAX_TECH_ITEM_LEN]
            if not sanitized:
                continue
            key = sanitized.lower()
            if key in seen:
                continue
            seen.add(key)
            cleaned.append(sanitized)
            if len(cleaned) >= _MAX_TECH_STACK_ITEMS:
                break
        return tuple(cleaned)


class AITriageResult(BaseModel):
    """Strict Section 8 validated AI triage output schema."""

    model_config = ConfigDict(frozen=True)

    executive_summary: str = Field(..., min_length=30, max_length=600)
    business_risk: str = Field(..., min_length=20, max_length=500)
    false_positive_prob: float = Field(..., ge=0.0, le=1.0)
    false_positive_reason: str = Field(..., min_length=5, max_length=300)
    remediation_steps: list[str] = Field(..., min_length=1, max_length=6)
    code_fix_snippet: str | None = Field(default=None, max_length=2000)
    triage_source: TriageSource
    model_name: str = Field(..., min_length=1)
    language: ReportLanguage = "en"


class BaseAIProvider(ABC):
    """Abstract provider interface decoupling triage orchestration from Ollama/Gemini."""

    provider_name: Literal["ollama", "gemini"]
    model_name: str

    async def is_available(self) -> bool:
        """Fast preflight availability check (overridden by local providers like Ollama)."""
        return True

    @abstractmethod
    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        """Send prompts to the LLM and return the raw JSON string."""
        raise NotImplementedError
