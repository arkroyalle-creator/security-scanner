"""Base contracts for evidence-anchored AI triage providers and schemas (INV-05)."""

from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TriageSource = Literal["ollama", "gemini", "cache", "deterministic_fallback"]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
ReportLanguage = Literal["en", "ar", "ckb"]


class AIProviderError(Exception):
    """Raised when an upstream LLM provider fails (HTTP 429, 5xx, timeout, or bad transport)."""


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


class BaseAIProvider(ABC):
    """Abstract provider interface decoupling triage orchestration from Ollama/Gemini."""

    provider_name: Literal["ollama", "gemini"]
    model_name: str

    @abstractmethod
    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        """Send prompts to the LLM and return the raw JSON string."""
        raise NotImplementedError
