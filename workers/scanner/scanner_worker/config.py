"""Fail-fast worker configuration enforcing asyncpg, mock target, and AI provider guardrails."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class WorkerSettingsConfig(BaseSettings):
    """Typed environment contract for the isolated scanner worker."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    env: Literal["development", "staging", "production", "test"] = "development"
    database_url: PostgresDsn
    redis_url: RedisDsn
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    allow_mock_target_hosts: str = ""
    mock_target_port: int = Field(default=8080, ge=1, le=65535)
    worker_max_jobs: int = Field(default=4, ge=1, le=64)
    worker_job_timeout_seconds: int = Field(default=120, ge=10, le=600)

    # AI Triage Engine configuration
    ai_provider: Literal["ollama", "gemini", "fallback"] = "fallback"
    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "qwen2.5:7b-instruct"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    ai_timeout_seconds: float = Field(default=25.0, gt=0.0, le=120.0)
    ai_cache_ttl_seconds: int = Field(default=2_592_000, ge=60, le=31_536_000)
    ai_max_concurrency: int = Field(default=3, ge=1, le=20)

    @property
    def mock_target_hosts(self) -> frozenset[str]:
        """Parsed lowercase set of dev-only mock target hostnames."""
        return frozenset(
            item.strip().lower()
            for item in self.allow_mock_target_hosts.split(",")
            if item.strip()
        )

    @field_validator("gemini_api_key", mode="before")
    @classmethod
    def _empty_str_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("database_url")
    @classmethod
    def validate_asyncpg_driver(cls, value: PostgresDsn) -> PostgresDsn:
        """Enforce non-blocking asyncpg driver."""
        if value.scheme != "postgresql+asyncpg":
            raise ValueError(
                "DATABASE_URL must use the 'postgresql+asyncpg' async driver scheme",
            )
        return value

    @model_validator(mode="after")
    def validate_security_and_ai_invariants(self) -> "WorkerSettingsConfig":
        """Enforce dev-only mock target opt-in and fail-fast Gemini API key requirement."""
        if self.mock_target_hosts and self.env != "development":
            raise ValueError(
                "ALLOW_MOCK_TARGET_HOSTS is strictly forbidden outside ENV=development",
            )
        if self.ai_provider == "gemini" and not self.gemini_api_key:
            raise ValueError("GEMINI_API_KEY is required when AI_PROVIDER='gemini'")
        return self


@lru_cache(maxsize=1)
def get_worker_settings() -> WorkerSettingsConfig:
    """Load and validate worker settings once per process."""
    return WorkerSettingsConfig()
