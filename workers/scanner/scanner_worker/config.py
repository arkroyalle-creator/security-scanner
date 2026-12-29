"""Fail-fast worker configuration enforcing asyncpg and dev-only mock target guardrails."""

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

    @property
    def mock_target_hosts(self) -> frozenset[str]:
        """Parsed lowercase set of dev-only mock target hostnames."""
        return frozenset(
            item.strip().lower()
            for item in self.allow_mock_target_hosts.split(",")
            if item.strip()
        )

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
    def validate_mock_target_guardrail(self) -> "WorkerSettingsConfig":
        """Strictly forbid ALLOW_MOCK_TARGET_HOSTS outside ENV=development."""
        if self.mock_target_hosts and self.env != "development":
            raise ValueError(
                "ALLOW_MOCK_TARGET_HOSTS is strictly forbidden outside ENV=development",
            )
        return self


@lru_cache(maxsize=1)
def get_worker_settings() -> WorkerSettingsConfig:
    """Load and validate worker settings once per process."""
    return WorkerSettingsConfig()
