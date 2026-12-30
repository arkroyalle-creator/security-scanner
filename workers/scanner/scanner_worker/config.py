"""Fail-fast worker configuration enforcing asyncpg, mock target, AI, and crypto guardrails."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from scanner_worker.reporting.crypto import EnvelopeCryptoError, decode_aes256_key

_DEFAULT_DEV_CHANNEL_ENCRYPTION_KEY = "ZGV2LW9ubHktMzItYnl0ZS1hZXMyNTYtZ2NtLWtleSE="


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
    max_queue_depth: int = Field(default=1000, ge=1)

    # AI Triage Engine configuration
    ai_provider: Literal["ollama", "gemini", "fallback"] = "fallback"
    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "qwen2.5:7b-instruct"
    ollama_timeout_seconds: float = Field(default=45.0, gt=0.0, le=300.0)
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    ai_timeout_seconds: float = Field(default=25.0, gt=0.0, le=120.0)
    ai_cache_ttl_seconds: int = Field(default=2_592_000, ge=60, le=31_536_000)
    ai_max_concurrency: int = Field(default=3, ge=1, le=20)

    # PDF Reporting & Notifications (v4.0)
    channel_encryption_key: str = Field(default=_DEFAULT_DEV_CHANNEL_ENCRYPTION_KEY)
    reports_dir: str = "/var/lib/secscan/reports"
    report_storage_dir: str | None = None
    report_storage_backend: Literal["local", "s3"] = "local"
    s3_endpoint_url: str | None = None
    s3_bucket: str | None = None
    s3_access_key_id: str | None = None
    s3_secret_access_key: str | None = None
    s3_region: str = "auto"
    resend_api_key: str | None = None
    resend_from_email: str = "alerts@secscan.io"

    @property
    def effective_reports_dir(self) -> str:
        """Resolved local report directory honoring REPORT_STORAGE_DIR or REPORTS_DIR."""
        return self.report_storage_dir if self.report_storage_dir else self.reports_dir

    @property
    def mock_target_hosts(self) -> frozenset[str]:
        """Parsed lowercase set of dev-only mock target hostnames."""
        return frozenset(
            item.strip().lower()
            for item in self.allow_mock_target_hosts.split(",")
            if item.strip()
        )

    @field_validator(
        "gemini_api_key",
        "resend_api_key",
        "report_storage_dir",
        "s3_endpoint_url",
        "s3_bucket",
        "s3_access_key_id",
        "s3_secret_access_key",
        mode="before",
    )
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

    @field_validator("channel_encryption_key")
    @classmethod
    def validate_channel_encryption_key(cls, value: str) -> str:
        """Ensure CHANNEL_ENCRYPTION_KEY decodes to 32 bytes for AES-256-GCM."""
        try:
            decode_aes256_key(value)
        except EnvelopeCryptoError as exc:
            raise ValueError(str(exc)) from exc
        return value.strip()

    @model_validator(mode="after")
    def validate_security_and_ai_invariants(self) -> "WorkerSettingsConfig":
        """Enforce dev-only opt-ins and fail-fast key requirements."""
        if self.mock_target_hosts and self.env != "development":
            raise ValueError(
                "ALLOW_MOCK_TARGET_HOSTS is strictly forbidden outside ENV=development",
            )
        if self.ai_provider == "gemini" and not self.gemini_api_key:
            raise ValueError("GEMINI_API_KEY is required when AI_PROVIDER='gemini'")
        if self.report_storage_backend == "s3":
            missing_s3 = [
                name
                for name, val in (
                    ("S3_ENDPOINT_URL", self.s3_endpoint_url),
                    ("S3_BUCKET", self.s3_bucket),
                    ("S3_ACCESS_KEY_ID", self.s3_access_key_id),
                    ("S3_SECRET_ACCESS_KEY", self.s3_secret_access_key),
                )
                if not val
            ]
            if missing_s3:
                raise ValueError(
                    "REPORT_STORAGE_BACKEND='s3' requires: " + ", ".join(missing_s3)
                )
        if (
            self.env != "development"
            and self.channel_encryption_key == _DEFAULT_DEV_CHANNEL_ENCRYPTION_KEY
        ):
            raise ValueError(
                "CHANNEL_ENCRYPTION_KEY must be set to a unique 32-byte base64url key "
                "when ENV != 'development'",
            )
        return self


@lru_cache(maxsize=1)
def get_worker_settings() -> WorkerSettingsConfig:
    """Load and validate worker settings once per process."""
    return WorkerSettingsConfig()
