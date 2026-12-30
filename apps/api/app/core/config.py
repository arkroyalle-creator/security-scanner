"""Application configuration with fail-fast startup validation."""

from functools import lru_cache
from typing import Literal

from fastapi import Request
from pydantic import Field, PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.crypto import EnvelopeCryptoError, decode_aes256_key

_DEFAULT_DEV_IP_HASH_SALT = "dev-only-change-me-ip-hash-salt-32chars"
# base64url("dev-only-32-byte-aes256-gcm-key!") — strictly rejected outside ENV=development
_DEFAULT_DEV_CHANNEL_ENCRYPTION_KEY = "ZGV2LW9ubHktMzItYnl0ZS1hZXMyNTYtZ2NtLWtleSE="


class Settings(BaseSettings):
    """Typed environment contract for the FastAPI control plane."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    env: Literal["development", "staging", "production", "test"] = "development"
    app_name: str = Field(default="SecScan", min_length=1, max_length=128)
    redis_url: RedisDsn
    database_url: PostgresDsn
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    redis_ping_timeout_seconds: float = Field(default=2.0, gt=0.0, le=30.0)
    db_ping_timeout_seconds: float = Field(default=2.0, gt=0.0, le=30.0)

    # Supabase JWKS JWT Authentication
    supabase_jwks_url: str | None = None
    supabase_jwt_audience: str = Field(default="authenticated", min_length=1)
    supabase_jwt_issuer: str | None = None
    jwks_cache_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    jwt_dev_bypass: bool = False

    # Passive 5-Second Public Checker (PLG Engine)
    public_scan_rate_limit_per_hour: int = Field(default=10, ge=1, le=10000)
    public_scan_cache_ttl_seconds: int = Field(default=600, ge=1, le=86400)
    public_scan_timeout_seconds: float = Field(default=5.0, gt=0.0, le=30.0)
    ip_hash_salt: str = Field(default=_DEFAULT_DEV_IP_HASH_SALT, min_length=16)

    # Queue-Flood Circuit Breaker (§7.3)
    max_queue_depth: int = Field(default=1000, ge=1)
    circuit_breaker_retry_after_seconds: int = Field(default=60, ge=5, le=3600)

    # Reports & Notification Channel Envelope Encryption (v4.0)
    channel_encryption_key: str = Field(default=_DEFAULT_DEV_CHANNEL_ENCRYPTION_KEY)
    reports_dir: str = "/var/lib/secscan/reports"
    report_storage_dir: str | None = None
    report_storage_backend: Literal["local", "s3"] = "local"
    s3_endpoint_url: str | None = None
    s3_bucket: str | None = None
    s3_access_key_id: str | None = None
    s3_secret_access_key: str | None = None
    s3_region: str = "auto"

    # 15-Minute HMAC-SHA256 Signed Report Share Links (§9)
    report_signing_secret: str | None = None
    public_api_base_url: str | None = None
    public_report_download_rate_limit_per_hour: int = Field(default=30, ge=1, le=10000)

    # Strict CORS Origin Allowlist
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    @property
    def effective_reports_dir(self) -> str:
        """Resolved local report directory honoring REPORT_STORAGE_DIR or REPORTS_DIR."""
        return self.report_storage_dir if self.report_storage_dir else self.reports_dir

    @property
    def cors_origins_list(self) -> list[str]:
        """Parsed list of normalized CORS origins."""
        return [
            origin.strip().rstrip("/")
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]

    @field_validator(
        "supabase_jwks_url",
        "supabase_jwt_issuer",
        "report_storage_dir",
        "s3_endpoint_url",
        "s3_bucket",
        "s3_access_key_id",
        "s3_secret_access_key",
        "report_signing_secret",
        "public_api_base_url",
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
        """Enforce non-blocking asyncpg driver per INV-03."""
        if value.scheme != "postgresql+asyncpg":
            raise ValueError(
                "DATABASE_URL must use the 'postgresql+asyncpg' async driver scheme",
            )
        return value

    @field_validator("channel_encryption_key")
    @classmethod
    def validate_channel_encryption_key(cls, value: str) -> str:
        """Ensure CHANNEL_ENCRYPTION_KEY decodes to a valid 32-byte AES-256 key."""
        try:
            decode_aes256_key(value)
        except EnvelopeCryptoError as exc:
            raise ValueError(str(exc)) from exc
        return value.strip()

    @field_validator("cors_origins")
    @classmethod
    def validate_cors_origins_format(cls, value: str) -> str:
        """Ensure every configured CORS origin is '*' or a valid http(s) origin."""
        origins = [item.strip().rstrip("/") for item in value.split(",") if item.strip()]
        for origin in origins:
            if origin == "*":
                continue
            if not origin.startswith(("http://", "https://")):
                raise ValueError(
                    f"CORS_ORIGINS entry {origin!r} must start with 'http://' or 'https://'",
                )
        return value

    @model_validator(mode="after")
    def validate_security_invariants(self) -> "Settings":
        """Fail fast on insecure auth/crypto/CORS settings outside development."""
        if self.jwt_dev_bypass and self.env != "development":
            raise ValueError("JWT_DEV_BYPASS=True is strictly forbidden outside ENV=development")

        if self.env != "development" and "*" in self.cors_origins_list:
            raise ValueError(
                "Wildcard '*' in CORS_ORIGINS is strictly forbidden outside development",
            )

        if self.supabase_jwks_url is not None and not self.supabase_jwks_url.startswith(
            ("https://", "http://")
        ):
            raise ValueError("SUPABASE_JWKS_URL must be an http(s) URL")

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

        if self.env != "development":
            if not self.supabase_jwks_url:
                raise ValueError("SUPABASE_JWKS_URL is required when ENV != 'development'")
            if not self.supabase_jwt_issuer:
                raise ValueError("SUPABASE_JWT_ISSUER is required when ENV != 'development'")
            if (
                self.ip_hash_salt == _DEFAULT_DEV_IP_HASH_SALT
                or self.ip_hash_salt.startswith("dev-only")
            ):
                raise ValueError(
                    "IP_HASH_SALT must be set to a unique production secret when "
                    "ENV != 'development'",
                )
            if self.channel_encryption_key == _DEFAULT_DEV_CHANNEL_ENCRYPTION_KEY:
                raise ValueError(
                    "CHANNEL_ENCRYPTION_KEY must be set to a unique 32-byte base64url key "
                    "when ENV != 'development'",
                )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load and validate application settings once per process."""
    return Settings()


def get_app_settings(request: Request) -> Settings:
    """FastAPI dependency returning the validated Settings bound to app state."""
    settings = getattr(request.app.state, "settings", None)
    if not isinstance(settings, Settings):
        raise RuntimeError("Application settings are not initialized on app.state")
    return settings
