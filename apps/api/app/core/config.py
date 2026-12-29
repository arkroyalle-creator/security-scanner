"""Application configuration with fail-fast startup validation."""

from functools import lru_cache
from typing import Literal

from fastapi import Request
from pydantic import Field, PostgresDsn, RedisDsn, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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

    @field_validator("database_url")
    @classmethod
    def validate_asyncpg_driver(cls, value: PostgresDsn) -> PostgresDsn:
        """Enforce non-blocking asyncpg driver per INV-03."""
        if value.scheme != "postgresql+asyncpg":
            raise ValueError(
                "DATABASE_URL must use the 'postgresql+asyncpg' async driver scheme",
            )
        return value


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
