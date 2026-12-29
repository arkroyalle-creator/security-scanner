"""Scoped API key generation, SHA-256 hashing, listing, and revocation service."""

import hashlib
import secrets
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.config import Settings, get_app_settings
from app.core.guardrails.redactor import redact_text
from app.db.repositories import api_key_repo, audit_repo
from app.db.session import get_db
from app.models.api_key import ApiKey
from app.services.exceptions import ApiKeyNotFoundError

_API_KEY_PREFIX = "secscan_k_"


def hash_api_key(plaintext: str, *, salt: str) -> str:
    """Compute salted SHA-256 hex digest for API key storage (never store plaintext)."""
    return hashlib.sha256(f"{salt}:{plaintext}".encode()).hexdigest()


class ApiKeyService:
    """Manages tenant-scoped programmatic API keys with immutable audit logging."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings

    async def create_api_key(
        self,
        auth: AuthContext,
        *,
        name: str,
        scopes: list[str],
        ip_address: str | None,
    ) -> tuple[ApiKey, str]:
        """Generate a 256-bit API key, persist only its salted hash, and return plaintext once."""
        plaintext = f"{_API_KEY_PREFIX}{secrets.token_hex(32)}"
        key_prefix = plaintext[:16]
        key_hash = hash_api_key(plaintext, salt=self._settings.ip_hash_salt)
        safe_name = redact_text(name.strip(), max_length=120)
        dedup_scopes = list(dict.fromkeys(scopes))

        api_key = await api_key_repo.create_api_key(
            self._session,
            auth.organization_id,
            name=safe_name,
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes=dedup_scopes,
        )
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="api_key.created",
            resource_type="api_key",
            resource_id=api_key.id,
            metadata={
                "name": api_key.name,
                "key_prefix": api_key.key_prefix,
                "scopes": api_key.scopes,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return (api_key, plaintext)

    async def list_api_keys(self, auth: AuthContext) -> list[ApiKey]:
        """Return tenant API key metadata (hashes and plaintext are never exposed)."""
        return await api_key_repo.list_api_keys(self._session, auth.organization_id)

    async def revoke_api_key(
        self,
        auth: AuthContext,
        *,
        key_id: UUID,
        ip_address: str | None,
    ) -> None:
        """Revoke a tenant API key and record an immutable audit trail entry."""
        revoked = await api_key_repo.revoke_api_key(
            self._session,
            auth.organization_id,
            key_id,
            revoked_at=datetime.now(UTC),
        )
        if revoked is None:
            raise ApiKeyNotFoundError(f"API key '{key_id}' not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="api_key.revoked",
            resource_type="api_key",
            resource_id=revoked.id,
            metadata={
                "name": revoked.name,
                "key_prefix": revoked.key_prefix,
            },
            ip_address=ip_address,
        )
        await self._session.commit()


def get_api_key_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ApiKeyService:
    """FastAPI dependency assembling ApiKeyService (keeps api/v1 free of SQLAlchemy)."""
    return ApiKeyService(session=session, settings=settings)
