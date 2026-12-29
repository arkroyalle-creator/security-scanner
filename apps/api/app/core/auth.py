"""Supabase JWKS JWT verification, AuthContext, and RBAC dependencies (fail-closed)."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal, Protocol, runtime_checkable
from uuid import UUID

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, status
from jwt import PyJWK, PyJWKError, PyJWTError
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_app_settings
from app.core.logging import get_logger
from app.db.repositories import org_repo
from app.db.session import get_db, set_tenant_rls_context

logger = get_logger(__name__)

OrgRole = Literal["owner", "admin", "member", "viewer"]
ALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256"})
_FORCED_REFRESH_COOLDOWN_SECONDS = 30.0
_JWKS_HTTP_TIMEOUT_SECONDS = 5.0


class AuthenticationError(Exception):
    """Raised when Bearer JWT or dev-bypass authentication fails (mapped to 401)."""

    def __init__(self, detail: str = "Invalid or missing authentication credentials.") -> None:
        super().__init__(detail)
        self.detail = detail


class AuthContext(BaseModel):
    """Verified actor identity and tenant-scoped RBAC role."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID
    organization_id: UUID
    role: OrgRole


@runtime_checkable
class JWKSClientProtocol(Protocol):
    """Injectable async JWKS key provider protocol."""

    async def get_signing_key(self, kid: str) -> PyJWK | None:
        """Return signing key for kid, performing at most one throttled refresh on miss."""


class AsyncJWKSClient:
    """TTL-cached async JWKS client with lock-protected fetches and refresh cooldown."""

    def __init__(
        self,
        jwks_url: str,
        *,
        cache_ttl_seconds: int = 3600,
        refresh_cooldown_seconds: float = _FORCED_REFRESH_COOLDOWN_SECONDS,
        http_client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._jwks_url = jwks_url
        self._cache_ttl_seconds = cache_ttl_seconds
        self._refresh_cooldown_seconds = refresh_cooldown_seconds
        self._http_client = http_client
        self._clock = clock
        self._lock = asyncio.Lock()
        self._keys_by_kid: dict[str, PyJWK] = {}
        self._cache_expires_at: float = 0.0
        self._last_forced_refresh_at: float | None = None

    async def _fetch_jwks_unlocked(self) -> None:
        try:
            if self._http_client is not None:
                response = await self._http_client.get(
                    self._jwks_url,
                    timeout=_JWKS_HTTP_TIMEOUT_SECONDS,
                )
            else:
                async with httpx.AsyncClient(timeout=_JWKS_HTTP_TIMEOUT_SECONDS) as client:
                    response = await client.get(self._jwks_url)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("jwks_fetch_failed", error_type=type(exc).__name__)
            raise AuthenticationError("Authentication service temporarily unavailable.") from exc

        raw_keys = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(raw_keys, list):
            logger.warning("jwks_payload_invalid")
            raise AuthenticationError("Authentication service returned invalid key set.")

        parsed_keys: dict[str, PyJWK] = {}
        for item in raw_keys:
            if not isinstance(item, dict):
                continue
            kid = item.get("kid")
            if not isinstance(kid, str) or not kid.strip():
                continue
            try:
                parsed_keys[kid] = PyJWK.from_dict(item)
            except (PyJWKError, PyJWTError, ValueError):
                continue

        self._keys_by_kid = parsed_keys
        self._cache_expires_at = self._clock() + float(self._cache_ttl_seconds)

    async def get_signing_key(self, kid: str) -> PyJWK | None:
        """Resolve signing key by kid with TTL cache and single-refresh cooldown on miss."""
        async with self._lock:
            now = self._clock()
            cache_stale = not self._keys_by_kid or now >= self._cache_expires_at
            if cache_stale:
                await self._fetch_jwks_unlocked()
                return self._keys_by_kid.get(kid)

            existing = self._keys_by_kid.get(kid)
            if existing is not None:
                return existing

            if (
                self._last_forced_refresh_at is not None
                and (now - self._last_forced_refresh_at) < self._refresh_cooldown_seconds
            ):
                return None

            self._last_forced_refresh_at = now
            await self._fetch_jwks_unlocked()
            return self._keys_by_kid.get(kid)


def get_jwks_client(request: Request) -> JWKSClientProtocol | None:
    """FastAPI dependency returning the app-scoped JWKS client when configured."""
    client = getattr(request.app.state, "jwks_client", None)
    if isinstance(client, JWKSClientProtocol):
        return client
    return None


async def verify_bearer_token(
    token: str,
    settings: Settings,
    jwks_client: JWKSClientProtocol,
) -> UUID:
    """Verify a Supabase asymmetric JWT (RS256/ES256 only) and return the subject UUID."""
    stripped = token.strip()
    if not stripped:
        raise AuthenticationError()

    try:
        header: dict[str, Any] = jwt.get_unverified_header(stripped)
    except PyJWTError as exc:
        raise AuthenticationError() from exc

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALLOWED_JWT_ALGORITHMS:
        raise AuthenticationError()

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise AuthenticationError()

    signing_key = await jwks_client.get_signing_key(kid)
    if signing_key is None:
        raise AuthenticationError()

    try:
        claims: dict[str, Any] = jwt.decode(
            stripped,
            signing_key.key,
            algorithms=[alg],
            audience=settings.supabase_jwt_audience,
            issuer=settings.supabase_jwt_issuer,
            options={
                "require": ["exp", "sub"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": settings.supabase_jwt_issuer is not None,
            },
        )
    except PyJWTError as exc:
        raise AuthenticationError() from exc

    sub = claims.get("sub")
    if not isinstance(sub, str):
        raise AuthenticationError()

    try:
        return UUID(sub.strip())
    except ValueError as exc:
        raise AuthenticationError() from exc


def _parse_org_role(raw_role: str) -> OrgRole:
    if raw_role == "owner":
        return "owner"
    if raw_role == "admin":
        return "admin"
    if raw_role == "member":
        return "member"
    if raw_role == "viewer":
        return "viewer"
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Unrecognized organization role.",
    )


async def get_current_user_id(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    jwks_client: Annotated[JWKSClientProtocol | None, Depends(get_jwks_client)],
) -> UUID:
    """Resolve authenticated user UUID from Bearer JWT (or explicit dev bypass)."""
    auth_header = request.headers.get("Authorization")
    if auth_header is not None:
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AuthenticationError()
        if jwks_client is None:
            raise AuthenticationError()
        return await verify_bearer_token(parts[1].strip(), settings, jwks_client)

    if settings.env == "development" and settings.jwt_dev_bypass:
        raw_user_id = request.headers.get("X-User-ID")
        if not raw_user_id:
            raise AuthenticationError("Missing X-User-ID header.")
        try:
            return UUID(raw_user_id.strip())
        except ValueError as exc:
            raise AuthenticationError("Invalid X-User-ID header.") from exc

    raise AuthenticationError()


def require_org_role(
    allowed_roles: tuple[OrgRole, ...],
) -> Callable[..., Awaitable[AuthContext]]:
    """Build a FastAPI dependency verifying live org membership and RBAC role in PostgreSQL."""

    async def _dependency(
        org_id: UUID,
        user_id: Annotated[UUID, Depends(get_current_user_id)],
        session: Annotated[AsyncSession, Depends(get_db)],
    ) -> AuthContext:
        membership = await org_repo.get_org_and_membership(session, org_id, user_id)
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access to organization denied.",
            )

        _org, member = membership
        role = _parse_org_role(member.role)
        if role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient organization role for this action.",
            )

        await set_tenant_rls_context(session, org_id)

        return AuthContext(
            user_id=user_id,
            organization_id=org_id,
            role=role,
        )

    return _dependency
