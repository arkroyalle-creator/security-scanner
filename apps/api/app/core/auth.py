"""Supabase JWKS JWT verification, Scoped X-API-Key auth, AuthContext, and RBAC (fail-closed)."""

import asyncio
import hmac
import inspect
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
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
from app.core.security import hash_api_key
from app.db.repositories import api_key_repo, audit_repo, org_repo
from app.db.session import get_db, set_tenant_rls_context

logger = get_logger(__name__)

OrgRole = Literal["owner", "admin", "member", "viewer"]
AuthMethod = Literal["jwt", "dev_header", "api_key"]
ALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256"})
_FORCED_REFRESH_COOLDOWN_SECONDS = 30.0
_JWKS_HTTP_TIMEOUT_SECONDS = 5.0
_MAX_API_KEY_LENGTH = 256
_API_KEY_PREFIX = "secscan_k_"
_MIN_ROLE_MAP: dict[OrgRole, tuple[OrgRole, ...]] = {
    "owner": ("owner",),
    "admin": ("owner", "admin"),
    "member": ("owner", "admin", "member"),
    "viewer": ("owner", "admin", "member", "viewer"),
}


class AuthenticationError(Exception):
    """Raised when Bearer JWT, API key, or dev-bypass authentication fails (mapped to 401)."""

    def __init__(self, detail: str = "Invalid or missing authentication credentials.") -> None:
        super().__init__(detail)
        self.detail = detail


class AuthContext(BaseModel):
    """Verified human or machine actor identity and tenant-scoped RBAC/scope claims."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID | None = None
    organization_id: UUID
    role: OrgRole | None = None
    auth_method: AuthMethod = "jwt"
    api_key_id: UUID | None = None
    api_key_scopes: frozenset[str] = frozenset()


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


def _extract_api_key_credential(request: Request) -> str | None:
    """Extract raw API key credential from X-API-Key or Bearer secscan_k_ header."""
    header_val = request.headers.get("X-API-Key")
    if header_val is not None:
        return header_val
    auth_header = request.headers.get("Authorization")
    if auth_header is not None:
        parts = auth_header.strip().split(" ", 1)
        if (
            len(parts) == 2
            and parts[0].lower() == "bearer"
            and parts[1].strip().startswith(_API_KEY_PREFIX)
        ):
            return parts[1].strip()
    return None


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


async def get_current_user_id(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    jwks_client: Annotated[JWKSClientProtocol | None, Depends(get_jwks_client)],
) -> UUID:
    """Resolve authenticated human user UUID from Bearer JWT (rejects API keys fail-closed)."""
    if _extract_api_key_credential(request) is not None:
        raise AuthenticationError("API key authentication is not permitted for this endpoint.")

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


async def _resolve_human_auth_context(
    *,
    request: Request,
    org_id: UUID,
    allowed_roles: tuple[OrgRole, ...],
    session: AsyncSession,
    settings: Settings,
    jwks_client: JWKSClientProtocol | None,
) -> AuthContext:
    """Authenticate a human caller (respecting FastAPI test dependency overrides)."""
    override = request.app.dependency_overrides.get(get_current_user_id)
    if override is not None:
        resolved = override()
        if inspect.isawaitable(resolved):
            resolved = await resolved
        if not isinstance(resolved, UUID):
            raise AuthenticationError()
        user_id = resolved
        auth_method: AuthMethod = "jwt"
    else:
        user_id = await get_current_user_id(request, settings, jwks_client)
        auth_method = (
            "jwt"
            if request.headers.get("Authorization") is not None
            else "dev_header"
        )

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
        auth_method=auth_method,
    )


def require_org_role(
    allowed_roles: tuple[OrgRole, ...],
) -> Callable[..., Awaitable[AuthContext]]:
    """Build a human-only FastAPI dependency verifying org membership and RBAC in PostgreSQL."""

    async def _dependency(
        request: Request,
        org_id: UUID,
        user_id: Annotated[UUID, Depends(get_current_user_id)],
        session: Annotated[AsyncSession, Depends(get_db)],
    ) -> AuthContext:
        if _extract_api_key_credential(request) is not None:
            raise AuthenticationError("API key authentication is not permitted for this endpoint.")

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

        auth_method: AuthMethod = (
            "jwt" if request.headers.get("Authorization") is not None else "dev_header"
        )
        return AuthContext(
            user_id=user_id,
            organization_id=org_id,
            role=role,
            auth_method=auth_method,
        )

    return _dependency


def require_human_org_role(
    allowed_roles: tuple[OrgRole, ...],
) -> Callable[..., Awaitable[AuthContext]]:
    """Require human org membership (>= allowed_roles); rejects X-API-Key with 403 Forbidden."""

    async def _dependency(
        request: Request,
        org_id: UUID,
        session: Annotated[AsyncSession, Depends(get_db)],
        settings: Annotated[Settings, Depends(get_app_settings)],
        jwks_client: Annotated[JWKSClientProtocol | None, Depends(get_jwks_client)],
    ) -> AuthContext:
        if _extract_api_key_credential(request) is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="API key authentication is not permitted for this human-only endpoint.",
            )
        return await _resolve_human_auth_context(
            request=request,
            org_id=org_id,
            allowed_roles=allowed_roles,
            session=session,
            settings=settings,
            jwks_client=jwks_client,
        )

    return _dependency


def require_org_role_or_api_key(
    min_role: OrgRole,
    required_scope: str | tuple[str, ...],
) -> Callable[..., Awaitable[AuthContext]]:
    """Authenticate either a human org member (>= min_role) or a tenant-scoped X-API-Key.

    Security guarantees (INV-02, STRIDE §5.1):
    - Sets transaction-local PostgreSQL GUC (`SET LOCAL app.current_org_id`) BEFORE key lookup.
    - Verifies salted SHA-256 hash via `hmac.compare_digest` and rejects revoked keys with 401.
    - Enforces least-privilege scope membership (403 on missing scope).
    - Persists `last_used_at` + immutable `api_key.used` audit log (prefix only, zero raw key)
      and re-establishes GUC RLS context for downstream handler queries.
    """
    allowed_roles = _MIN_ROLE_MAP[min_role]
    accepted_scopes: tuple[str, ...] = (
        (required_scope,) if isinstance(required_scope, str) else required_scope
    )

    async def _dependency(
        request: Request,
        org_id: UUID,
        session: Annotated[AsyncSession, Depends(get_db)],
        settings: Annotated[Settings, Depends(get_app_settings)],
        jwks_client: Annotated[JWKSClientProtocol | None, Depends(get_jwks_client)],
    ) -> AuthContext:
        raw_api_key = _extract_api_key_credential(request)
        if raw_api_key is None:
            return await _resolve_human_auth_context(
                request=request,
                org_id=org_id,
                allowed_roles=allowed_roles,
                session=session,
                settings=settings,
                jwks_client=jwks_client,
            )

        candidate = raw_api_key.strip()
        if not candidate or len(candidate) > _MAX_API_KEY_LENGTH:
            raise AuthenticationError("Invalid or revoked API key.")

        await set_tenant_rls_context(session, org_id)
        presented_hash = hash_api_key(candidate, salt=settings.ip_hash_salt)
        key_record = await api_key_repo.get_by_hash(
            session,
            org_id,
            key_hash=presented_hash,
        )
        if (
            key_record is None
            or not hmac.compare_digest(key_record.key_hash, presented_hash)
            or key_record.revoked_at is not None
        ):
            raise AuthenticationError("Invalid or revoked API key.")

        key_scopes = frozenset(str(s) for s in key_record.scopes)
        matched_scope = next((scope for scope in accepted_scopes if scope in key_scopes), None)
        if matched_scope is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API key missing required scope: {accepted_scopes[0]}",
            )

        now_utc = datetime.now(UTC)
        await api_key_repo.touch_last_used(
            session,
            org_id,
            key_record.id,
            used_at=now_utc,
        )
        route = request.scope.get("route")
        path_template = getattr(route, "path", request.url.path)
        await audit_repo.create_audit_log(
            session,
            org_id,
            actor_user_id=None,
            action="api_key.used",
            resource_type="api_key",
            resource_id=key_record.id,
            metadata={
                "key_prefix": key_record.key_prefix,
                "scope": matched_scope,
                "method": request.method,
                "path_template": str(path_template),
            },
            ip_address=_extract_client_ip(request),
        )
        await session.commit()
        # Re-establish transaction-local GUC RLS context for downstream handler queries.
        await set_tenant_rls_context(session, org_id)

        return AuthContext(
            user_id=None,
            organization_id=org_id,
            role=None,
            auth_method="api_key",
            api_key_id=key_record.id,
            api_key_scopes=key_scopes,
        )

    return _dependency
