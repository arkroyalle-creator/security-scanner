"""Authentication context and organization RBAC dependencies (fail-closed)."""

from collections.abc import Awaitable, Callable
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_app_settings
from app.db.repositories import org_repo
from app.db.session import get_db

OrgRole = Literal["owner", "admin", "member", "viewer"]


class AuthContext(BaseModel):
    """Verified actor identity and tenant-scoped RBAC role."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID
    organization_id: UUID
    role: OrgRole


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


def get_current_user_id(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> UUID:
    """Resolve authenticated user UUID.

    Temporary dev-only adapter until Supabase JWKS JWT verification is wired.
    Strictly fails closed outside ENV=development unless overridden via DI in tests.
    """
    if settings.env != "development":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    raw_user_id = request.headers.get("X-User-ID")
    if not raw_user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-User-ID header.",
        )

    try:
        return UUID(raw_user_id.strip())
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-User-ID header; expected a valid UUID.",
        ) from exc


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

        return AuthContext(
            user_id=user_id,
            organization_id=org_id,
            role=role,
        )

    return _dependency
