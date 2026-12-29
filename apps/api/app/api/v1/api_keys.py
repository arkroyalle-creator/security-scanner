"""Thin HTTP v1 controllers for Scoped API Keys (zero SQLAlchemy)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.api_key import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyListResponse,
    ApiKeyMetadataResponse,
)
from app.services.api_key_service import ApiKeyService, get_api_key_service

router = APIRouter(prefix="/orgs/{org_id}/api-keys", tags=["api-keys"])

_ADMIN_ROLES = ("owner", "admin")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.post(
    "",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[ApiKeyService, Depends(get_api_key_service)],
) -> ApiKeyCreateResponse:
    """Create a scoped API key and return plaintext_key exactly once."""
    api_key, plaintext = await service.create_api_key(
        auth,
        name=payload.name,
        scopes=list(payload.scopes),
        ip_address=_extract_client_ip(request),
    )
    return ApiKeyCreateResponse(
        id=api_key.id,
        organization_id=api_key.organization_id,
        name=api_key.name,
        key_prefix=api_key.key_prefix,
        scopes=list(api_key.scopes),
        last_used_at=api_key.last_used_at,
        revoked_at=api_key.revoked_at,
        created_at=api_key.created_at,
        plaintext_key=plaintext,
    )


@router.get(
    "",
    response_model=ApiKeyListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_api_keys(
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[ApiKeyService, Depends(get_api_key_service)],
) -> ApiKeyListResponse:
    """List tenant API keys (hashes and plaintext secrets are never returned)."""
    keys = await service.list_api_keys(auth)
    return ApiKeyListResponse(
        items=[ApiKeyMetadataResponse.model_validate(item) for item in keys],
    )


@router.delete(
    "/{key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_api_key(
    key_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[ApiKeyService, Depends(get_api_key_service)],
) -> Response:
    """Revoke a tenant-scoped API key and log api_key.revoked."""
    await service.revoke_api_key(
        auth,
        key_id=key_id,
        ip_address=_extract_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
