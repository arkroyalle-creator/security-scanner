"""Thin HTTP v1 controller for Team Members & RBAC Management (zero SQLAlchemy)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.auth import AuthContext, require_org_role
from app.schemas.member import (
    OrgMemberCreateRequest,
    OrgMemberItem,
    OrgMemberListResponse,
    OrgMemberUpdateRequest,
)
from app.services.member_service import MemberService, get_member_service

router = APIRouter(prefix="/orgs/{org_id}/members", tags=["members"])

_ALL_ROLES = ("owner", "admin", "member", "viewer")
_ADMIN_ROLES = ("owner", "admin")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.get(
    "",
    response_model=OrgMemberListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_members(
    auth: Annotated[AuthContext, Depends(require_org_role(_ALL_ROLES))],
    service: Annotated[MemberService, Depends(get_member_service)],
) -> OrgMemberListResponse:
    """List organization team members and plan seat usage (human-only)."""
    return await service.list_members(auth)


@router.post(
    "",
    response_model=OrgMemberItem,
    status_code=status.HTTP_201_CREATED,
)
async def add_member(
    payload: OrgMemberCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[MemberService, Depends(get_member_service)],
) -> OrgMemberItem:
    """Add a user to the organization enforcing plan seat caps and RBAC hierarchy."""
    return await service.add_member(
        auth,
        payload,
        ip_address=_extract_client_ip(request),
    )


@router.patch(
    "/{member_id}",
    response_model=OrgMemberItem,
    status_code=status.HTTP_200_OK,
)
async def update_member_role(
    member_id: UUID,
    payload: OrgMemberUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[MemberService, Depends(get_member_service)],
) -> OrgMemberItem:
    """Update an organization member's role with escalation and last-owner protection."""
    return await service.update_member_role(
        auth,
        member_id,
        payload,
        ip_address=_extract_client_ip(request),
    )


@router.delete(
    "/{member_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def remove_member(
    member_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[MemberService, Depends(get_member_service)],
) -> Response:
    """Remove a member from the organization while guarding against last-owner lockout."""
    await service.remove_member(
        auth,
        member_id,
        ip_address=_extract_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
