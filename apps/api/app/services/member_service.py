"""Team Members & RBAC management service enforcing seat caps & last-owner invariants."""

from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import audit_repo, member_repo, org_repo
from app.db.session import get_db
from app.schemas.member import (
    OrgMemberCreateRequest,
    OrgMemberItem,
    OrgMemberListResponse,
    OrgMemberUpdateRequest,
)
from app.services.billing import PLAN_CATALOG, normalize_plan_tier
from app.services.exceptions import (
    ConflictError,
    ForbiddenError,
    MemberNotFoundError,
    OrganizationNotFoundError,
)


class MemberService:
    """Enforces seat entitlements, anti-privilege-escalation, and last-owner protection."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_members(self, auth: AuthContext) -> OrgMemberListResponse:
        """List organization members along with current seat utilization and plan cap."""
        org = await org_repo.get_org_settings(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        members = await member_repo.list_org_members(self._session, auth.organization_id)
        tier = normalize_plan_tier(org.plan_tier)
        max_seats = PLAN_CATALOG[tier].max_seats

        return OrgMemberListResponse(
            items=[OrgMemberItem.model_validate(item) for item in members],
            seats_used=len(members),
            max_seats=max_seats,
            plan_tier=tier,
        )

    async def add_member(
        self,
        auth: AuthContext,
        payload: OrgMemberCreateRequest,
        *,
        ip_address: str | None = None,
    ) -> OrgMemberItem:
        """Add a member after verifying privilege boundaries, uniqueness, and plan seat cap."""
        org = await org_repo.get_organization_for_update(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        if payload.role == "owner" and auth.role != "owner":
            raise ForbiddenError("Only an organization owner may add another owner.")

        existing = await member_repo.get_org_member_by_user(
            self._session,
            auth.organization_id,
            payload.user_id,
        )
        if existing is not None:
            raise ConflictError("User is already a member of this organization.")

        tier = normalize_plan_tier(org.plan_tier)
        max_seats = PLAN_CATALOG[tier].max_seats
        current_seats = await member_repo.count_org_members(self._session, auth.organization_id)
        if current_seats >= max_seats:
            raise ConflictError(
                f"Organization seat limit reached for current plan tier "
                f"({current_seats}/{max_seats} seats used on '{tier}' plan).",
            )

        member = await member_repo.create_org_member(
            self._session,
            auth.organization_id,
            user_id=payload.user_id,
            role=payload.role,
        )
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="member.added",
            resource_type="organization_member",
            resource_id=member.id,
            metadata={
                "target_user_id": str(payload.user_id),
                "role": payload.role,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return OrgMemberItem.model_validate(member)

    async def update_member_role(
        self,
        auth: AuthContext,
        member_id: UUID,
        payload: OrgMemberUpdateRequest,
        *,
        ip_address: str | None = None,
    ) -> OrgMemberItem:
        """Update a member's RBAC role while preventing escalation and last-owner lockout."""
        org = await org_repo.get_organization_for_update(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        target = await member_repo.get_org_member(self._session, auth.organization_id, member_id)
        if target is None:
            raise MemberNotFoundError(f"Organization member '{member_id}' not found.")

        if auth.role != "owner" and (target.role == "owner" or payload.role == "owner"):
            raise ForbiddenError("Only an organization owner may assign or modify owner roles.")

        if target.role == "owner" and payload.role != "owner":
            owner_count = await member_repo.count_org_owners(self._session, auth.organization_id)
            if owner_count <= 1:
                raise ConflictError("Cannot demote the last remaining organization owner.")

        previous_role = target.role
        updated = await member_repo.update_org_member_role(
            self._session,
            auth.organization_id,
            member_id,
            role=payload.role,
        )
        if updated is None:
            raise MemberNotFoundError(f"Organization member '{member_id}' not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="member.role_updated",
            resource_type="organization_member",
            resource_id=updated.id,
            metadata={
                "target_user_id": str(updated.user_id),
                "previous_role": previous_role,
                "new_role": payload.role,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return OrgMemberItem.model_validate(updated)

    async def remove_member(
        self,
        auth: AuthContext,
        member_id: UUID,
        *,
        ip_address: str | None = None,
    ) -> None:
        """Remove a member while blocking admin-on-owner removal and last-owner lockout."""
        org = await org_repo.get_organization_for_update(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        target = await member_repo.get_org_member(self._session, auth.organization_id, member_id)
        if target is None:
            raise MemberNotFoundError(f"Organization member '{member_id}' not found.")

        if auth.role != "owner" and target.role == "owner":
            raise ForbiddenError("Only an organization owner may remove another owner.")

        if target.role == "owner":
            owner_count = await member_repo.count_org_owners(self._session, auth.organization_id)
            if owner_count <= 1:
                raise ConflictError("Cannot remove the last remaining organization owner.")

        target_user_id = target.user_id
        target_role = target.role
        deleted = await member_repo.delete_org_member(
            self._session,
            auth.organization_id,
            member_id,
        )
        if not deleted:
            raise MemberNotFoundError(f"Organization member '{member_id}' not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="member.removed",
            resource_type="organization_member",
            resource_id=member_id,
            metadata={
                "target_user_id": str(target_user_id),
                "role": target_role,
            },
            ip_address=ip_address,
        )
        await self._session.commit()


def get_member_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> MemberService:
    """FastAPI dependency assembling MemberService (keeps api/v1 free of SQLAlchemy)."""
    return MemberService(session=session)
