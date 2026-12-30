"""Tenant-scoped Organization Settings service with append-only audit logging."""

from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import audit_repo, org_repo
from app.db.session import get_db
from app.models.organization import Organization
from app.schemas.org import ReportLanguage
from app.services.exceptions import OrganizationNotFoundError


class OrgSettingsService:
    """Reads and updates organization settings with append-only audit trail."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_settings(self, auth: AuthContext) -> Organization:
        """Return organization settings scoped to auth.organization_id."""
        org = await org_repo.get_org_settings(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")
        return org

    async def update_report_language(
        self,
        auth: AuthContext,
        *,
        report_language: ReportLanguage,
        ip_address: str | None,
    ) -> Organization:
        """Update report_language and write an append-only org.settings_updated audit record."""
        existing = await org_repo.get_org_settings(self._session, auth.organization_id)
        if existing is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")
        previous_language = existing.report_language

        updated = await org_repo.update_org_report_language(
            self._session,
            auth.organization_id,
            report_language,
        )
        if updated is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="org.settings_updated",
            resource_type="organization",
            resource_id=auth.organization_id,
            metadata={
                "field": "report_language",
                "previous_report_language": previous_language,
                "report_language": report_language,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return updated


def get_org_settings_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> OrgSettingsService:
    """FastAPI dependency assembling OrgSettingsService (keeps api/v1 free of SQLAlchemy)."""
    return OrgSettingsService(session=session)
