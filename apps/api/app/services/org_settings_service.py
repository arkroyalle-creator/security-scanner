"""Tenant-scoped Organization Settings & White-Label Branding service (INV-09 / Agency)."""

import base64
import binascii
import re
from typing import Annotated, Any

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import audit_repo, org_repo
from app.db.session import get_db
from app.models.organization import Organization
from app.schemas.org import OrgSettingsUpdateRequest, ReportLanguage
from app.services.exceptions import (
    ForbiddenError,
    OrganizationNotFoundError,
    ValidationRuleError,
)

MAX_BRAND_DISPLAY_NAME_LEN = 80
MAX_BRAND_LOGO_BYTES = 131_072
_MAX_BRAND_LOGO_B64_CHARS = 180_000

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_CONTROL_AND_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\u061c\u200e\u200f]")
_PNG_PREFIX = "data:image/png;base64,"
_JPEG_PREFIX = "data:image/jpeg;base64,"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"

_BRANDING_FIELDS = frozenset({
    "brand_display_name",
    "brand_primary_color",
    "brand_logo_data_uri",
})


def validate_brand_display_name(raw: str | None) -> str | None:
    """Validate and sanitize white-label brand_display_name (1..80 chars, no control/BiDi)."""
    if raw is None:
        return None
    cleaned = _CONTROL_AND_BIDI_RE.sub("", raw).strip()
    if not cleaned:
        raise ValidationRuleError("brand_display_name must contain 1 to 80 non-control characters.")
    if len(cleaned) > MAX_BRAND_DISPLAY_NAME_LEN:
        raise ValidationRuleError(
            f"brand_display_name must not exceed {MAX_BRAND_DISPLAY_NAME_LEN} characters."
        )
    return cleaned


def validate_brand_primary_color(raw: str | None) -> str | None:
    """Validate strict #RRGGBB hex color (rejects CSS injection payloads)."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not _HEX_COLOR_RE.fullmatch(cleaned):
        raise ValidationRuleError(
            "brand_primary_color must strictly match #RRGGBB hexadecimal format."
        )
    return cleaned.lower()


def validate_brand_logo_data_uri(raw: str | None) -> str | None:
    """Zero-trust validation of inline PNG/JPEG base64 data URIs (<= 128 KiB, magic verified)."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if cleaned.startswith(_PNG_PREFIX):
        prefix = _PNG_PREFIX
        expected_magic = _PNG_MAGIC
    elif cleaned.startswith(_JPEG_PREFIX):
        prefix = _JPEG_PREFIX
        expected_magic = _JPEG_MAGIC
    else:
        raise ValidationRuleError(
            "brand_logo_data_uri must start with 'data:image/png;base64,' "
            "or 'data:image/jpeg;base64,' (external URLs and SVG are forbidden)."
        )

    b64_part = cleaned[len(prefix) :]
    if not b64_part or len(b64_part) > _MAX_BRAND_LOGO_B64_CHARS:
        raise ValidationRuleError(
            "brand_logo_data_uri payload is empty or exceeds the 128 KiB size limit."
        )

    try:
        decoded = base64.b64decode(b64_part, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValidationRuleError("brand_logo_data_uri contains invalid base64 data.") from exc

    if len(decoded) == 0 or len(decoded) > MAX_BRAND_LOGO_BYTES:
        raise ValidationRuleError(
            f"brand_logo_data_uri decoded image must be between 1 byte and "
            f"{MAX_BRAND_LOGO_BYTES} bytes (128 KiB)."
        )

    if not decoded.startswith(expected_magic):
        raise ValidationRuleError(
            "brand_logo_data_uri binary header does not match declared PNG or JPEG magic bytes."
        )

    canonical_b64 = base64.b64encode(decoded).decode("ascii")
    return f"{prefix}{canonical_b64}"


class OrgSettingsService:
    """Reads and updates organization settings & white-label branding with audit logging."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_settings(self, auth: AuthContext) -> Organization:
        """Return organization settings scoped to auth.organization_id."""
        org = await org_repo.get_org_settings(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")
        return org

    async def update_settings(
        self,
        auth: AuthContext,
        *,
        payload: OrgSettingsUpdateRequest,
        ip_address: str | None,
    ) -> Organization:
        """Update report_language and/or Agency white-label branding with audit logging."""
        fields_set = payload.model_fields_set
        if not fields_set:
            raise ValidationRuleError("At least one organization setting field must be provided.")

        existing = await org_repo.get_org_settings(self._session, auth.organization_id)
        if existing is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        updates: dict[str, Any] = {}
        language_changed = False
        previous_language = existing.report_language

        if "report_language" in fields_set:
            if payload.report_language is None:
                raise ValidationRuleError("report_language must not be null.")
            updates["report_language"] = payload.report_language
            language_changed = True

        branding_touched = bool(fields_set & _BRANDING_FIELDS)
        if branding_touched:
            setting_non_null_branding = any(
                getattr(payload, field_name) is not None
                for field_name in (fields_set & _BRANDING_FIELDS)
            )
            if setting_non_null_branding and existing.plan_tier != "agency":
                raise ForbiddenError("White-label branding requires the Agency plan.")

            if "brand_display_name" in fields_set:
                updates["brand_display_name"] = validate_brand_display_name(
                    payload.brand_display_name
                )
            if "brand_primary_color" in fields_set:
                updates["brand_primary_color"] = validate_brand_primary_color(
                    payload.brand_primary_color
                )
            if "brand_logo_data_uri" in fields_set:
                updates["brand_logo_data_uri"] = validate_brand_logo_data_uri(
                    payload.brand_logo_data_uri
                )

        updated = await org_repo.update_org_settings(
            self._session,
            auth.organization_id,
            values=updates,
        )
        if updated is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        if language_changed:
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
                    "report_language": updated.report_language,
                },
                ip_address=ip_address,
            )

        if branding_touched:
            # NEVER persist raw base64 logo bytes in audit_logs.
            await audit_repo.create_audit_log(
                self._session,
                auth.organization_id,
                actor_user_id=auth.user_id,
                action="org.branding_updated",
                resource_type="organization",
                resource_id=auth.organization_id,
                metadata={
                    "brand_display_name": updated.brand_display_name,
                    "brand_primary_color": updated.brand_primary_color,
                    "has_logo": updated.brand_logo_data_uri is not None,
                },
                ip_address=ip_address,
            )

        await self._session.commit()
        return updated

    async def update_report_language(
        self,
        auth: AuthContext,
        *,
        report_language: ReportLanguage,
        ip_address: str | None,
    ) -> Organization:
        """Backward-compatible wrapper for updating only report_language."""
        return await self.update_settings(
            auth,
            payload=OrgSettingsUpdateRequest(report_language=report_language),
            ip_address=ip_address,
        )


def get_org_settings_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> OrgSettingsService:
    """FastAPI dependency assembling OrgSettingsService (keeps api/v1 free of SQLAlchemy)."""
    return OrgSettingsService(session=session)
