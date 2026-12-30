"""Tenant-scoped PDF report retrieval, storage abstraction & 15-minute signed links (§9)."""

import hashlib
from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.config import Settings, get_app_settings
from app.core.signed_urls import (
    DEFAULT_SIGNED_LINK_TTL_SECONDS,
    get_signing_secret,
    mint_report_download_token,
    verify_report_download_token,
)
from app.core.storage import ReportStorageBackend, get_report_storage
from app.db.repositories import audit_repo, org_repo, report_repo, scan_repo
from app.db.session import get_db, set_tenant_rls_context
from app.models.scan_report import ScanReport
from app.schemas.scan import SignedReportLinkResponse
from app.services.exceptions import (
    ConflictError,
    ReportIntegrityError,
    ReportNotFoundError,
    ScanNotFoundError,
)


class ReportService:
    """Coordinates tenant-scoped report storage retrieval and HMAC-signed share links."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        storage: ReportStorageBackend,
    ) -> None:
        self._session = session
        self._settings = settings
        self._storage = storage

    async def get_scan_report_metadata(
        self,
        auth: AuthContext,
        scan_job_id: UUID,
    ) -> ScanReport:
        """Verify tenant scan ownership and return PDF report metadata."""
        scan = await scan_repo.get_scan_job(self._session, auth.organization_id, scan_job_id)
        if scan is None:
            raise ScanNotFoundError(f"Scan job '{scan_job_id}' not found.")

        report = await report_repo.get_scan_report(
            self._session,
            auth.organization_id,
            scan_job_id,
            report_format="pdf",
        )
        if report is None:
            raise ReportNotFoundError(
                f"PDF report for scan job '{scan_job_id}' is not available yet.",
            )
        return report

    async def _read_verified_pdf_bytes(self, report: ScanReport) -> bytes:
        try:
            pdf_bytes = await self._storage.read_report(report.storage_key)
        except ValueError as exc:
            raise ReportNotFoundError("Stored report path is invalid.") from exc

        if pdf_bytes is None:
            raise ReportNotFoundError(
                f"PDF report file for scan job '{report.scan_job_id}' could not be located.",
            )

        actual_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
        if actual_sha256 != report.sha256_hash or not pdf_bytes.startswith(b"%PDF-"):
            raise ReportIntegrityError(
                f"Stored PDF report for scan job '{report.scan_job_id}' failed "
                "integrity verification.",
            )
        return pdf_bytes

    async def get_scan_report_pdf_bytes(
        self,
        auth: AuthContext,
        scan_job_id: UUID,
    ) -> tuple[ScanReport, bytes]:
        """Safely read PDF bytes via ReportStorageBackend with integrity verification."""
        report = await self.get_scan_report_metadata(auth, scan_job_id)
        pdf_bytes = await self._read_verified_pdf_bytes(report)
        return (report, pdf_bytes)

    async def mint_signed_report_link(
        self,
        auth: AuthContext,
        *,
        scan_job_id: UUID,
        ttl_seconds: int = DEFAULT_SIGNED_LINK_TTL_SECONDS,
        ip_address: str | None = None,
    ) -> SignedReportLinkResponse:
        """Mint a time-bounded HMAC-SHA256 report download link and write an audit log."""
        scan = await scan_repo.get_scan_job(self._session, auth.organization_id, scan_job_id)
        if scan is None:
            raise ScanNotFoundError(f"Scan job '{scan_job_id}' not found.")

        if scan.status != "completed":
            raise ConflictError(
                f"Cannot share report while scan '{scan_job_id}' is in status '{scan.status}'."
            )

        report = await report_repo.get_scan_report(
            self._session,
            auth.organization_id,
            scan_job_id,
            report_format="pdf",
        )
        if report is None:
            raise ConflictError(
                f"PDF report for scan job '{scan_job_id}' is not available yet."
            )

        token, expires_at, jti = mint_report_download_token(
            auth.organization_id,
            scan_job_id,
            ttl_seconds=ttl_seconds,
            secret=get_signing_secret(self._settings),
        )
        relative_url = f"/api/v1/public/reports/download?token={token}"
        if self._settings.public_api_base_url:
            base = self._settings.public_api_base_url.rstrip("/")
            download_url = f"{base}{relative_url}"
        else:
            download_url = relative_url

        # NEVER persist the raw signed token in audit_logs.
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="report.signed_link_created",
            resource_type="scan_report",
            resource_id=report.id,
            metadata={
                "scan_id": str(scan_job_id),
                "ttl_seconds": ttl_seconds,
                "expires_at": expires_at.isoformat(),
                "jti": jti,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return SignedReportLinkResponse(
            download_url=download_url,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
        )

    async def download_signed_report_pdf(self, *, token: str) -> tuple[UUID, bytes]:
        """Verify HMAC token, enforce GUC RLS & INV-11 org purge check, and return PDF bytes."""
        claims = verify_report_download_token(
            token,
            secret=get_signing_secret(self._settings),
        )

        # Bind transaction-local PostgreSQL RLS context for the claimed org_id.
        await set_tenant_rls_context(self._session, claims.org_id)

        # INV-11: Instant link invalidation if organization was purged or erasure requested.
        org = await org_repo.get_org_settings(self._session, claims.org_id)
        if org is None or org.purge_requested_at is not None or org.purge_state is not None:
            raise ReportNotFoundError("Requested report is no longer available.")

        report = await report_repo.get_scan_report(
            self._session,
            claims.org_id,
            claims.scan_id,
            report_format="pdf",
        )
        if report is None:
            raise ReportNotFoundError("Requested report could not be found.")

        pdf_bytes = await self._read_verified_pdf_bytes(report)
        return (claims.scan_id, pdf_bytes)


def get_report_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    storage: Annotated[ReportStorageBackend, Depends(get_report_storage)],
) -> ReportService:
    """FastAPI dependency assembling ReportService (keeps api/v1 free of SQLAlchemy)."""
    return ReportService(session=session, settings=settings, storage=storage)
