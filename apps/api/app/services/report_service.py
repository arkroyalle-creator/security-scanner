"""Tenant-scoped PDF report metadata lookup and integrity-verified file retrieval service."""

import asyncio
import hashlib
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.config import Settings, get_app_settings
from app.db.repositories import report_repo, scan_repo
from app.db.session import get_db
from app.models.scan_report import ScanReport
from app.services.exceptions import (
    ReportIntegrityError,
    ReportNotFoundError,
    ScanNotFoundError,
)


class ReportService:
    """Coordinates tenant-scoped scan report metadata lookup and safe PDF retrieval."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings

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

    def _read_verified_pdf_sync(self, report: ScanReport) -> bytes:
        base_dir = Path(self._settings.reports_dir).resolve()
        candidate = (base_dir / report.storage_key).resolve()
        if not candidate.is_relative_to(base_dir):
            raise ReportNotFoundError("Stored report path is invalid.")

        if not candidate.is_file():
            raise ReportNotFoundError(
                f"PDF report file for scan job '{report.scan_job_id}' could not be located.",
            )

        pdf_bytes = candidate.read_bytes()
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
        """Safely read PDF bytes from REPORTS_DIR with path-traversal and SHA-256 checks."""
        report = await self.get_scan_report_metadata(auth, scan_job_id)
        pdf_bytes = await asyncio.to_thread(self._read_verified_pdf_sync, report)
        return (report, pdf_bytes)


def get_report_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ReportService:
    """FastAPI dependency assembling ReportService (keeps api/v1 free of SQLAlchemy)."""
    return ReportService(session=session, settings=settings)
