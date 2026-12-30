"""Formula-safe CSV & JSON bulk findings export service (CWE-1236, INV-02)."""

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import audit_repo, domain_repo, finding_repo
from app.db.session import get_db
from app.models.finding import Finding
from app.services.exceptions import DomainNotFoundError

ExportFormat = Literal["csv", "json"]

MAX_EXPORT_ROWS = 2000

EXPORT_COLUMNS: tuple[str, ...] = (
    "id",
    "rule_id",
    "plugin_name",
    "severity",
    "status",
    "title",
    "affected_url",
    "cwe_id",
    "cve_ids",
    "ai_summary",
    "ai_business_risk",
    "ai_triage_source",
    "first_seen_at",
    "updated_at",
)

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9.-]")


@dataclass(frozen=True)
class ExportResult:
    """Serialized findings export payload with HTTP headers metadata."""

    content: bytes
    media_type: str
    filename: str
    row_count: int


def sanitize_csv_cell(value: str | None) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) and strip NUL bytes.

    Prefixes any value (or whitespace-trimmed value) starting with ``=``, ``+``, ``-``,
    ``@``, ``\\t``, or ``\\r`` with a leading single quote ``'`` so Excel, LibreOffice,
    and Google Sheets treat the cell strictly as literal text.
    """
    if value is None:
        return ""
    cleaned = value.replace("\x00", "")
    if not cleaned:
        return ""
    stripped_leading = cleaned.lstrip()
    if cleaned[0] in _FORMULA_PREFIXES or (
        stripped_leading and stripped_leading[0] in _FORMULA_PREFIXES
    ):
        return "'" + cleaned
    return cleaned


def _extract_rule_id(finding: Finding) -> str:
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    raw_rule_id = evidence.get("rule_id")
    if isinstance(raw_rule_id, str) and raw_rule_id.strip():
        return raw_rule_id.strip()

    raw_check_id = evidence.get("check_id")
    if isinstance(raw_check_id, str) and raw_check_id.strip():
        clean_check = raw_check_id.strip()
        if "/" in clean_check:
            return clean_check
        return f"{finding.plugin_id}/{clean_check}"

    slug = _SLUG_NON_ALNUM_RE.sub("_", finding.title.lower()).strip("_")[:64] or "finding"
    return f"{finding.plugin_id}/{slug}"


def _extract_affected_url(finding: Finding, *, default_url: str) -> str:
    if finding.normalized_target and finding.normalized_target.strip():
        return finding.normalized_target.strip()
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    for key in ("location", "url", "target"):
        val = evidence.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return default_url


def _extract_cve_ids(finding: Finding) -> list[str]:
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    raw_cves = evidence.get("cve_ids")
    if not isinstance(raw_cves, list):
        return []
    return [str(item).strip() for item in raw_cves if isinstance(item, str) and item.strip()]


def _extract_ai_fields(finding: Finding) -> tuple[str | None, str | None, str | None]:
    triage = finding.ai_triage if isinstance(finding.ai_triage, dict) else {}
    raw_summary = triage.get("executive_summary")
    ai_summary = (
        raw_summary.strip()
        if isinstance(raw_summary, str) and raw_summary.strip()
        else (
            finding.remediation_summary.strip()
            if finding.remediation_summary and finding.remediation_summary.strip()
            else None
        )
    )
    raw_risk = triage.get("business_risk")
    ai_business_risk = (
        raw_risk.strip() if isinstance(raw_risk, str) and raw_risk.strip() else None
    )
    raw_source = triage.get("triage_source")
    ai_triage_source = (
        raw_source.strip() if isinstance(raw_source, str) and raw_source.strip() else None
    )
    return (ai_summary, ai_business_risk, ai_triage_source)


def _serialize_finding_record(
    finding: Finding,
    *,
    default_url: str,
) -> dict[str, Any]:
    ai_summary, ai_business_risk, ai_triage_source = _extract_ai_fields(finding)
    return {
        "id": str(finding.id),
        "rule_id": _extract_rule_id(finding),
        "plugin_name": finding.plugin_id,
        "severity": finding.severity,
        "status": finding.status,
        "title": finding.title,
        "affected_url": _extract_affected_url(finding, default_url=default_url),
        "cwe_id": finding.cwe_id,
        "cve_ids": _extract_cve_ids(finding),
        "ai_summary": ai_summary,
        "ai_business_risk": ai_business_risk,
        "ai_triage_source": ai_triage_source,
        "first_seen_at": finding.first_seen_at.isoformat(),
        "updated_at": finding.last_seen_at.isoformat(),
    }


def _render_csv(records: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=EXPORT_COLUMNS,
        lineterminator="\n",
    )
    writer.writeheader()
    for rec in records:
        cve_list: list[str] = rec["cve_ids"]
        row: dict[str, str] = {
            "id": sanitize_csv_cell(rec["id"]),
            "rule_id": sanitize_csv_cell(rec["rule_id"]),
            "plugin_name": sanitize_csv_cell(rec["plugin_name"]),
            "severity": sanitize_csv_cell(rec["severity"]),
            "status": sanitize_csv_cell(rec["status"]),
            "title": sanitize_csv_cell(rec["title"]),
            "affected_url": sanitize_csv_cell(rec["affected_url"]),
            "cwe_id": sanitize_csv_cell(rec["cwe_id"]),
            "cve_ids": sanitize_csv_cell(";".join(cve_list)),
            "ai_summary": sanitize_csv_cell(rec["ai_summary"]),
            "ai_business_risk": sanitize_csv_cell(rec["ai_business_risk"]),
            "ai_triage_source": sanitize_csv_cell(rec["ai_triage_source"]),
            "first_seen_at": sanitize_csv_cell(rec["first_seen_at"]),
            "updated_at": sanitize_csv_cell(rec["updated_at"]),
        }
        writer.writerow(row)
    return buf.getvalue().encode("utf-8")


class FindingExportService:
    """Tenant-scoped service exporting filtered domain findings as hardened CSV or JSON."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def export_domain_findings(
        self,
        auth: AuthContext,
        domain_id: UUID,
        *,
        export_format: ExportFormat = "csv",
        severity: str | None = None,
        status: str | None = None,
        ip_address: str | None = None,
    ) -> ExportResult:
        """Verify domain ownership, render bounded CSV/JSON export, and append audit log."""
        domain = await domain_repo.get_by_id(
            self._session,
            auth.organization_id,
            domain_id,
        )
        if domain is None:
            raise DomainNotFoundError(f"Domain '{domain_id}' not found.")

        findings = await finding_repo.list_findings_for_export(
            self._session,
            auth.organization_id,
            domain_id,
            severity=severity,
            status=status,
            limit=MAX_EXPORT_ROWS,
        )

        default_url = f"https://{domain.hostname}"
        records = [
            _serialize_finding_record(item, default_url=default_url) for item in findings
        ]

        safe_host = _SAFE_FILENAME_RE.sub("_", domain.hostname).strip("._") or "domain"
        if export_format == "csv":
            content = _render_csv(records)
            media_type = "text/csv; charset=utf-8"
            filename = f"secscan-findings-{safe_host}.csv"
        else:
            envelope: dict[str, Any] = {
                "domain_id": str(domain.id),
                "hostname": domain.hostname,
                "exported_at": datetime.now(UTC).isoformat(),
                "count": len(records),
                "items": records,
            }
            content = json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8")
            media_type = "application/json; charset=utf-8"
            filename = f"secscan-findings-{safe_host}.json"

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="findings.exported",
            resource_type="domain",
            resource_id=domain_id,
            metadata={
                "format": export_format,
                "row_count": len(records),
                "severity": severity,
                "status": status,
            },
            ip_address=ip_address,
        )
        await self._session.commit()

        return ExportResult(
            content=content,
            media_type=media_type,
            filename=filename,
            row_count=len(records),
        )


def get_finding_export_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> FindingExportService:
    """FastAPI dependency assembling FindingExportService (keeps api/v1 free of SQLAlchemy)."""
    return FindingExportService(session=session)
