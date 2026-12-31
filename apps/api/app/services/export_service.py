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
from app.core.guardrails.redactor import redact_dict, redact_text
from app.db.repositories import audit_repo, domain_repo, finding_repo, scan_repo
from app.db.session import get_db
from app.models.finding import Finding
from app.models.scan_job import ScanJob
from app.services.exceptions import (
    DomainNotFoundError,
    FindingNotFoundError,
    ScanNotFoundError,
)
from app.services.import_service import compute_security_grade
from app.services.sarif_service import build_sarif_report

ExportFormat = Literal["csv", "json"]
ScanExportFormat = Literal["csv", "json", "sarif", "markdown"]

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
_BIDI_STRIP_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)


def _sanitize_markdown_inline(value: str | None, *, max_length: int = 400) -> str:
    """Sanitize inline Markdown text against HTML/script injection, BiDi spoofing, and secrets."""
    if not value:
        return ""
    cleaned = _BIDI_STRIP_RE.sub("", value)
    cleaned = redact_text(cleaned, max_length=max_length)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    cleaned = cleaned.replace("|", "\\|")
    return cleaned.strip()


def _sanitize_markdown_paragraph(value: str | None, *, max_length: int = 1200) -> str:
    """Sanitize multi-line Markdown prose against HTML tags and secret leakage (INV-06)."""
    if not value:
        return ""
    cleaned = _BIDI_STRIP_RE.sub("", value)
    cleaned = redact_text(cleaned, max_length=max_length)
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    return cleaned.strip()


def _sanitize_code_block_json(payload: dict[str, Any]) -> str:
    """Render INV-06-redacted JSON safely for inclusion inside a fenced ```json block."""
    redacted = redact_dict(payload, max_length=1200)
    rendered = json.dumps(redacted, indent=2, ensure_ascii=False, default=str)
    # Prevent fence breakout if any nested string ever contained triple backticks.
    return rendered.replace("```", "` ` `")


def _extract_remediation_steps(finding: Finding) -> list[str]:
    triage = finding.ai_triage if isinstance(finding.ai_triage, dict) else {}
    raw_steps = triage.get("remediation_steps")
    if isinstance(raw_steps, list):
        steps = [
            _sanitize_markdown_inline(str(step), max_length=400)
            for step in raw_steps[:8]
            if isinstance(step, str) and step.strip()
        ]
        if steps:
            return steps
    if finding.remediation_summary and finding.remediation_summary.strip():
        return [_sanitize_markdown_inline(finding.remediation_summary, max_length=600)]
    return ["Review the captured technical evidence and apply vendor hardening guidance."]


def _extract_references(finding: Finding) -> list[str]:
    refs: list[str] = []
    if finding.cwe_id and finding.cwe_id.strip():
        cwe_num = finding.cwe_id.strip().upper().replace("CWE-", "")
        if cwe_num.isdigit():
            refs.append(f"https://cwe.mitre.org/data/definitions/{cwe_num}.html")
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    raw_refs = evidence.get("references")
    if isinstance(raw_refs, list):
        for ref in raw_refs[:8]:
            if isinstance(ref, str) and ref.strip():
                refs.append(_sanitize_markdown_inline(ref.strip(), max_length=300))
    return refs


def render_scan_markdown_report(
    *,
    scan: ScanJob,
    hostname: str,
    findings: list[Finding],
) -> str:
    """Render an executive + technical Markdown report for a completed/imported scan."""
    default_url = f"https://{hostname}"
    scan_ts = (scan.completed_at or scan.created_at).astimezone(UTC)
    scan_date = scan_ts.strftime("%Y-%m-%d %H:%M UTC")
    score_val = scan.score if scan.score is not None else 100
    grade = compute_security_grade(score_val)
    source_label = _sanitize_markdown_inline(scan.source or "scanner", max_length=48)
    engagement_label = (
        _sanitize_markdown_inline(scan.engagement_ref, max_length=160)
        if scan.engagement_ref
        else "N/A"
    )

    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        sev = item.severity.lower()
        if sev in counts:
            counts[sev] += 1

    lines: list[str] = [
        f"# Security Assessment Report — `{_sanitize_markdown_inline(hostname, max_length=253)}`",
        "",
        "## Executive Summary",
        "",
        f"- **Domain**: `{_sanitize_markdown_inline(hostname, max_length=253)}`",
        f"- **Scan ID**: `{scan.id}`",
        f"- **Scan Date**: {scan_date}",
        f"- **Source**: `{source_label}`",
        f"- **Engagement Reference**: {engagement_label}",
        f"- **Security Posture Score**: **{score_val}/100 (Grade {grade})**",
        f"- **Total Findings**: {len(findings)}",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| Critical | {counts['critical']} |",
        f"| High | {counts['high']} |",
        f"| Medium | {counts['medium']} |",
        f"| Low | {counts['low']} |",
        f"| Info | {counts['info']} |",
        "",
        "## Findings",
        "",
    ]

    if not findings:
        lines.append("No security findings were recorded for this scan.")
        lines.append("")
        return "\n".join(lines)

    for idx, finding in enumerate(findings, start=1):
        ai_summary, ai_business_risk, _source = _extract_ai_fields(finding)
        affected_url = _sanitize_markdown_inline(
            _extract_affected_url(finding, default_url=default_url),
            max_length=500,
        )
        title = _sanitize_markdown_inline(finding.title, max_length=220)
        cwe = _sanitize_markdown_inline(finding.cwe_id or "N/A", max_length=32)
        impact_text = _sanitize_markdown_paragraph(
            ai_business_risk
            or ai_summary
            or (
                f"Unremediated {finding.severity.upper()} exposure affecting {affected_url} "
                "increases external attack surface."
            ),
        )
        steps = _extract_remediation_steps(finding)
        evidence_json = _sanitize_code_block_json(
            finding.evidence if isinstance(finding.evidence, dict) else {},
        )

        plugin_label = _sanitize_markdown_inline(finding.plugin_id, max_length=64)
        lines.extend(
            [
                f"### {idx}. {title}",
                "",
                f"- **Severity**: `{finding.severity.upper()}`",
                f"- **Status**: `{finding.status}`",
                f"- **CWE**: `{cwe}`",
                f"- **Asset / URL**: `{affected_url}`",
                f"- **Plugin / Source**: `{plugin_label}`",
                "",
                "#### Business Impact",
                "",
                impact_text,
                "",
                "#### Technical Evidence (INV-06 Redacted)",
                "",
                "```json",
                evidence_json,
                "```",
                "",
                "#### Recommended Remediation",
                "",
            ]
        )
        for step_num, step in enumerate(steps, start=1):
            lines.append(f"{step_num}. {step}")
        lines.append("")

    return "\n".join(lines)


def render_finding_bounty_markdown(
    *,
    finding: Finding,
    hostname: str,
) -> str:
    """Render a HackerOne / Bugcrowd / Client Pentest single-finding Markdown report."""
    default_url = f"https://{hostname}"
    ai_summary, ai_business_risk, _source = _extract_ai_fields(finding)
    title = _sanitize_markdown_inline(finding.title, max_length=220)
    affected_url = _sanitize_markdown_inline(
        _extract_affected_url(finding, default_url=default_url),
        max_length=500,
    )
    rule_id = _sanitize_markdown_inline(_extract_rule_id(finding), max_length=120)
    cwe = _sanitize_markdown_inline(finding.cwe_id or "Not Classified", max_length=48)
    owasp = _sanitize_markdown_inline(finding.owasp_category or "Not Classified", max_length=64)
    cvss = f"{finding.cvss_score}" if finding.cvss_score is not None else "N/A"
    cves = _extract_cve_ids(finding)

    summary_text = _sanitize_markdown_paragraph(
        ai_summary
        or f"Security check `{rule_id}` detected **{title}** on `{affected_url}`.",
    )
    impact_text = _sanitize_markdown_paragraph(
        ai_business_risk
        or (
            f"This {finding.severity.upper()}-severity issue on {affected_url} weakens "
            "application security posture and may expose users or infrastructure to attack."
        ),
    )
    evidence_json = _sanitize_code_block_json(
        finding.evidence if isinstance(finding.evidence, dict) else {},
    )
    steps = _extract_remediation_steps(finding)
    refs = _extract_references(finding)

    lines: list[str] = [
        f"# {title}",
        "",
        "## Summary",
        "",
        summary_text,
        "",
        "## Affected Asset",
        "",
        f"- **Target Host**: `{_sanitize_markdown_inline(hostname, max_length=253)}`",
        f"- **Affected Endpoint / URL**: `{affected_url}`",
        f"- **Rule / Check ID**: `{rule_id}`",
        f"- **Finding ID**: `{finding.id}`",
        "",
        "## Severity & Classification",
        "",
        f"- **Severity**: `{finding.severity.upper()}`",
        f"- **CVSS Score**: `{cvss}`",
        f"- **CWE**: `{cwe}`",
        f"- **OWASP Category**: `{owasp}`",
        f"- **CVE IDs**: `{', '.join(cves) if cves else 'None'}`",
        f"- **Current Status**: `{finding.status}`",
        "",
        "## Technical Evidence",
        "",
        "```json",
        evidence_json,
        "```",
        "",
        "## Impact",
        "",
        impact_text,
        "",
        "## Recommended Remediation",
        "",
    ]
    for idx, step in enumerate(steps, start=1):
        lines.append(f"{idx}. {step}")

    triage = finding.ai_triage if isinstance(finding.ai_triage, dict) else {}
    code_fix = triage.get("code_fix_snippet")
    if isinstance(code_fix, str) and code_fix.strip():
        safe_fix = redact_text(code_fix.strip(), max_length=1500).replace("```", "` ` `")
        lines.extend(["", "```text", safe_fix, "```"])

    lines.extend(["", "## Supporting References", ""])
    if refs:
        for ref in refs:
            lines.append(f"- {ref}")
    else:
        lines.append("- OWASP Web Security Testing Guide (https://owasp.org/www-project-web-security-testing-guide/)")
    lines.append("")
    return "\n".join(lines)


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

    async def export_scan_report(
        self,
        auth: AuthContext,
        scan_id: UUID,
        *,
        export_format: ScanExportFormat = "markdown",
        ip_address: str | None = None,
    ) -> ExportResult:
        """Export a tenant-scoped scan as Markdown, SARIF 2.1.0, CSV, or JSON."""
        scan = await scan_repo.get_scan_job(
            self._session,
            auth.organization_id,
            scan_id,
        )
        if scan is None:
            raise ScanNotFoundError(f"Scan job '{scan_id}' not found.")

        domain = await domain_repo.get_by_id(
            self._session,
            auth.organization_id,
            scan.domain_id,
        )
        hostname = domain.hostname if domain is not None else "target"
        default_url = f"https://{hostname}"

        findings = await scan_repo.list_findings_for_scan(
            self._session,
            auth.organization_id,
            scan_id,
            limit=MAX_EXPORT_ROWS,
        )
        scan_short = str(scan_id)[:8]

        if export_format == "markdown":
            md_text = render_scan_markdown_report(
                scan=scan,
                hostname=hostname,
                findings=findings,
            )
            content = md_text.encode("utf-8")
            media_type = "text/markdown; charset=utf-8"
            filename = f"secscan-report-{scan_short}.md"
        elif export_format == "sarif":
            sarif_doc = build_sarif_report(findings, default_uri=default_url)
            content = json.dumps(sarif_doc, indent=2, ensure_ascii=False).encode("utf-8")
            media_type = "application/sarif+json; charset=utf-8"
            filename = f"secscan-report-{scan_short}.sarif"
        elif export_format == "csv":
            records = [
                _serialize_finding_record(item, default_url=default_url) for item in findings
            ]
            content = _render_csv(records)
            media_type = "text/csv; charset=utf-8"
            filename = f"secscan-report-{scan_short}.csv"
        else:
            records = [
                _serialize_finding_record(item, default_url=default_url) for item in findings
            ]
            envelope: dict[str, Any] = {
                "scan_id": str(scan.id),
                "domain_id": str(scan.domain_id),
                "hostname": hostname,
                "source": scan.source,
                "engagement_ref": scan.engagement_ref,
                "score": scan.score,
                "exported_at": datetime.now(UTC).isoformat(),
                "count": len(records),
                "items": records,
            }
            content = json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8")
            media_type = "application/json; charset=utf-8"
            filename = f"secscan-report-{scan_short}.json"

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="scan.exported",
            resource_type="scan_job",
            resource_id=scan_id,
            metadata={
                "format": export_format,
                "row_count": len(findings),
            },
            ip_address=ip_address,
        )
        await self._session.commit()

        return ExportResult(
            content=content,
            media_type=media_type,
            filename=filename,
            row_count=len(findings),
        )

    async def export_finding_markdown(
        self,
        auth: AuthContext,
        finding_id: UUID,
        *,
        ip_address: str | None = None,
    ) -> ExportResult:
        """Export a single tenant-scoped finding as HackerOne/Bugcrowd Markdown."""
        finding = await finding_repo.get_finding(
            self._session,
            auth.organization_id,
            finding_id,
        )
        if finding is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' not found.")

        domain = await domain_repo.get_by_id(
            self._session,
            auth.organization_id,
            finding.domain_id,
        )
        hostname = domain.hostname if domain is not None else "target"

        md_text = render_finding_bounty_markdown(finding=finding, hostname=hostname)
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="finding.exported_markdown",
            resource_type="finding",
            resource_id=finding_id,
            metadata={"format": "markdown"},
            ip_address=ip_address,
        )
        await self._session.commit()

        return ExportResult(
            content=md_text.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            filename=f"secscan-finding-{str(finding_id)[:8]}.md",
            row_count=1,
        )


def get_finding_export_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> FindingExportService:
    """FastAPI dependency assembling FindingExportService (keeps api/v1 free of SQLAlchemy)."""
    return FindingExportService(session=session)
