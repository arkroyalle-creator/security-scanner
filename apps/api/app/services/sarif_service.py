"""Deterministic OASIS SARIF 2.1.0 report builder and service for GitHub Code Scanning."""

import re
from collections.abc import Sequence
from typing import Annotated, Any
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import domain_repo, scan_repo
from app.db.session import get_db
from app.models.finding import Finding
from app.services.exceptions import ScanNotFoundError, ScanStateConflictError

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "SecScan AI"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://secscan.ai"

_SUPPRESSED_STATUSES: frozenset[str] = frozenset({"false_positive", "accepted_risk"})
_SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
_SEVERITY_TO_SECURITY_SCORE: dict[str, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
    "info": "0.5",
}
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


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


def _extract_rule_name(rule_id: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", rule_id) if part]
    if not parts:
        return "SecScanRule"
    return "".join(part.capitalize() for part in parts)


def _extract_target_uri(finding: Finding, *, default_uri: str) -> str:
    if finding.normalized_target and finding.normalized_target.strip():
        return finding.normalized_target.strip()
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    for key in ("location", "url", "target"):
        val = evidence.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return default_uri


def _extract_cve_ids(finding: Finding) -> list[str]:
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    raw_cves = evidence.get("cve_ids")
    if not isinstance(raw_cves, list):
        return []
    return [str(item).strip() for item in raw_cves if isinstance(item, str) and item.strip()]


def _extract_ai_summary(finding: Finding) -> str | None:
    if isinstance(finding.ai_triage, dict):
        summary = finding.ai_triage.get("executive_summary")
        if isinstance(summary, str) and summary.strip():
            return summary.strip()
    if finding.remediation_summary and finding.remediation_summary.strip():
        return finding.remediation_summary.strip()
    return None


def build_sarif_report(
    findings: Sequence[Finding],
    *,
    default_uri: str = "https://target.invalid",
    include_suppressed: bool = False,
) -> dict[str, Any]:
    """Build a deterministic OASIS SARIF 2.1.0 document from persisted Finding records."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        if not include_suppressed and finding.status in _SUPPRESSED_STATUSES:
            continue

        rule_id = _extract_rule_id(finding)
        severity = finding.severity.lower()
        sarif_level = _SEVERITY_TO_SARIF_LEVEL.get(severity, "note")
        security_severity = _SEVERITY_TO_SECURITY_SCORE.get(severity, "0.5")

        if rule_id not in rules_by_id:
            tags = ["security", "external-attack-surface", finding.plugin_id]
            if finding.cwe_id and finding.cwe_id.strip():
                tags.append(finding.cwe_id.strip())
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": _extract_rule_name(rule_id),
                "shortDescription": {"text": finding.title},
                "defaultConfiguration": {"level": sarif_level},
                "properties": {
                    "tags": tags,
                    "security-severity": security_severity,
                },
            }

        ai_summary = _extract_ai_summary(finding)
        message_text = f"{finding.title} — {ai_summary}" if ai_summary else finding.title
        target_uri = _extract_target_uri(finding, default_uri=default_uri)

        results.append(
            {
                "ruleId": rule_id,
                "level": sarif_level,
                "message": {"text": message_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprint,
                },
                "properties": {
                    "severity": severity,
                    "status": finding.status,
                    "plugin": finding.plugin_id,
                    "cve_ids": _extract_cve_ids(finding),
                    "cwe_id": finding.cwe_id,
                },
            }
        )

    sorted_rules = [rules_by_id[rid] for rid in sorted(rules_by_id.keys())]

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sorted_rules,
                    }
                },
                "results": results,
            }
        ],
    }


class SarifService:
    """Tenant-scoped SARIF 2.1.0 export service for completed scans."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def generate_scan_sarif(
        self,
        auth: AuthContext,
        scan_id: UUID,
        *,
        include_suppressed: bool = False,
    ) -> dict[str, Any]:
        """Verify scan ownership and completion, then construct SARIF 2.1.0 JSON payload."""
        job = await scan_repo.get_scan_job(self._session, auth.organization_id, scan_id)
        if job is None:
            raise ScanNotFoundError(f"Scan job '{scan_id}' not found.")
        if job.status != "completed":
            raise ScanStateConflictError(
                f"SARIF report is only available for completed scans "
                f"(current status: '{job.status}').",
            )

        domain = await domain_repo.get_by_id(
            self._session,
            auth.organization_id,
            job.domain_id,
        )
        default_uri = f"https://{domain.hostname}" if domain is not None else "https://target.invalid"

        findings = await scan_repo.list_findings_for_scan(
            self._session,
            auth.organization_id,
            scan_id,
            limit=1000,
        )
        return build_sarif_report(
            findings,
            default_uri=default_uri,
            include_suppressed=include_suppressed,
        )


def get_sarif_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> SarifService:
    """FastAPI dependency assembling SarifService (keeps api/v1 free of SQLAlchemy)."""
    return SarifService(session=session)
