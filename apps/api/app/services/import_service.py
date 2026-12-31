"""Zero-trust offline SARIF 2.1.0 & Nuclei JSONL import engine (INV-01, INV-06, INV-10)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated, Any

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.guardrails.redactor import redact_dict, redact_text
from app.db.repositories import audit_repo, domain_repo, scan_repo
from app.db.repositories.scan_repo import ImportedFindingSpec
from app.db.session import get_db
from app.schemas.scan_import import (
    MAX_IMPORT_FINDINGS,
    MAX_IMPORT_PAYLOAD_BYTES,
    ImportSource,
    ScanImportRequest,
    ScanImportResponse,
)
from app.services.exceptions import DomainNotFoundError, ValidationRuleError

SEVERITY_DEDUCTIONS: dict[str, int] = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
    "info": 0,
}

_SEVERITY_DEFAULT_CVSS: dict[str, Decimal] = {
    "critical": Decimal("9.5"),
    "high": Decimal("7.5"),
    "medium": Decimal("5.3"),
    "low": Decimal("3.1"),
    "info": Decimal("0.0"),
}

_SARIF_LEVEL_MAP: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}

_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def compute_security_grade(score: int) -> str:
    """Map 0..100 security score to letter grade matching SecScan posture scale."""
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def compute_import_score_and_summary(
    items: list[ImportedFindingSpec],
) -> tuple[int, str, dict[str, int]]:
    """Compute deterministic 0..100 score, letter grade, and severity breakdown."""
    counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    total_deduction = 0
    for item in items:
        sev = item.severity if item.severity in SEVERITY_DEDUCTIONS else "info"
        counts[sev] += 1
        total_deduction += SEVERITY_DEDUCTIONS[sev]

    counts["total"] = sum(counts[k] for k in SEVERITY_DEDUCTIONS)
    score = max(0, min(100, 100 - total_deduction))
    return (score, compute_security_grade(score), counts)


def _normalize_location(raw: str | None, *, default_host: str) -> str:
    cleaned = redact_text((raw or "").strip(), max_length=500)
    if not cleaned:
        return f"https://{default_host}/"
    return cleaned


def _canonical_fingerprint(check_id: str, location: str, severity: str) -> str:
    norm_loc = location.strip().lower().rstrip("/")
    canonical = f"{check_id.strip().lower()}:{norm_loc}:{severity.strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_cwe_from_values(values: Any) -> str | None:
    if isinstance(values, str):
        m = _CWE_RE.search(values)
        return f"CWE-{m.group(1)}" if m is not None else None
    if isinstance(values, list):
        for entry in values:
            if isinstance(entry, str):
                m = _CWE_RE.search(entry)
                if m is not None:
                    return f"CWE-{m.group(1)}"
    return None


def _extract_cves_from_values(values: Any) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    candidates = (
        [values]
        if isinstance(values, str)
        else (values if isinstance(values, list) else [])
    )
    for entry in candidates:
        if not isinstance(entry, str):
            continue
        for match in _CVE_RE.findall(entry):
            upper = match.upper()
            if upper not in seen:
                seen.add(upper)
                found.append(upper)
    return found[:10]


def _map_sarif_severity(
    *,
    level: Any,
    result_props: dict[str, Any],
    rule_props: dict[str, Any],
) -> tuple[str, Decimal | None]:
    for props in (result_props, rule_props):
        raw_sev = props.get("severity")
        if isinstance(raw_sev, str) and raw_sev.strip().lower() in _VALID_SEVERITIES:
            sev = raw_sev.strip().lower()
            return (sev, _SEVERITY_DEFAULT_CVSS[sev])

    for props in (result_props, rule_props):
        raw_score = props.get("security-severity")
        if raw_score is not None:
            try:
                num = float(str(raw_score).strip())
            except ValueError:
                num = -1.0
            if 0.0 <= num <= 10.0:
                cvss = Decimal(f"{num:.1f}")
                if num >= 9.0:
                    return ("critical", cvss)
                if num >= 7.0:
                    return ("high", cvss)
                if num >= 4.0:
                    return ("medium", cvss)
                if num >= 0.1:
                    return ("low", cvss)
                return ("info", cvss)

    level_str = str(level).strip().lower() if isinstance(level, str) else "warning"
    mapped = _SARIF_LEVEL_MAP.get(level_str, "medium")
    return (mapped, _SEVERITY_DEFAULT_CVSS[mapped])


def parse_sarif_payload(
    raw_payload: str,
    *,
    default_host: str,
) -> tuple[list[ImportedFindingSpec], int]:
    """Parse SARIF 2.1.0 JSON offline into deduplicated, INV-06-redacted findings."""
    try:
        doc = json.loads(raw_payload)
    except json.JSONDecodeError as exc:
        raise ValidationRuleError(f"Invalid SARIF JSON payload: {exc.msg}") from exc

    if not isinstance(doc, dict):
        raise ValidationRuleError("Invalid SARIF payload: root JSON value must be an object.")

    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        raise ValidationRuleError("Invalid SARIF payload: 'runs' must be a non-empty array.")

    raw_count = 0
    dedup_by_fp: dict[str, ImportedFindingSpec] = {}

    for run in runs:
        if not isinstance(run, dict):
            raise ValidationRuleError("Invalid SARIF payload: each run must be a JSON object.")

        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        tool_name = (
            redact_text(str(driver.get("name", "sarif")), max_length=64)
            if isinstance(driver, dict)
            else "sarif"
        )
        rules_list = driver.get("rules") if isinstance(driver, dict) else []
        rules_by_id: dict[str, dict[str, Any]] = {}
        if isinstance(rules_list, list):
            for rule in rules_list:
                if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                    rules_by_id[rule["id"].strip()] = rule

        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            raise ValidationRuleError("Invalid SARIF payload: 'results' must be an array.")

        for res in results:
            if not isinstance(res, dict):
                raise ValidationRuleError("Invalid SARIF result entry: expected JSON object.")
            raw_count += 1
            if raw_count > MAX_IMPORT_FINDINGS:
                raise ValidationRuleError(
                    f"Import exceeds maximum limit of {MAX_IMPORT_FINDINGS} findings per upload.",
                )

            rule_id_raw = res.get("ruleId")
            rule_id = (
                redact_text(str(rule_id_raw).strip(), max_length=120)
                if isinstance(rule_id_raw, str) and rule_id_raw.strip()
                else "sarif_finding"
            )
            rule_meta = rules_by_id.get(rule_id, {})

            raw_res_props = res.get("properties")
            result_props: dict[str, Any] = (
                raw_res_props if isinstance(raw_res_props, dict) else {}
            )
            raw_rule_props = rule_meta.get("properties")
            rule_props: dict[str, Any] = (
                raw_rule_props if isinstance(raw_rule_props, dict) else {}
            )
            raw_default_cfg = rule_meta.get("defaultConfiguration")
            default_cfg: dict[str, Any] = (
                raw_default_cfg if isinstance(raw_default_cfg, dict) else {}
            )
            level = res.get("level") or default_cfg.get("level") or "warning"
            severity, cvss_score = _map_sarif_severity(
                level=level,
                result_props=result_props,
                rule_props=rule_props,
            )

            msg_obj = res.get("message")
            message_text = (
                str(msg_obj.get("text", "")).strip()
                if isinstance(msg_obj, dict) and isinstance(msg_obj.get("text"), str)
                else ""
            )
            short_desc_obj = rule_meta.get("shortDescription")
            short_desc = (
                str(short_desc_obj.get("text", "")).strip()
                if isinstance(short_desc_obj, dict)
                and isinstance(short_desc_obj.get("text"), str)
                else ""
            )
            raw_title = short_desc or message_text[:140] or rule_id
            title = redact_text(raw_title, max_length=200) or rule_id

            # Extract location URI and optional snippet
            raw_location: str | None = None
            raw_snippet: str | None = None
            locations = res.get("locations")
            if isinstance(locations, list) and locations:
                first_loc = locations[0]
                if isinstance(first_loc, dict):
                    phys = first_loc.get("physicalLocation")
                    if isinstance(phys, dict):
                        art = phys.get("artifactLocation")
                        if isinstance(art, dict) and isinstance(art.get("uri"), str):
                            raw_location = art["uri"]
                        region = phys.get("region")
                        if isinstance(region, dict):
                            snip = region.get("snippet")
                            if isinstance(snip, dict) and isinstance(snip.get("text"), str):
                                raw_snippet = snip["text"]
                    if raw_location is None:
                        logical = first_loc.get("logicalLocations")
                        if isinstance(logical, list) and logical and isinstance(logical[0], dict):
                            fqn = logical[0].get("fullyQualifiedName") or logical[0].get("name")
                            if isinstance(fqn, str):
                                raw_location = fqn

            location = _normalize_location(raw_location, default_host=default_host)

            cwe_id = (
                _extract_cwe_from_values(result_props.get("cwe_id"))
                or _extract_cwe_from_values(result_props.get("tags"))
                or _extract_cwe_from_values(rule_props.get("tags"))
            )
            cve_ids = _extract_cves_from_values(
                result_props.get("cve_ids") or result_props.get("tags") or rule_props.get("tags")
            )

            help_obj = rule_meta.get("help")
            help_text = (
                str(help_obj.get("text", "")).strip()
                if isinstance(help_obj, dict) and isinstance(help_obj.get("text"), str)
                else ""
            )
            full_desc_obj = rule_meta.get("fullDescription")
            full_desc = (
                str(full_desc_obj.get("text", "")).strip()
                if isinstance(full_desc_obj, dict) and isinstance(full_desc_obj.get("text"), str)
                else ""
            )
            remediation_raw = help_text or full_desc or message_text
            remediation_summary = (
                redact_text(remediation_raw, max_length=1000) if remediation_raw else None
            )

            evidence_payload: dict[str, Any] = {
                "rule_id": rule_id,
                "check_id": rule_id,
                "source_tool": tool_name,
                "location": location,
                "message": redact_text(message_text, max_length=1000) if message_text else title,
            }
            if raw_snippet:
                evidence_payload["snippet"] = redact_text(raw_snippet, max_length=1000)
            if cve_ids:
                evidence_payload["cve_ids"] = cve_ids
            help_uri = rule_meta.get("helpUri")
            if isinstance(help_uri, str) and help_uri.strip():
                evidence_payload["references"] = [redact_text(help_uri.strip(), max_length=300)]

            fp = _canonical_fingerprint(rule_id, location, severity)
            if fp not in dedup_by_fp:
                dedup_by_fp[fp] = ImportedFindingSpec(
                    fingerprint=fp,
                    normalized_target=location,
                    plugin_id="import_sarif",
                    title=title,
                    severity=severity,
                    cvss_score=cvss_score,
                    cwe_id=cwe_id,
                    owasp_category=None,
                    evidence=redact_dict(evidence_payload),
                    remediation_summary=remediation_summary,
                )

    unique_items = list(dedup_by_fp.values())
    deduplicated_count = max(0, raw_count - len(unique_items))
    return (unique_items, deduplicated_count)


def parse_nuclei_jsonl_payload(
    raw_payload: str,
    *,
    default_host: str,
) -> tuple[list[ImportedFindingSpec], int]:
    """Parse Nuclei -jsonl NDJSON offline into deduplicated, INV-06-redacted findings."""
    lines = [line.strip() for line in raw_payload.splitlines() if line.strip()]
    if not lines:
        raise ValidationRuleError("Nuclei JSONL payload contains no JSON objects.")

    raw_count = 0
    dedup_by_fp: dict[str, ImportedFindingSpec] = {}

    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValidationRuleError(
                f"Invalid Nuclei JSONL at line {idx}: {exc.msg}",
            ) from exc

        if not isinstance(obj, dict):
            raise ValidationRuleError(
                f"Invalid Nuclei JSONL at line {idx}: each line must be a JSON object.",
            )

        raw_count += 1
        if raw_count > MAX_IMPORT_FINDINGS:
            raise ValidationRuleError(
                f"Import exceeds maximum limit of {MAX_IMPORT_FINDINGS} findings per upload.",
            )

        template_id_raw = obj.get("template-id") or obj.get("templateID")
        if not isinstance(template_id_raw, str) or not template_id_raw.strip():
            raise ValidationRuleError(
                f"Invalid Nuclei JSONL at line {idx}: missing 'template-id'.",
            )
        template_id = redact_text(template_id_raw.strip(), max_length=120)

        info = obj.get("info")
        if not isinstance(info, dict):
            raise ValidationRuleError(
                f"Invalid Nuclei JSONL at line {idx}: missing 'info' object.",
            )

        raw_sev = str(info.get("severity", "info")).strip().lower()
        severity = raw_sev if raw_sev in _VALID_SEVERITIES else "info"
        cvss_score = _SEVERITY_DEFAULT_CVSS[severity]

        raw_name = info.get("name")
        title = (
            redact_text(str(raw_name).strip(), max_length=200)
            if isinstance(raw_name, str) and raw_name.strip()
            else template_id
        )

        raw_desc = info.get("description")
        description = (
            redact_text(str(raw_desc).strip(), max_length=1200)
            if isinstance(raw_desc, str) and raw_desc.strip()
            else None
        )
        raw_remediation = info.get("remediation")
        remediation_summary = (
            redact_text(str(raw_remediation).strip(), max_length=1000)
            if isinstance(raw_remediation, str) and raw_remediation.strip()
            else description
        )

        raw_classification = info.get("classification")
        classification: dict[str, Any] = (
            raw_classification if isinstance(raw_classification, dict) else {}
        )
        cwe_id = _extract_cwe_from_values(classification.get("cwe-id"))
        cve_ids = _extract_cves_from_values(classification.get("cve-id"))

        raw_refs = info.get("reference")
        references: list[str] = []
        if isinstance(raw_refs, str) and raw_refs.strip():
            references = [redact_text(raw_refs.strip(), max_length=300)]
        elif isinstance(raw_refs, list):
            references = [
                redact_text(str(ref).strip(), max_length=300)
                for ref in raw_refs[:10]
                if isinstance(ref, str) and ref.strip()
            ]

        matched_at = obj.get("matched-at")
        host_val = obj.get("host")
        raw_loc = (
            matched_at
            if isinstance(matched_at, str) and matched_at.strip()
            else (host_val if isinstance(host_val, str) and host_val.strip() else None)
        )
        location = _normalize_location(raw_loc, default_host=default_host)

        evidence_payload: dict[str, Any] = {
            "rule_id": template_id,
            "check_id": template_id,
            "source_tool": "nuclei",
            "location": location,
        }
        if isinstance(host_val, str) and host_val.strip():
            evidence_payload["host"] = redact_text(host_val.strip(), max_length=300)
        if description:
            evidence_payload["description"] = description
        if cve_ids:
            evidence_payload["cve_ids"] = cve_ids
        if references:
            evidence_payload["references"] = references

        extracted = obj.get("extracted-results")
        if isinstance(extracted, list) and extracted:
            evidence_payload["extracted_results"] = [
                redact_text(str(entry), max_length=400) for entry in extracted[:15]
            ]
        elif isinstance(extracted, str) and extracted.strip():
            evidence_payload["extracted_results"] = [redact_text(extracted, max_length=400)]

        curl_cmd = obj.get("curl-command")
        if isinstance(curl_cmd, str) and curl_cmd.strip():
            evidence_payload["curl_command"] = redact_text(curl_cmd, max_length=800)

        fp = _canonical_fingerprint(template_id, location, severity)
        if fp not in dedup_by_fp:
            dedup_by_fp[fp] = ImportedFindingSpec(
                fingerprint=fp,
                normalized_target=location,
                plugin_id="import_nuclei",
                title=title,
                severity=severity,
                cvss_score=cvss_score,
                cwe_id=cwe_id,
                owasp_category=None,
                evidence=redact_dict(evidence_payload),
                remediation_summary=remediation_summary,
            )

    unique_items = list(dedup_by_fp.values())
    deduplicated_count = max(0, raw_count - len(unique_items))
    return (unique_items, deduplicated_count)


class ScanImportService:
    """Offline authorized external scan import coordinator (zero outbound network calls)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def import_scan(
        self,
        auth: AuthContext,
        request_data: ScanImportRequest,
        *,
        ip_address: str | None = None,
    ) -> ScanImportResponse:
        """Validate attestation, size caps, and org ownership, then persist findings."""
        if not request_data.authorization_attestation:
            raise ValidationRuleError(
                "Explicit authorization_attestation=true is required to import external "
                "security engagement findings.",
            )

        encoded_size = len(request_data.payload.encode("utf-8"))
        if encoded_size > MAX_IMPORT_PAYLOAD_BYTES:
            raise ValidationRuleError(
                f"Import payload exceeds maximum allowed size of {MAX_IMPORT_PAYLOAD_BYTES} bytes.",
            )

        domain = await domain_repo.get_by_id(
            self._session,
            auth.organization_id,
            request_data.domain_id,
        )
        if domain is None:
            raise DomainNotFoundError(f"Domain '{request_data.domain_id}' not found.")

        source: ImportSource
        if request_data.format == "sarif":
            items, deduplicated_count = parse_sarif_payload(
                request_data.payload,
                default_host=domain.hostname,
            )
            source = "import_sarif"
        else:
            items, deduplicated_count = parse_nuclei_jsonl_payload(
                request_data.payload,
                default_host=domain.hostname,
            )
            source = "import_nuclei"

        clean_ref: str | None = None
        if request_data.engagement_ref is not None and request_data.engagement_ref.strip():
            clean_ref = redact_text(request_data.engagement_ref.strip(), max_length=160)

        score, grade, summary = compute_import_score_and_summary(items)
        now_utc = datetime.now(UTC)
        trigger_type = "api" if auth.auth_method == "api_key" else "manual"

        scan_job = await scan_repo.create_imported_scan_job(
            self._session,
            auth.organization_id,
            domain_id=domain.id,
            trigger_type=trigger_type,
            source=source,
            engagement_ref=clean_ref,
            score=score,
            findings_summary=summary,
            completed_at=now_utc,
        )
        imported_count = await scan_repo.upsert_imported_findings(
            self._session,
            auth.organization_id,
            domain_id=domain.id,
            scan_id=scan_job.id,
            actor_user_id=auth.user_id,
            items=items,
            score=score,
            observed_at=now_utc,
        )
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="scan.external_imported",
            resource_type="scan_job",
            resource_id=scan_job.id,
            metadata={
                "format": request_data.format,
                "source": source,
                "domain_id": str(domain.id),
                "engagement_ref": clean_ref,
                "imported_count": imported_count,
                "deduplicated_count": deduplicated_count,
                "security_score": score,
            },
            ip_address=ip_address,
        )
        await self._session.commit()

        return ScanImportResponse(
            scan_id=scan_job.id,
            domain_id=domain.id,
            source=source,
            engagement_ref=clean_ref,
            imported_count=imported_count,
            deduplicated_count=deduplicated_count,
            security_score=score,
            security_grade=grade,
            findings_summary=summary,
        )


def get_scan_import_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ScanImportService:
    """FastAPI dependency assembling ScanImportService (keeps api/v1 free of SQLAlchemy)."""
    return ScanImportService(session=session)
