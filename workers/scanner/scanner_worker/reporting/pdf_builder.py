"""WeasyPrint executive PDF builder with strict deny-all renderer containment (INV-09)."""

import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable
from uuid import UUID

import weasyprint
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape
from pydantic import BaseModel, ConfigDict, Field

from scanner_worker.reporting.sanitize import (
    DenyAllURLFetcher,
    RenderContainmentViolationError,
    canonicalize_inline_image_data_uri,
    strip_dangerous_text,
    validate_brand_hex_color,
)

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

_REPORT_LABELS: dict[Literal["en", "ar", "ckb"], dict[str, str]] = {
    "en": {
        "brand": "SecScan Continuous Security Report",
        "grade": "Grade",
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "total_open": "Total Open",
        "executive_overview": "Executive Overview",
        "prioritized_findings": "Prioritized Security Findings",
        "no_findings": "No open vulnerabilities were detected during this scan.",
        "executive_summary": "Executive Summary",
        "business_risk": "Business Risk",
        "remediation_steps": "Remediation Steps",
        "code_fix": "Code / Configuration Fix",
        "redacted_evidence": "Redacted Evidence",
        "footer": (
            "Generated deterministically by SecScan PDF Engine "
            "(zero external network fetches permitted during rendering)."
        ),
    },
    "ckb": {
        "brand": "ڕاپۆرتی بەردەوامی ئاسایشی SecScan",
        "grade": "پلە",
        "critical": "زۆر بەرز",
        "high": "بەرز",
        "medium": "مامناوەند",
        "low": "نزم",
        "info": "زانیاری",
        "total_open": "کۆی کراوەکان",
        "executive_overview": "کورتەی بەڕێوەبەرایەتی",
        "prioritized_findings": "دۆزراوە ئاسایشییە لەپێشینەکان",
        "no_findings": "هیچ لاوازییەکی کراوە لەم پشکنینەدا نەدۆزرایەوە.",
        "executive_summary": "پوختەی جێبەجێکار",
        "business_risk": "مەترسی لەسەر کار",
        "remediation_steps": "هەنگاوەکانی چارەسەر",
        "code_fix": "کۆد و ڕێکخستنی چارەسەر",
        "redacted_evidence": "بەڵگەی پاککراوە",
        "footer": (
            "دروستکراوە بە شێوەی خۆکار لەلایەن SecScan PDF Engine "
            "(هیچ داواکارییەکی تۆڕی دەرەکی ڕێگەپێدراو نییە)."
        ),
    },
    "ar": {
        "brand": "تقرير الأمان المستمر من SecScan",
        "grade": "التقييم",
        "critical": "حرج",
        "high": "مرتفع",
        "medium": "متوسط",
        "low": "منخفض",
        "info": "معلوماتي",
        "total_open": "إجمالي المفتوحة",
        "executive_overview": "نظرة تنفيذية عامة",
        "prioritized_findings": "النتائج الأمنية حسب الأولوية",
        "no_findings": "لم يتم اكتشاف أي ثغرات مفتوحة خلال هذا الفحص.",
        "executive_summary": "الملخص التنفيذي",
        "business_risk": "مخاطر الأعمال",
        "remediation_steps": "خطوات المعالجة",
        "code_fix": "إصلاح الكود / الإعدادات",
        "redacted_evidence": "الأدلة المنقّحة",
        "footer": (
            "تم إنشاء هذا التقرير تلقائياً بواسطة محرك SecScan PDF "
            "(يُمنع تماماً أي اتصال شبكي خارجي أثناء التوليد)."
        ),
    },
}


class ReportFindingEntry(BaseModel):
    """Sanitized finding entry passed to the autoescaped Jinja2 PDF template."""

    model_config = ConfigDict(frozen=True)

    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    plugin_id: str
    target: str
    cwe_id: str | None = None
    status: str = "open"
    executive_summary: str
    business_risk: str
    remediation_steps: list[str] = Field(default_factory=list)
    code_fix_snippet: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class ExecutiveReportData(BaseModel):
    """Complete structured data rendered into an executive PDF report."""

    model_config = ConfigDict(frozen=True)

    organization_id: UUID
    organization_name: str
    domain_hostname: str
    scan_job_id: UUID
    generated_at: datetime
    report_language: Literal["en", "ar", "ckb"] = "en"
    security_score: int = Field(..., ge=0, le=100)
    severity_counts: dict[str, int]
    executive_overview: str
    findings: list[ReportFindingEntry] = Field(default_factory=list)
    brand_display_name: str | None = None
    brand_primary_color: str | None = None
    brand_logo_data_uri: str | None = None


@dataclass(frozen=True)
class BuiltReportResult:
    """Result returned after rendering, validating, and storing an executive PDF."""

    storage_key: str
    sha256_hash: str
    file_size_bytes: int
    pdf_bytes: bytes
    blocked_fetch_attempts: int


@runtime_checkable
class ReportStorageProtocol(Protocol):
    """Injectable binary storage backend for generated PDF reports."""

    def save_pdf(
        self,
        *,
        organization_id: UUID,
        scan_job_id: UUID,
        pdf_bytes: bytes,
    ) -> tuple[str, str, int]:
        """Persist pdf_bytes and return (storage_key, sha256_hex, file_size_bytes)."""

    def delete_org_reports(self, organization_id: UUID) -> int:
        """Delete all stored reports for organization_id and return deleted file count."""


class LocalFileReportStorage:
    """Path-traversal-safe local filesystem PDF report storage."""

    def __init__(self, base_dir: Path) -> None:
        self._base_dir = base_dir.resolve()

    def _safe_resolve(self, storage_key: str) -> Path:
        candidate = (self._base_dir / storage_key).resolve()
        if not candidate.is_relative_to(self._base_dir):
            raise ValueError(f"Path traversal blocked for storage key: {storage_key!r}")
        return candidate

    def save_pdf(
        self,
        *,
        organization_id: UUID,
        scan_job_id: UUID,
        pdf_bytes: bytes,
    ) -> tuple[str, str, int]:
        storage_key = f"{organization_id}/{scan_job_id}.pdf"
        target_path = self._safe_resolve(storage_key)
        target_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)

        fd, tmp_name = tempfile.mkstemp(
            prefix=".report-",
            suffix=".tmp",
            dir=str(target_path.parent),
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(pdf_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o640)
            os.replace(tmp_name, target_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        digest = hashlib.sha256(pdf_bytes).hexdigest()
        return (storage_key, digest, len(pdf_bytes))

    def delete_org_reports(self, organization_id: UUID) -> int:
        """Safely delete an organization's report directory tree (INV-11)."""
        org_dir = self._safe_resolve(str(organization_id))
        if org_dir == self._base_dir or not org_dir.exists():
            return 0
        file_count = sum(1 for item in org_dir.rglob("*") if item.is_file())
        shutil.rmtree(org_dir)
        return file_count


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


# Non-backtracking regex for isolating LTR technical tokens inside RTL Kurdish/Arabic prose.
# Negative lookbehind excludes '<' so closing HTML tags like `</script>` are never matched;
# every non-token slice and every matched token is HTML-escaped via MarkupSafe.
_BIDI_LTR_TOKEN_RE = re.compile(
    r"(?:"
    r"https?://[^\s,()<>\"']+(?<![.;:])"
    r"|(?<![A-Za-z0-9_<])/(?:\.well-known|[A-Za-z0-9._-]+)(?:/[A-Za-z0-9._-]+)*(?<=[A-Za-z0-9_/-])"
    r"|(?:\.js\.map)"
    r"|\bAccess-Control-Allow-Origin\s*:\s*\*"
    r"|\b(?:rua=)"
    r"|\b(?:"
    r"Content-Security-Policy-Report-Only"
    r"|Content-Security-Policy"
    r"|Strict-Transport-Security"
    r"|X-Content-Type-Options(?::\s*nosniff)?"
    r"|X-Frame-Options"
    r"|Referrer-Policy"
    r"|Permissions-Policy"
    r"|Access-Control-Allow-Origin"
    r"|Access-Control-Allow-Credentials(?:\s*:\s*true)?"
    r"|X-Powered-By"
    r"|X-AspNet-Version"
    r"|Set-Cookie"
    r"|HttpOnly"
    r"|SameSite(?:=[A-Za-z]+)?"
    r"|Secure"
    r"|frame-ancestors"
    r"|Clickjacking"
    r"|OpenAPI"
    r"|Swagger"
    r"|GraphQL"
    r"|TLSv?1\.\d"
    r"|TLS\s*1\.\d"
    r"|SSLv\d"
    r"|CWE-\d+"
    r"|CVE-\d{4}-\d{4,7}"
    r"|RFC\s*\d+"
    r"|DNS\s*TXT"
    r"|DNS\s*CAA"
    r"|MTA-STS"
    r"|STARTTLS"
    r"|SMTP\s*TLS"
    r"|SPF|DMARC|DKIM|CAA|CNAME|SAN|CDN|CSP|HSTS|CORS|XSS|CSRF|HTTPS?"
    r"|PCI-DSS|SOC\s*2"
    r"|JavaScript|Source\s*Map"
    r"|SecScan(?:\s*PDF\s*Engine)?"
    r"|Code\s*Fix"
    r"|passive_http_hygiene|api_security|js_analyzer|tls_deep_audit"
    r"|email_security|tech_fingerprint|subfinder|subdomain_takeover_risk"
    r"|sensitive_exposure|nuclei_safe"
    r"|mock-target"
    r"|_dmarc|_mta-sts|v=spf1|v=DMARC1|v=STSv1|p=none|p=quarantine|p=reject"
    r")\b"
    r")"
)
_BDI_LTR_TEMPLATE = Markup('<bdi dir="ltr">{}</bdi>')
_EMPTY_MARKUP = Markup("")


def bidi_isolate(value: object) -> Markup:
    """Safely escape untrusted prose and wrap LTR technical tokens in <bdi dir='ltr'>."""
    raw = str(value)
    parts: list[Markup] = []
    last_end = 0
    for match in _BIDI_LTR_TOKEN_RE.finditer(raw):
        start, end = match.span()
        if start > last_end:
            parts.append(escape(raw[last_end:start]))
        parts.append(_BDI_LTR_TEMPLATE.format(match.group(0)))
        last_end = end
    if last_end < len(raw):
        parts.append(escape(raw[last_end:]))
    return _EMPTY_MARKUP.join(parts)


def _create_jinja_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.filters["bidi_isolate"] = bidi_isolate
    return env


def render_report_html(data: ExecutiveReportData) -> str:
    """Render sanitized executive report data to HTML via autoescaped Jinja2."""
    env = _create_jinja_env()
    template = env.get_template("executive_report.html")

    sanitized_findings: list[dict[str, Any]] = []
    for item in data.findings:
        evidence_raw = json.dumps(item.evidence, indent=2, sort_keys=True, default=str)
        sanitized_findings.append({
            "title": strip_dangerous_text(item.title, max_len=300),
            "severity": item.severity,
            "plugin_id": strip_dangerous_text(item.plugin_id, max_len=100),
            "target": strip_dangerous_text(item.target, max_len=300),
            "cwe_id": strip_dangerous_text(item.cwe_id, max_len=40) if item.cwe_id else None,
            "status": strip_dangerous_text(item.status, max_len=40),
            "executive_summary": strip_dangerous_text(item.executive_summary, max_len=600),
            "business_risk": strip_dangerous_text(item.business_risk, max_len=500),
            "remediation_steps": [
                strip_dangerous_text(step, max_len=400) for step in item.remediation_steps
            ],
            "code_fix_snippet": (
                strip_dangerous_text(item.code_fix_snippet, max_len=2000)
                if item.code_fix_snippet
                else None
            ),
            "evidence_text": strip_dangerous_text(evidence_raw, max_len=1500),
        })

    counts = {
        "critical": int(data.severity_counts.get("critical", 0)),
        "high": int(data.severity_counts.get("high", 0)),
        "medium": int(data.severity_counts.get("medium", 0)),
        "low": int(data.severity_counts.get("low", 0)),
        "info": int(data.severity_counts.get("info", 0)),
        "total": int(data.severity_counts.get("total", len(data.findings))),
    }

    labels = _REPORT_LABELS.get(data.report_language, _REPORT_LABELS["en"])

    # Defense-in-depth validation for Agency white-label branding (INV-09).
    safe_brand_name: str | None = None
    if data.brand_display_name:
        cleaned_brand = strip_dangerous_text(data.brand_display_name, max_len=80).strip()
        if cleaned_brand:
            safe_brand_name = cleaned_brand

    accent_color = validate_brand_hex_color(data.brand_primary_color, default="#1d4ed8")
    safe_logo_data_uri = canonicalize_inline_image_data_uri(data.brand_logo_data_uri)

    if safe_brand_name is not None:
        brand_title_prefix = safe_brand_name
        if data.report_language == "ckb":
            brand_eyebrow = f"ڕاپۆرتی بەردەوامی ئاسایشی {safe_brand_name}"
            footer_text = (
                f"دروستکراوە بە شێوەی خۆکار لەلایەن {safe_brand_name} "
                "(هیچ داواکارییەکی تۆڕی دەرەکی ڕێگەپێدراو نییە)."
            )
        elif data.report_language == "ar":
            brand_eyebrow = f"تقرير الأمان المستمر من {safe_brand_name}"
            footer_text = (
                f"تم إنشاء هذا التقرير تلقائياً بواسطة {safe_brand_name} "
                "(يُمنع تماماً أي اتصال شبكي خارجي أثناء التوليد)."
            )
        else:
            brand_eyebrow = f"{safe_brand_name} — Continuous Security Report"
            footer_text = (
                f"Generated deterministically by {safe_brand_name} "
                "(zero external network fetches permitted during rendering)."
            )
    else:
        brand_title_prefix = "SecScan"
        brand_eyebrow = labels["brand"]
        footer_text = labels["footer"]

    return template.render(
        organization_name=strip_dangerous_text(data.organization_name, max_len=150),
        domain_hostname=strip_dangerous_text(data.domain_hostname, max_len=253),
        scan_job_id=str(data.scan_job_id),
        generated_at=data.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
        report_language=data.report_language,
        labels=labels,
        accent_color=accent_color,
        brand_title_prefix=brand_title_prefix,
        brand_eyebrow=brand_eyebrow,
        brand_logo_data_uri=safe_logo_data_uri,
        footer_text=footer_text,
        security_score=data.security_score,
        security_grade=_score_to_grade(data.security_score),
        severity_counts=counts,
        executive_overview=strip_dangerous_text(data.executive_overview, max_len=1200),
        findings=sanitized_findings,
    )


def compile_html_to_pdf(
    html: str,
    *,
    url_fetcher: DenyAllURLFetcher | None = None,
) -> tuple[bytes, DenyAllURLFetcher]:
    """Compile HTML to PDF with strict DenyAllURLFetcher enforcement (INV-09)."""
    fetcher = url_fetcher if url_fetcher is not None else DenyAllURLFetcher()
    fetcher.reset()
    pdf_bytes: bytes = weasyprint.HTML(string=html, url_fetcher=fetcher).write_pdf()

    # Defense-in-depth: fail closed even if WeasyPrint catches a resource fetcher exception.
    if fetcher.fetch_attempt_count > 0:
        raise RenderContainmentViolationError(
            f"PDF renderer attempted {fetcher.fetch_attempt_count} forbidden external fetch(es): "
            f"{', '.join(fetcher.blocked_urls)}",
        )
    if not pdf_bytes.startswith(b"%PDF-"):
        raise RuntimeError("Generated PDF output is missing the %PDF- magic header.")
    return (pdf_bytes, fetcher)


def build_executive_pdf(
    data: ExecutiveReportData,
    *,
    storage: ReportStorageProtocol,
    url_fetcher: DenyAllURLFetcher | None = None,
) -> BuiltReportResult:
    """Render autoescaped HTML, compile PDF under deny-all containment, and persist to storage."""
    html = render_report_html(data)
    pdf_bytes, fetcher = compile_html_to_pdf(html, url_fetcher=url_fetcher)
    storage_key, sha256_hash, file_size_bytes = storage.save_pdf(
        organization_id=data.organization_id,
        scan_job_id=data.scan_job_id,
        pdf_bytes=pdf_bytes,
    )
    return BuiltReportResult(
        storage_key=storage_key,
        sha256_hash=sha256_hash,
        file_size_bytes=file_size_bytes,
        pdf_bytes=pdf_bytes,
        blocked_fetch_attempts=fetcher.fetch_attempt_count,
    )
