"""Branded autoescaped HTML + plain-text executive email digests (en/ckb/ar, Resend)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scanner_worker.reporting.sanitize import (
    strip_dangerous_text,
    validate_brand_hex_color,
)

EmailLanguage = Literal["en", "ckb", "ar"]

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_DEFAULT_EMAIL_ACCENT = "#0f766e"
_DEFAULT_BRAND_NAME = "SecScan AI"
_MAX_EMAIL_FINDINGS = 5

_SEV_BADGE_COLORS: dict[str, tuple[str, str]] = {
    "critical": ("#fef2f2", "#991b1b"),
    "high": ("#fff7ed", "#c2410c"),
    "medium": ("#fefce8", "#a16207"),
    "low": ("#eff6ff", "#1d4ed8"),
    "info": ("#f1f5f9", "#475569"),
}

_EMAIL_LABELS: dict[EmailLanguage, dict[str, str]] = {
    "en": {
        "eyebrow": "Continuous Security Digest",
        "score_label": "Security Score",
        "grade_label": "Grade",
        "delta_label": "Delta",
        "baseline": "Baseline",
        "new": "New",
        "reopened": "Reopened",
        "resolved": "Resolved",
        "total_open": "Total Open",
        "top_findings": "Top Prioritized Findings",
        "col_severity": "Severity",
        "col_finding": "Finding",
        "col_cwe": "CWE",
        "col_target": "Target",
        "no_findings": "No open or newly detected findings require action.",
        "cta": "Open Security Dashboard",
        "scan_ref": "Scan ID",
        "footer": "Automated executive security digest — zero external images or tracking pixels.",
    },
    "ckb": {
        "eyebrow": "پوختەی بەردەوامی ئاسایش",
        "score_label": "نمرەی ئاسایش",
        "grade_label": "پلە",
        "delta_label": "گۆڕانکاری",
        "baseline": "یەکەم پشکنین",
        "new": "نوێ",
        "reopened": "دووبارە کراوە",
        "resolved": "چارەسەرکراو",
        "total_open": "کۆی کراوە",
        "top_findings": "لەپێشینەترین دۆزراوەکان",
        "col_severity": "مەترسی",
        "col_finding": "دۆزراوە",
        "col_cwe": "CWE",
        "col_target": "ئامانج",
        "no_findings": "هیچ دۆزراوەیەکی کراوە یان نوێ تۆمار نەکراوە.",
        "cta": "کردنەوەی داشبۆردی ئاسایش",
        "scan_ref": "ناسنامەی پشکنین",
        "footer": "پوختەی خۆکاری ئاسایش — بەبێ وێنەی دەرەکی یان پیکسڵی شوێنکەوتن.",
    },
    "ar": {
        "eyebrow": "ملخص الأمان المستمر",
        "score_label": "درجة الأمان",
        "grade_label": "التقييم",
        "delta_label": "التغيّر",
        "baseline": "أساسي",
        "new": "جديدة",
        "reopened": "مُعاد فتحها",
        "resolved": "تم إصلاحها",
        "total_open": "إجمالي المفتوحة",
        "top_findings": "أبرز النتائج الأمنية",
        "col_severity": "الخطورة",
        "col_finding": "الملاحظة",
        "col_cwe": "CWE",
        "col_target": "الهدف",
        "no_findings": "لا توجد ملاحظات مفتوحة أو جديدة تتطلب إجراءً حالياً.",
        "cta": "فتح لوحة الأمان",
        "scan_ref": "معرّف الفحص",
        "footer": "ملخص أمني تنفيذي آلي — بدون صور خارجية أو عناصر تتبّع.",
    },
}


@dataclass(frozen=True)
class EmailDigestFinding:
    """Concise finding line item rendered into executive email digests."""

    title: str
    severity: str
    cwe_id: str | None = None
    target_url: str = ""


@dataclass(frozen=True)
class ScanEmailDigestInput:
    """Input payload for rendering a branded executive scan digest email."""

    domain_hostname: str
    scan_job_id: str
    security_score: int
    score_delta: int | None = None
    new_count: int = 0
    reopened_count: int = 0
    resolved_count: int = 0
    total_open: int = 0
    top_findings: tuple[EmailDigestFinding, ...] = field(default_factory=tuple)
    report_language: EmailLanguage = "en"
    brand_display_name: str | None = None
    brand_primary_color: str | None = None
    dashboard_url: str | None = None


@dataclass(frozen=True)
class RenderedEmailDigest:
    """Rendered subject, autoescaped HTML body, and plain-text fallback for Resend."""

    subject: str
    html: str
    text: str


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


def _normalize_language(raw: str) -> EmailLanguage:
    if raw == "ckb":
        return "ckb"
    if raw == "ar":
        return "ar"
    return "en"


def _validate_dashboard_cta_url(raw: str | None) -> str | None:
    """Permit ONLY secure https or local dev localhost/127.0.0.1 CTA URLs."""
    if not raw:
        return None
    cleaned = strip_dangerous_text(raw, max_len=300).strip()
    if not cleaned or any(ch in cleaned for ch in (" ", "\t", "\r", "\n", '"', "'", "<", ">")):
        return None
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return cleaned
    if scheme == "http" and host in {"localhost", "127.0.0.1"}:
        return cleaned
    return None


def _format_score_delta(delta: int | None, baseline_label: str) -> str:
    if delta is None:
        return baseline_label
    if delta > 0:
        return f"+{delta}"
    return str(delta)


_JINJA_ENV = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_scan_digest_email(payload: ScanEmailDigestInput) -> RenderedEmailDigest:
    """Render branded autoescaped HTML + plain-text executive scan digest email."""
    lang = _normalize_language(payload.report_language)
    labels = _EMAIL_LABELS[lang]
    is_rtl = lang in {"ckb", "ar"}

    safe_brand = (
        strip_dangerous_text(payload.brand_display_name, max_len=80).strip()
        if payload.brand_display_name
        else ""
    ) or _DEFAULT_BRAND_NAME
    accent_color = validate_brand_hex_color(
        payload.brand_primary_color,
        default=_DEFAULT_EMAIL_ACCENT,
    )
    safe_domain = strip_dangerous_text(payload.domain_hostname, max_len=253).strip()
    safe_scan_id = strip_dangerous_text(str(payload.scan_job_id), max_len=80).strip()
    clamped_score = max(0, min(100, int(payload.security_score)))
    grade = _score_to_grade(clamped_score)
    delta_label = _format_score_delta(payload.score_delta, labels["baseline"])
    safe_cta_url = _validate_dashboard_cta_url(payload.dashboard_url)

    rendered_findings: list[dict[str, str]] = []
    for item in payload.top_findings[:_MAX_EMAIL_FINDINGS]:
        sev_key = item.severity.strip().lower()
        bg, fg = _SEV_BADGE_COLORS.get(sev_key, _SEV_BADGE_COLORS["info"])
        rendered_findings.append({
            "severity": strip_dangerous_text(sev_key.upper(), max_len=16),
            "title": strip_dangerous_text(item.title, max_len=180),
            "cwe_id": (
                strip_dangerous_text(item.cwe_id, max_len=32) if item.cwe_id else "—"
            ),
            "target_url": strip_dangerous_text(item.target_url, max_len=240),
            "badge_bg": bg,
            "badge_fg": fg,
        })

    if lang == "ckb":
        subject = (
            f"{safe_brand}: ڕاپۆرتی {safe_domain} — نمرە {clamped_score}/100 ({grade})"
        )
    elif lang == "ar":
        subject = (
            f"{safe_brand}: تقرير {safe_domain} — الدرجة {clamped_score}/100 ({grade})"
        )
    else:
        subject = f"{safe_brand}: {safe_domain} Security Digest — {clamped_score}/100 ({grade})"

    template = _JINJA_ENV.get_template("scan_digest_email.html")
    html_body = template.render(
        lang=lang,
        dir_attr="rtl" if is_rtl else "ltr",
        align_start="right" if is_rtl else "left",
        subject=subject,
        accent_color=accent_color,
        brand_name=safe_brand,
        labels=labels,
        domain_hostname=safe_domain,
        scan_job_id=safe_scan_id,
        security_score=clamped_score,
        security_grade=grade,
        score_delta_label=delta_label,
        new_count=max(0, int(payload.new_count)),
        reopened_count=max(0, int(payload.reopened_count)),
        resolved_count=max(0, int(payload.resolved_count)),
        total_open=max(0, int(payload.total_open)),
        findings=rendered_findings,
        dashboard_url=safe_cta_url,
    )

    text_lines = [
        f"{safe_brand} — {labels['eyebrow']}",
        f"Domain: {safe_domain}",
        f"{labels['scan_ref']}: {safe_scan_id}",
        (
            f"{labels['score_label']}: {clamped_score}/100 "
            f"({labels['grade_label']} {grade}, {labels['delta_label']}: {delta_label})"
        ),
        (
            f"{labels['new']}: {max(0, int(payload.new_count))} | "
            f"{labels['reopened']}: {max(0, int(payload.reopened_count))} | "
            f"{labels['resolved']}: {max(0, int(payload.resolved_count))} | "
            f"{labels['total_open']}: {max(0, int(payload.total_open))}"
        ),
        "",
        f"{labels['top_findings']}:",
    ]
    if rendered_findings:
        for row in rendered_findings:
            cwe_part = f" ({row['cwe_id']})" if row["cwe_id"] != "—" else ""
            text_lines.append(
                f"  - [{row['severity']}] {row['title']}{cwe_part} — {row['target_url']}"
            )
    else:
        text_lines.append(f"  {labels['no_findings']}")

    if safe_cta_url:
        text_lines.extend(["", f"{labels['cta']}: {safe_cta_url}"])

    text_lines.extend(["", f"{safe_brand} — {labels['footer']}"])

    return RenderedEmailDigest(
        subject=subject,
        html=html_body,
        text="\n".join(text_lines),
    )
