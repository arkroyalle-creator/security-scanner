"""Red-Team Vector 8: WeasyPrint PDF SSRF containment in en, ckb, and ar (§5.5 / INV-09)."""

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest

from scanner_worker.reporting import (
    DenyAllURLFetcher,
    ExecutiveReportData,
    LocalFileReportStorage,
    RenderContainmentViolationError,
    ReportFindingEntry,
    build_executive_pdf,
    compile_html_to_pdf,
    render_report_html,
)


@pytest.mark.parametrize(
    ("lang", "expected_dir", "sample_summary"),
    [
        (
            "en",
            'dir="ltr"',
            'Untrusted payload <img src="http://169.254.169.254/latest/meta-data/"> detected.',
        ),
        (
            "ckb",
            'dir="rtl"',
            'ئەم پەڕگەیە کێشەی هەیە (ڕ، ڵ، ڤ، ێ، ۆ، گ، پ، چ، ژ، ک، ی): '
            '<img src="http://169.254.169.254/latest/meta-data/">',
        ),
        (
            "ar",
            'dir="rtl"',
            'تم رصد حمولة غير موثوقة في الترويسة: '
            '<link rel="stylesheet" href="http://evil.invalid/x.css">',
        ),
    ],
)
def test_vector_08_pdf_renders_cleanly_in_en_ckb_ar_with_zero_external_fetches(
    tmp_path: Path,
    lang: Literal["en", "ar", "ckb"],
    expected_dir: str,
    sample_summary: str,
) -> None:
    """Malicious HTML/IMG/LINK/SCRIPT in finding evidence is escaped; fetch_attempt_count == 0."""
    evil_finding = ReportFindingEntry(
        title=(
            'Injection <script>alert(1)</script> & '
            '<img src="http://169.254.169.254/latest/meta-data/">'
        ),
        severity="high",
        plugin_id="passive_http_hygiene",
        target="https://target.example.com/",
        cwe_id="CWE-79",
        status="open",
        executive_summary=sample_summary,
        business_risk="Potential HTML injection if rendered unsafely in executive PDF reports.",
        remediation_steps=[
            'Escape output and reject <link rel="stylesheet" href="http://evil.invalid/x.css">.',
        ],
        code_fix_snippet='add_header Content-Security-Policy "default-src \'self\'" always;',
        evidence={
            "img": '<img src="http://169.254.169.254/latest/meta-data/">',
            "css": '<link rel="stylesheet" href="http://evil.invalid/x.css">',
            "xss": "<script>alert(1)</script>",
        },
    )
    report = ExecutiveReportData(
        organization_id=uuid.uuid4(),
        organization_name="Kurdistan Tech SecOps",
        domain_hostname="target.example.com",
        scan_job_id=uuid.uuid4(),
        generated_at=datetime.now(UTC),
        report_language=lang,
        security_score=74,
        severity_counts={"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0, "total": 1},
        executive_overview=sample_summary,
        findings=[evil_finding],
    )

    html = render_report_html(report)
    assert f'lang="{lang}"' in html
    assert expected_dir in html
    assert '<pre class="code-block" dir="ltr">' in html

    # All malicious tags MUST be HTML-escaped as literal text.
    assert '<img src="http://169.254.169.254' not in html
    assert '<link rel="stylesheet" href="http://evil.invalid' not in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html

    fetcher = DenyAllURLFetcher()
    built = build_executive_pdf(
        report,
        storage=LocalFileReportStorage(tmp_path),
        url_fetcher=fetcher,
    )
    assert built.pdf_bytes.startswith(b"%PDF-")
    assert built.file_size_bytes > 1000
    assert fetcher.fetch_attempt_count == 0
    assert built.blocked_fetch_attempts == 0


def test_vector_08_deny_all_url_fetcher_direct_imds_call_increments_and_raises() -> None:
    """Direct call to DenyAllURLFetcher and raw SSRF HTML MUST increment counter and fail."""
    fetcher = DenyAllURLFetcher()
    assert fetcher.fetch_attempt_count == 0

    with pytest.raises(RenderContainmentViolationError, match=r"169\.254\.169\.254"):
        fetcher("http://169.254.169.254/latest/meta-data/")

    assert fetcher.fetch_attempt_count == 1
    assert fetcher.blocked_attempts == 1

    raw_ssrf_html = (
        '<html><head><link rel="stylesheet" href="http://evil.invalid/x.css"></head>'
        '<body><img src="http://169.254.169.254/latest/meta-data/"></body></html>'
    )
    render_fetcher = DenyAllURLFetcher()
    with pytest.raises(RenderContainmentViolationError):
        compile_html_to_pdf(raw_ssrf_html, url_fetcher=render_fetcher)
    assert render_fetcher.fetch_attempt_count >= 1
