"""Build #21 tests: language-aware AI re-triage, strict cache isolation, and Ollama diagnostics."""

import json
import re
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import httpx
import pytest
import structlog.testing
from redis.asyncio import Redis
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai import (
    AITriageInput,
    AITriagePipeline,
    AITriageResult,
    BaseAIProvider,
    OllamaProvider,
    TwoTierAICache,
    compute_semantic_cache_key,
)
from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import UnifiedFinding
from scanner_worker.db import (
    ai_triage_cache_table,
    create_worker_engine,
    create_worker_session_factory,
    findings_table,
)
from scanner_worker.reporting import (
    ExecutiveReportData,
    LocalFileReportStorage,
    ReportFindingEntry,
    render_report_html,
)
from scanner_worker.worker import (
    _build_and_persist_pdf_report,
    _finding_needs_ai_triage,
    _run_ai_triage_for_scan,
)

_ARABIC_OR_KURDISH_RE = re.compile(r"[\u0600-\u06FF]")


class _SpyOllamaProvider(BaseAIProvider):
    provider_name: Literal["ollama", "gemini"] = "ollama"
    model_name = "qwen2.5:7b-instruct"

    def __init__(self, *, available: bool = True, response_json: str | None = None) -> None:
        self._available = available
        self._response_json = response_json or json.dumps(
            {
                "executive_summary": (
                    "The HTTPS service omits the Strict-Transport-Security header, leaving "
                    "browser sessions exposed to downgrade attacks."
                ),
                "business_risk": (
                    "Attackers on shared networks can intercept initial HTTP requests and hijack "
                    "user session credentials."
                ),
                "false_positive_prob": 0.05,
                "false_positive_reason": "Header absence was directly confirmed in HTTP response.",
                "remediation_steps": [
                    "Add Strict-Transport-Security with max-age=31536000 and includeSubDomains.",
                    "Verify HTTPS redirect before HSTS preload submission.",
                ],
                "code_fix_snippet": (
                    'add_header Strict-Transport-Security '
                    '"max-age=31536000; includeSubDomains" always;'
                ),
            }
        )
        self.calls: list[tuple[str, str]] = []

    async def is_available(self) -> bool:
        return self._available

    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append((system_prompt, user_prompt))
        return self._response_json


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_worker_settings()
    engine = create_worker_engine(settings, use_null_pool=True)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


@pytest.fixture
async def live_redis() -> AsyncIterator[Redis]:
    settings = get_worker_settings()
    client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
    )
    try:
        yield client
    finally:
        await client.aclose()


async def _seed_org_domain_scan(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    report_language: str = "en",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, str]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    hostname = f"retriage-{org_id.hex[:8]}.example.com"
    now = datetime.now(UTC)

    async with session_factory() as session:
        await session.execute(
            text(
                "INSERT INTO organizations (id, name, slug, report_language) "
                "VALUES (:id, :name, :slug, :lang)"
            ),
            {
                "id": org_id,
                "name": "Build 21 Org",
                "slug": f"b21-{org_id.hex[:10]}",
                "lang": report_language,
            },
        )
        await session.execute(
            text(
                "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                "is_verified, verified_at, verification_expires_at) "
                "VALUES (:id, :org_id, :hostname, :token, TRUE, :now, :expires)"
            ),
            {
                "id": domain_id,
                "org_id": org_id,
                "hostname": hostname,
                "token": f"secscan-verify={'a' * 64}",
                "now": now,
                "expires": now + timedelta(days=90),
            },
        )
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', 'running')"
            ),
            {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
        )
        await session.commit()
    return (org_id, domain_id, scan_id, hostname)


async def _insert_open_finding(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    org_id: uuid.UUID,
    domain_id: uuid.UUID,
    scan_id: uuid.UUID,
    fingerprint: str,
    title: str,
    severity: str,
    check_id: str,
    ai_triage: dict[str, Any] | None,
    remediation_summary: str | None,
    normalized_target: str,
) -> uuid.UUID:
    finding_id = uuid.uuid4()
    async with session_factory() as session:
        await session.execute(
            findings_table.insert().values(
                id=finding_id,
                organization_id=org_id,
                domain_id=domain_id,
                first_scan_id=scan_id,
                last_scan_id=scan_id,
                fingerprint=fingerprint,
                plugin_id="passive_http_hygiene",
                title=title,
                severity=severity,
                status="open",
                cwe_id="CWE-693",
                owasp_category="A05:2021-Security Misconfiguration",
                normalized_target=normalized_target,
                evidence={"check_id": check_id, "header": check_id},
                remediation_summary=remediation_summary,
                ai_triage=ai_triage,
            )
        )
        await session.commit()
    return finding_id


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
        await session.commit()


# ---------------------------------------------------------------------------
# 1. Pure Predicate Coverage
# ---------------------------------------------------------------------------


def test_finding_needs_ai_triage_predicate_matrix() -> None:
    assert _finding_needs_ai_triage(
        ai_triage=None,
        remediation_summary=None,
        report_language="en",
        live_llm_available=False,
    )
    assert _finding_needs_ai_triage(
        ai_triage={},
        remediation_summary="Fix header.",
        report_language="en",
        live_llm_available=False,
    )
    assert _finding_needs_ai_triage(
        ai_triage={"language": "en", "triage_source": "ollama"},
        remediation_summary="   ",
        report_language="en",
        live_llm_available=True,
    )
    # Legacy row without language field MUST be refreshed.
    assert _finding_needs_ai_triage(
        ai_triage={"triage_source": "deterministic_fallback"},
        remediation_summary="Fix header.",
        report_language="en",
        live_llm_available=False,
    )
    # Mismatched language MUST be re-triaged.
    assert _finding_needs_ai_triage(
        ai_triage={"language": "ckb", "triage_source": "ollama"},
        remediation_summary="Fix header.",
        report_language="en",
        live_llm_available=False,
    )
    # Matching language + live LLM result is skipped.
    assert not _finding_needs_ai_triage(
        ai_triage={"language": "en", "triage_source": "ollama"},
        remediation_summary="Fix header.",
        report_language="en",
        live_llm_available=True,
    )
    # Matching language + fallback is skipped when no live LLM is available,
    # and upgraded when a live LLM becomes available.
    assert not _finding_needs_ai_triage(
        ai_triage={"language": "en", "triage_source": "deterministic_fallback"},
        remediation_summary="Fix header.",
        report_language="en",
        live_llm_available=False,
    )
    assert _finding_needs_ai_triage(
        ai_triage={"language": "en", "triage_source": "deterministic_fallback"},
        remediation_summary="Fix header.",
        report_language="en",
        live_llm_available=True,
    )


# ---------------------------------------------------------------------------
# 2. Mixed-Language Regression Test (ckb + legacy -> en + PDF check)
# ---------------------------------------------------------------------------


async def test_mixed_language_retriage_eliminates_kurdish_bleed_in_english_pdf(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
    tmp_path: Path,
) -> None:
    org_id, domain_id, scan_id, hostname = await _seed_org_domain_scan(
        session_factory,
        report_language="en",
    )
    try:
        f_hsts = UnifiedFinding(
            plugin_id="passive_http_hygiene",
            check_id="missing_hsts",
            asset_value=f"https://{hostname}",
            location=f"https://{hostname}/",
            title="Missing Strict-Transport-Security (HSTS) header",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-319",
            evidence={"check_id": "missing_hsts"},
            remediation_summary="Enable HSTS.",
        )
        f_csp = UnifiedFinding(
            plugin_id="passive_http_hygiene",
            check_id="missing_csp",
            asset_value=f"https://{hostname}",
            location=f"https://{hostname}/",
            title="Missing Content-Security-Policy (CSP) header",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-693",
            evidence={"check_id": "missing_csp"},
            remediation_summary="Enable CSP.",
        )

        # Finding 1: previously triaged in Kurdish (ckb)
        id_hsts = await _insert_open_finding(
            session_factory,
            org_id=org_id,
            domain_id=domain_id,
            scan_id=scan_id,
            fingerprint=f_hsts.fingerprint(),
            title=f_hsts.title,
            severity="medium",
            check_id="missing_hsts",
            normalized_target=f"https://{hostname}/",
            remediation_summary="هێدەری Strict-Transport-Security زیاد بکە.",
            ai_triage={
                "executive_summary": "هێدەری HSTS لەسەر سێرڤەرەکە بوونی نییە.",
                "business_risk": "مەترسی داگرتنی پەیوەندی بۆ HTTP هەیە.",
                "false_positive_prob": 0.05,
                "false_positive_reason": "لە هێدەری وەڵامدا پشکنرا.",
                "remediation_steps": ["هێدەری HSTS لە Nginx چالاک بکە."],
                "code_fix_snippet": None,
                "triage_source": "deterministic_fallback",
                "model_name": "deterministic-template-v1",
                "language": "ckb",
            },
        )
        # Finding 2: legacy pre-Build-#21 row with Kurdish text and NO "language" key
        id_csp = await _insert_open_finding(
            session_factory,
            org_id=org_id,
            domain_id=domain_id,
            scan_id=scan_id,
            fingerprint=f_csp.fingerprint(),
            title=f_csp.title,
            severity="medium",
            check_id="missing_csp",
            normalized_target=f"https://{hostname}/",
            remediation_summary="سیاسەتی Content-Security-Policy دابنێ.",
            ai_triage={
                "executive_summary": "سیاسەتی ئاسایشی ناوەڕۆک (CSP) بوونی نییە.",
                "business_risk": "ئەگەری جێبەجێکردنی سکریپتی زیانبەخش زیاد دەکات.",
                "false_positive_prob": 0.05,
                "false_positive_reason": "پشکنینی هێدەری وەڵام.",
                "remediation_steps": ["سیاسەتی CSP دابنێ."],
                "code_fix_snippet": None,
                "triage_source": "deterministic_fallback",
                "model_name": "deterministic-template-v1",
            },
        )

        cache = TwoTierAICache(redis_client=live_redis, ttl_seconds=600)
        pipeline = AITriagePipeline(provider=None, cache=cache)

        triaged_count = await _run_ai_triage_for_scan(
            session_factory=session_factory,
            ai_pipeline=pipeline,
            organization_id=org_id,
            domain_id=domain_id,
            scan_job_id=scan_id,
            hostname=hostname,
            incoming_findings=[f_hsts, f_csp],
            discovered_assets=[],
            max_concurrency=2,
        )
        assert triaged_count == 2

        async with session_factory() as session:
            rows = (
                await session.execute(
                    select(
                        findings_table.c.id,
                        findings_table.c.title,
                        findings_table.c.remediation_summary,
                        findings_table.c.ai_triage,
                    ).where(
                        findings_table.c.organization_id == org_id,
                        findings_table.c.id.in_([id_hsts, id_csp]),
                    )
                )
            ).all()

        assert len(rows) == 2
        report_entries: list[ReportFindingEntry] = []
        for row in rows:
            triage = row.ai_triage
            assert isinstance(triage, dict)
            assert triage["language"] == "en"
            assert _ARABIC_OR_KURDISH_RE.search(str(row.remediation_summary)) is None
            assert _ARABIC_OR_KURDISH_RE.search(str(triage["executive_summary"])) is None
            assert _ARABIC_OR_KURDISH_RE.search(str(triage["business_risk"])) is None
            for step in triage["remediation_steps"]:
                assert _ARABIC_OR_KURDISH_RE.search(str(step)) is None

            report_entries.append(
                ReportFindingEntry(
                    title=str(row.title),
                    severity="medium",
                    plugin_id="passive_http_hygiene",
                    target=f"https://{hostname}/",
                    cwe_id="CWE-693",
                    status="open",
                    executive_summary=str(triage["executive_summary"]),
                    business_risk=str(triage["business_risk"]),
                    remediation_steps=[str(s) for s in triage["remediation_steps"]],
                    code_fix_snippet=triage.get("code_fix_snippet"),
                    evidence={"check_id": "test"},
                )
            )

        # Rendered English report HTML MUST have zero Arabic/Kurdish script bleed.
        report_data = ExecutiveReportData(
            organization_id=org_id,
            organization_name="Build 21 Org",
            domain_hostname=hostname,
            scan_job_id=scan_id,
            generated_at=datetime.now(UTC),
            security_score=84,
            report_language="en",
            executive_overview="Automated security scan completed with 2 open findings.",
            severity_counts={"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 0},
            findings=report_entries,
        )
        rendered_html = render_report_html(report_data)
        assert _ARABIC_OR_KURDISH_RE.search(rendered_html) is None

        # End-to-end PDF builder persists a valid English PDF cleanly.
        storage = LocalFileReportStorage(tmp_path)
        built = await _build_and_persist_pdf_report(
            session_factory=session_factory,
            report_storage=storage,
            organization_id=org_id,
            domain_id=domain_id,
            scan_job_id=scan_id,
            hostname=hostname,
            score=84,
            summary={"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 0, "total": 2},
            generated_at=datetime.now(UTC),
        )
        assert built.file_size_bytes > 500
        pdf_path = tmp_path / built.storage_key
        assert pdf_path.read_bytes().startswith(b"%PDF")
    finally:
        await _cleanup_org(session_factory, org_id)


# ---------------------------------------------------------------------------
# 3. Same-Language Skip Efficiency Test
# ---------------------------------------------------------------------------


async def test_same_language_live_triaged_finding_is_skipped_for_efficiency(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_id, domain_id, scan_id, hostname = await _seed_org_domain_scan(
        session_factory,
        report_language="en",
    )
    try:
        finding = UnifiedFinding(
            plugin_id="passive_http_hygiene",
            check_id="missing_hsts",
            asset_value=f"https://{hostname}",
            location=f"https://{hostname}/",
            title="Missing HSTS header",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-319",
            evidence={"check_id": "missing_hsts"},
            remediation_summary="Configure HSTS on reverse proxy.",
        )
        await _insert_open_finding(
            session_factory,
            org_id=org_id,
            domain_id=domain_id,
            scan_id=scan_id,
            fingerprint=finding.fingerprint(),
            title=finding.title,
            severity="medium",
            check_id="missing_hsts",
            normalized_target=f"https://{hostname}/",
            remediation_summary="Configure HSTS on reverse proxy.",
            ai_triage={
                "executive_summary": "HSTS header is absent on the HTTPS endpoint.",
                "business_risk": "Users may face downgrade attacks on untrusted Wi-Fi.",
                "false_positive_prob": 0.05,
                "false_positive_reason": "Observed directly in HTTP response.",
                "remediation_steps": ["Configure HSTS on reverse proxy."],
                "code_fix_snippet": None,
                "triage_source": "ollama",
                "model_name": "qwen2.5:7b-instruct",
                "language": "en",
            },
        )

        spy_provider = _SpyOllamaProvider(available=True)
        cache = TwoTierAICache(redis_client=live_redis, ttl_seconds=600)
        pipeline = AITriagePipeline(provider=spy_provider, cache=cache)

        triaged = await _run_ai_triage_for_scan(
            session_factory=session_factory,
            ai_pipeline=pipeline,
            organization_id=org_id,
            domain_id=domain_id,
            scan_job_id=scan_id,
            hostname=hostname,
            incoming_findings=[finding],
            discovered_assets=[],
            max_concurrency=2,
        )
        assert triaged == 0
        assert len(spy_provider.calls) == 0
    finally:
        await _cleanup_org(session_factory, org_id)


# ---------------------------------------------------------------------------
# 4. Fallback-to-Live-LLM Upgrade Test
# ---------------------------------------------------------------------------


async def test_fallback_finding_upgrades_when_live_llm_becomes_available(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_id, domain_id, scan_id, hostname = await _seed_org_domain_scan(
        session_factory,
        report_language="en",
    )
    unique_check_id = f"upgrade_check_{uuid.uuid4().hex[:8]}"
    cache_keys_to_clean: list[str] = []
    try:
        finding = UnifiedFinding(
            plugin_id="passive_http_hygiene",
            check_id=unique_check_id,
            asset_value=f"https://{hostname}",
            location=f"https://{hostname}/",
            title="Missing HSTS header",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-319",
            evidence={"check_id": unique_check_id},
            remediation_summary="Enable HSTS.",
        )
        finding_id = await _insert_open_finding(
            session_factory,
            org_id=org_id,
            domain_id=domain_id,
            scan_id=scan_id,
            fingerprint=finding.fingerprint(),
            title=finding.title,
            severity="medium",
            check_id=unique_check_id,
            normalized_target=f"https://{hostname}/",
            remediation_summary="Enable HSTS.",
            ai_triage={
                "executive_summary": "Fallback template summary for HSTS.",
                "business_risk": "Fallback template risk for HSTS.",
                "false_positive_prob": 0.1,
                "false_positive_reason": "Deterministic check.",
                "remediation_steps": ["Enable HSTS."],
                "code_fix_snippet": None,
                "triage_source": "deterministic_fallback",
                "model_name": "deterministic-template-v1",
                "language": "en",
            },
        )

        # When live LLM is unavailable, an already-en fallback row is not redundantly re-run.
        offline_provider = _SpyOllamaProvider(available=False)
        cache = TwoTierAICache(redis_client=live_redis, ttl_seconds=600)
        offline_pipeline = AITriagePipeline(provider=offline_provider, cache=cache)
        skipped_count = await _run_ai_triage_for_scan(
            session_factory=session_factory,
            ai_pipeline=offline_pipeline,
            organization_id=org_id,
            domain_id=domain_id,
            scan_job_id=scan_id,
            hostname=hostname,
            incoming_findings=[finding],
            discovered_assets=[],
            max_concurrency=2,
        )
        assert skipped_count == 0
        assert len(offline_provider.calls) == 0

        # When live Ollama becomes available, fallback finding upgrades immediately.
        live_provider = _SpyOllamaProvider(available=True)
        live_pipeline = AITriagePipeline(provider=live_provider, cache=cache)
        upgraded_count = await _run_ai_triage_for_scan(
            session_factory=session_factory,
            ai_pipeline=live_pipeline,
            organization_id=org_id,
            domain_id=domain_id,
            scan_job_id=scan_id,
            hostname=hostname,
            incoming_findings=[finding],
            discovered_assets=[],
            max_concurrency=2,
        )
        assert upgraded_count == 1
        assert len(live_provider.calls) == 1

        async with session_factory() as session:
            triage = await session.scalar(
                select(findings_table.c.ai_triage).where(
                    findings_table.c.organization_id == org_id,
                    findings_table.c.id == finding_id,
                )
            )
        assert isinstance(triage, dict)
        assert triage["triage_source"] == "ollama"
        assert triage["model_name"] == "qwen2.5:7b-instruct"
        assert triage["language"] == "en"

        # Record cache key for cleanup.
        triage_input = AITriageInput(
            plugin_id="passive_http_hygiene",
            check_id=unique_check_id,
            title=finding.title,
            severity="medium",
            asset_value=finding.asset_value,
            location=finding.location,
            cwe_id="CWE-319",
            evidence={"check_id": unique_check_id},
            report_language="en",
        )
        cache_keys_to_clean.append(compute_semantic_cache_key(triage_input))
    finally:
        for key in cache_keys_to_clean:
            await live_redis.delete(f"secscan:ai_cache:{key}")
            async with session_factory() as session:
                await session.execute(
                    delete(ai_triage_cache_table).where(
                        ai_triage_cache_table.c.cache_key == key,
                    )
                )
                await session.commit()
        await _cleanup_org(session_factory, org_id)


# ---------------------------------------------------------------------------
# 5. Strict 2-Tier Semantic Cache Language Isolation (L1 Redis + L2 Postgres)
# ---------------------------------------------------------------------------


async def test_two_tier_cache_isolates_entries_strictly_by_report_language(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    unique_check = f"lang_iso_{uuid.uuid4().hex[:10]}"
    inp_ckb = AITriageInput(
        plugin_id="passive_http_hygiene",
        check_id=unique_check,
        title="Missing HSTS",
        severity="medium",
        asset_value="https://iso.example.com",
        location="https://iso.example.com/",
        report_language="ckb",
    )
    inp_en = inp_ckb.model_copy(update={"report_language": "en"})
    inp_ar = inp_ckb.model_copy(update={"report_language": "ar"})

    key_ckb = compute_semantic_cache_key(inp_ckb)
    key_en = compute_semantic_cache_key(inp_en)
    key_ar = compute_semantic_cache_key(inp_ar)

    assert ":ckb:" in key_ckb
    assert ":en:" in key_en
    assert ":ar:" in key_ar
    assert len({key_ckb, key_en, key_ar}) == 3

    cache = TwoTierAICache(redis_client=live_redis, ttl_seconds=600)
    ckb_result = AITriageResult(
        executive_summary="هێدەری Strict-Transport-Security لەسەر خزمەتگوزارییەکە بوونی نییە.",
        business_risk="هێرشبەر دەتوانێت پەیوەندی بەکارهێنەران بپچڕێنێت و داتا بدزێت.",
        false_positive_prob=0.05,
        false_positive_reason="بەڵگەی ڕاستەوخۆ لە وەڵامی HTTP.",
        remediation_steps=["هێدەری HSTS چالاک بکە."],
        code_fix_snippet=None,
        triage_source="ollama",
        model_name="qwen2.5:7b-instruct",
        language="ckb",
    )

    try:
        async with session_factory() as session:
            await cache.set(session, inp_ckb, ckb_result)
            await session.commit()

            # Cross-language lookups MUST miss on both L1 and L2.
            assert await cache.get(session, inp_en) is None
            assert await cache.get(session, inp_ar) is None

            # Same-language lookup hits L1 Redis cleanly.
            hit_l1 = await cache.get(session, inp_ckb)
            assert hit_l1 is not None
            assert hit_l1.triage_source == "cache"
            assert hit_l1.language == "ckb"

            # Evict L1 Redis to verify L2 Postgres isolation and hit.
            await live_redis.delete(f"secscan:ai_cache:{key_ckb}")
            assert await cache.get(session, inp_en) is None
            hit_l2 = await cache.get(session, inp_ckb)
            assert hit_l2 is not None
            assert hit_l2.triage_source == "cache"
            assert hit_l2.language == "ckb"

            # Defensive check: mismatched language payload under an en key is rejected.
            await live_redis.setex(
                f"secscan:ai_cache:{key_en}",
                60,
                ckb_result.model_dump_json(),
            )
            assert await cache.get(session, inp_en) is None
    finally:
        for key in (key_ckb, key_en, key_ar):
            await live_redis.delete(f"secscan:ai_cache:{key}")
            async with session_factory() as session:
                await session.execute(
                    delete(ai_triage_cache_table).where(
                        ai_triage_cache_table.c.cache_key == key,
                    )
                )
                await session.commit()


# ---------------------------------------------------------------------------
# 6. Clear Ollama Diagnostic Warning When Unreachable
# ---------------------------------------------------------------------------


async def test_ollama_unreachable_logs_clear_diagnostic_with_host_hint() -> None:
    def _refused_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    provider = OllamaProvider(
        base_url="http://host.docker.internal:11434",
        model_name="qwen2.5:7b-instruct",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_refused_handler)),
    )

    with structlog.testing.capture_logs() as cap_logs:
        available = await provider.is_available()

    assert available is False
    warnings = [
        entry
        for entry in cap_logs
        if entry.get("event") == "ollama_unreachable_falling_back"
    ]
    assert len(warnings) == 1
    assert warnings[0]["base_url"] == "http://host.docker.internal:11434"
    assert warnings[0]["model"] == "qwen2.5:7b-instruct"
    assert "OLLAMA_HOST=0.0.0.0" in str(warnings[0].get("hint", ""))
