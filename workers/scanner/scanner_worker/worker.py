"""ARQ scanner worker entrypoint enforcing INV-01, SSRF, plugin isolation, and AI triage."""

import asyncio
import hashlib
import time
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Literal
from urllib.parse import urlsplit
from uuid import UUID

import structlog
from arq.connections import RedisSettings
from arq.cron import cron
from redis.asyncio import Redis
from sqlalchemy import case, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai import (
    AITriageInput,
    AITriagePipeline,
    TwoTierAICache,
    build_ai_provider,
    build_deterministic_fallback,
)
from scanner_worker.ai.base import FindingSeverity, ReportLanguage
from scanner_worker.config import WorkerSettingsConfig, get_worker_settings
from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    domains_table,
    findings_table,
    organizations_table,
    scan_jobs_table,
    scan_reports_table,
)
from scanner_worker.diff_engine import persist_scan_results
from scanner_worker.guardrails import (
    AdaptiveWafRateLimiter,
    AsyncWellKnownReverifier,
    HostResolverProtocol,
    HttpxWellKnownReverifier,
    InvalidHostnameError,
    SSRFBlockedError,
    WafThrottlingAbortError,
    is_dev_mock_host,
    normalize_and_validate_hostname,
    redact_text,
    resolve_and_validate_host,
)
from scanner_worker.logging import configure_logging, get_logger
from scanner_worker.maintenance import (
    acquire_domain_lock,
    reap_stale_scan_jobs,
    release_domain_lock,
    run_org_purge_job,
)
from scanner_worker.metrics import WorkerMetricsRecorder
from scanner_worker.plugins import build_default_plugins
from scanner_worker.reporting import (
    AlertFindingSummary,
    BuiltReportResult,
    ExecutiveReportData,
    LocalFileReportStorage,
    NotificationDispatcher,
    RenderContainmentViolationError,
    ReportFindingEntry,
    ReportStorageBackend,
    ReportStorageProtocol,
    S3CompatibleReportStorage,
    build_executive_pdf,
    build_worker_report_storage,
    compile_html_to_pdf,
    render_report_html,
)
from scanner_worker.scheduler import dispatch_due_scheduled_scans
from scanner_worker.scorer import compute_score_and_summary

logger = get_logger(__name__)


_PHASE_ORDER: tuple[ExecutionPhase, ...] = ("recon", "probe", "scan")


def _merge_discovered_assets(
    assets: Sequence[DiscoveredAsset],
    *,
    discovered_hosts: Sequence[str],
    root_hostname: str,
    tech_stack_map: Mapping[str, Sequence[str]],
    tls_metadata_map: Mapping[str, tuple[str | None, datetime | None]] | None = None,
) -> list[DiscoveredAsset]:
    """Merge duplicate assets and attach fingerprinted tech_stack and TLS metadata."""
    merged: dict[tuple[str, str], DiscoveredAsset] = {}
    root_norm = root_hostname.strip().lower()
    tls_map = tls_metadata_map or {}

    for asset in assets:
        key = (asset.asset_type, asset.value.lower())
        parsed_host = (urlsplit(asset.value).hostname or asset.value).strip().lower()
        extra_tags = tech_stack_map.get(parsed_host) or tech_stack_map.get(root_norm) or ()
        tls_meta = tls_map.get(parsed_host) or (
            tls_map.get(root_norm) if parsed_host == root_norm else None
        )
        tls_issuer = asset.tls_issuer or (tls_meta[0] if tls_meta is not None else None)
        tls_expires = asset.tls_expires_at or (tls_meta[1] if tls_meta is not None else None)

        if key not in merged:
            combined_tags = tuple(
                sorted({t for t in (*asset.tech_stack, *extra_tags) if t})[:10]
            )
            merged[key] = asset.model_copy(
                update={
                    "tech_stack": combined_tags,
                    "tls_issuer": tls_issuer,
                    "tls_expires_at": tls_expires,
                }
            )
        else:
            prev = merged[key]
            combined_ips = tuple(sorted({*prev.ip_addresses, *asset.ip_addresses}))
            combined_ports = tuple(sorted({*prev.ports, *asset.ports}))
            combined_tags = tuple(
                sorted({t for t in (*prev.tech_stack, *asset.tech_stack, *extra_tags) if t})[:10]
            )
            merged[key] = prev.model_copy(
                update={
                    "ip_addresses": combined_ips,
                    "ports": combined_ports,
                    "tech_stack": combined_tags,
                    "http_status": asset.http_status
                    if asset.http_status is not None
                    else prev.http_status,
                    "page_title": asset.page_title or prev.page_title,
                    "tls_issuer": tls_issuer or prev.tls_issuer,
                    "tls_expires_at": tls_expires or prev.tls_expires_at,
                }
            )

    # Ensure every non-root host discovered in Phase 1 recon is persisted as a subdomain asset.
    for host in discovered_hosts:
        clean_host = host.strip().lower()
        if not clean_host or clean_host == root_norm:
            continue
        sub_key = ("subdomain", clean_host)
        tls_meta = tls_map.get(clean_host)
        if sub_key not in merged:
            sub_tags = tuple(sorted({t for t in tech_stack_map.get(clean_host, ()) if t})[:10])
            merged[sub_key] = DiscoveredAsset(
                asset_type="subdomain",
                value=clean_host,
                tech_stack=sub_tags,
                tls_issuer=tls_meta[0] if tls_meta is not None else None,
                tls_expires_at=tls_meta[1] if tls_meta is not None else None,
            )

    return list(merged.values())


def _normalize_report_language(raw: object) -> ReportLanguage:
    if raw == "ar":
        return "ar"
    if raw == "ckb":
        return "ckb"
    return "en"


def _normalize_severity(raw: object) -> FindingSeverity:
    if raw == "critical":
        return "critical"
    if raw == "high":
        return "high"
    if raw == "medium":
        return "medium"
    if raw == "low":
        return "low"
    return "info"


async def _touch_heartbeat(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    organization_id: UUID,
    scan_job_id: UUID,
    metrics: WorkerMetricsRecorder | None = None,
) -> None:
    """Refresh scan_jobs.heartbeat_at between execution phases so the reaper knows we're alive."""
    async with session_factory() as session:
        await session.execute(
            update(scan_jobs_table)
            .where(
                scan_jobs_table.c.organization_id == organization_id,
                scan_jobs_table.c.id == scan_job_id,
                scan_jobs_table.c.status == "running",
            )
            .values(heartbeat_at=datetime.now(UTC))
        )
        await session.commit()
    if metrics is not None:
        await metrics.record_heartbeat(str(scan_job_id))


async def _fail_scan_job(
    session: AsyncSession,
    *,
    organization_id: UUID,
    scan_job_id: UUID,
    error_code: str,
    error_message: str,
) -> None:
    await session.execute(
        update(scan_jobs_table)
        .where(
            scan_jobs_table.c.organization_id == organization_id,
            scan_jobs_table.c.id == scan_job_id,
        )
        .values(
            status="failed",
            error_code=error_code,
            error_message=redact_text(error_message, max_length=500),
            completed_at=datetime.now(UTC),
        )
    )
    await session.commit()


async def _execute_plugin_isolated(
    plugin: BaseScannerPlugin,
    ctx: PluginContext,
    *,
    metrics: WorkerMetricsRecorder | None = None,
) -> PluginResult:
    started = time.perf_counter()
    try:
        result = await asyncio.wait_for(plugin.run(ctx), timeout=plugin.timeout_seconds)
    except WafThrottlingAbortError as exc:
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning(
            "plugin_waf_throttled_aborted",
            plugin_id=plugin.plugin_id,
            host=exc.host,
            current_rps=exc.current_rps,
            consecutive_429=exc.consecutive_429,
            duration_ms=duration_ms,
        )
        if metrics is not None:
            await metrics.record_plugin_execution(plugin.plugin_id, "throttled")
        return PluginResult(
            plugin_id=plugin.plugin_id,
            assets=(),
            findings=(),
            duration_ms=duration_ms,
            error=redact_text(exc.message, max_length=300),
            status="throttled_aborted",
        )
    except TimeoutError:
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning("plugin_timeout", plugin_id=plugin.plugin_id, duration_ms=duration_ms)
        if metrics is not None:
            await metrics.record_plugin_execution(plugin.plugin_id, "timeout")
        return PluginResult(
            plugin_id=plugin.plugin_id,
            assets=(),
            findings=(),
            duration_ms=duration_ms,
            error=f"Plugin '{plugin.plugin_id}' timed out after {plugin.timeout_seconds:.1f}s.",
            status="timeout",
        )
    except Exception as exc:
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning(
            "plugin_failed",
            plugin_id=plugin.plugin_id,
            error_type=type(exc).__name__,
            duration_ms=duration_ms,
        )
        if metrics is not None:
            await metrics.record_plugin_execution(plugin.plugin_id, "error")
        return PluginResult(
            plugin_id=plugin.plugin_id,
            assets=(),
            findings=(),
            duration_ms=duration_ms,
            error=redact_text(f"{type(exc).__name__}: {exc}", max_length=300),
            status="error",
        )
    if metrics is not None:
        outcome: Literal["ok", "error"] = "ok" if result.error is None else "error"
        await metrics.record_plugin_execution(plugin.plugin_id, outcome)
    if result.error is not None and result.status == "ok":
        return PluginResult(
            plugin_id=result.plugin_id,
            assets=result.assets,
            findings=result.findings,
            duration_ms=result.duration_ms,
            error=result.error,
            status="error",
        )
    return result


def _finding_needs_ai_triage(
    *,
    ai_triage: Any,
    remediation_summary: str | None,
    report_language: ReportLanguage,
    live_llm_available: bool,
) -> bool:
    """Return True if an open finding lacks triage, has mismatched language, or can upgrade."""
    if not isinstance(ai_triage, dict) or not ai_triage:
        return True
    if not remediation_summary or not str(remediation_summary).strip():
        return True
    stored_lang = ai_triage.get("language")
    if not isinstance(stored_lang, str) or stored_lang != report_language:
        return True
    stored_source = str(
        ai_triage.get("triage_source") or ai_triage.get("provider") or "",
    ).strip().lower()
    return live_llm_available and stored_source in {"deterministic_fallback", "fallback"}


async def _run_ai_triage_for_scan(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    ai_pipeline: AITriagePipeline,
    organization_id: UUID,
    domain_id: UUID,
    scan_job_id: UUID,
    hostname: str,
    incoming_findings: Sequence[UnifiedFinding],
    discovered_assets: Sequence[DiscoveredAsset],
    tech_stack_map: Mapping[str, Sequence[str]] | None = None,
    max_concurrency: int,
) -> int:
    """Triage new, legacy, language-mismatched, or upgradeable open findings (never fails job)."""
    incoming_by_fp = {finding.fingerprint(): finding for finding in incoming_findings}
    tech_by_asset = {asset.value.lower(): asset.tech_stack for asset in discovered_assets}
    stack_map = tech_stack_map if tech_stack_map is not None else {}
    root_norm = hostname.strip().lower()

    async with session_factory() as session:
        raw_lang = await session.scalar(
            select(organizations_table.c.report_language).where(
                organizations_table.c.id == organization_id,
            )
        )
        report_language = _normalize_report_language(raw_lang)

        open_rows = (
            await session.execute(
                select(
                    findings_table.c.id,
                    findings_table.c.fingerprint,
                    findings_table.c.plugin_id,
                    findings_table.c.title,
                    findings_table.c.severity,
                    findings_table.c.cwe_id,
                    findings_table.c.owasp_category,
                    findings_table.c.normalized_target,
                    findings_table.c.evidence,
                    findings_table.c.remediation_summary,
                    findings_table.c.ai_triage,
                ).where(
                    findings_table.c.organization_id == organization_id,
                    findings_table.c.domain_id == domain_id,
                    findings_table.c.status == "open",
                )
            )
        ).all()

    if not open_rows:
        return 0

    live_llm_available = await ai_pipeline.is_live_provider_ready()
    pending_rows = [
        row
        for row in open_rows
        if _finding_needs_ai_triage(
            ai_triage=row.ai_triage,
            remediation_summary=(
                str(row.remediation_summary) if row.remediation_summary is not None else None
            ),
            report_language=report_language,
            live_llm_available=live_llm_available,
        )
    ]

    if not pending_rows:
        return 0

    semaphore = asyncio.Semaphore(max(1, max_concurrency))

    async def _triage_one(row: Any) -> str:
        finding_id: UUID = row.id
        fp = str(row.fingerprint)
        matched = incoming_by_fp.get(fp)
        evidence = row.evidence if isinstance(row.evidence, dict) else {}
        fallback_target = (
            str(row.normalized_target)
            if row.normalized_target is not None and str(row.normalized_target).strip()
            else hostname
        )
        asset_value = matched.asset_value if matched is not None else fallback_target
        location = matched.location if matched is not None else fallback_target
        if matched is not None:
            check_id = matched.check_id
        else:
            ev_check = evidence.get("check_id") or evidence.get("rule_id")
            check_id = (
                str(ev_check).strip()
                if isinstance(ev_check, str) and ev_check.strip()
                else str(row.plugin_id)
            )
        asset_host = (urlsplit(asset_value).hostname or asset_value).strip().lower()
        merged_tech_tags = tuple(
            sorted(
                {
                    *tech_by_asset.get(asset_value.lower(), ()),
                    *stack_map.get(asset_host, ()),
                    *stack_map.get(root_norm, ()),
                }
            )[:10]
        )

        triage_input = AITriageInput(
            plugin_id=str(row.plugin_id),
            check_id=check_id,
            title=str(row.title),
            severity=_normalize_severity(row.severity),
            asset_value=asset_value,
            location=location,
            cve_ids=(),
            cwe_id=str(row.cwe_id) if row.cwe_id is not None else None,
            owasp_category=str(row.owasp_category) if row.owasp_category is not None else None,
            tech_stack=merged_tech_tags,
            evidence=evidence,
            report_language=report_language,
        )

        async with semaphore:
            async with session_factory() as triage_session:
                try:
                    triage_result = await ai_pipeline.triage_finding(
                        triage_session,
                        triage_input,
                        origin_org_id=organization_id,
                    )
                except Exception as exc:
                    logger.warning(
                        "ai_triage_unexpected_error",
                        finding_id=str(finding_id),
                        error_type=type(exc).__name__,
                    )
                    triage_result = build_deterministic_fallback(triage_input)

                persisted_payload = triage_result.model_dump(mode="json")
                persisted_payload["language"] = report_language

                await triage_session.execute(
                    update(findings_table)
                    .where(
                        findings_table.c.organization_id == organization_id,
                        findings_table.c.id == finding_id,
                    )
                    .values(
                        ai_triage=persisted_payload,
                        remediation_summary=triage_result.remediation_steps[0],
                    )
                )
                await triage_session.commit()
                return str(triage_result.triage_source)

    triage_sources = list(await asyncio.gather(*(_triage_one(row) for row in pending_rows)))
    source_counts = dict(sorted(Counter(triage_sources).items()))
    if "ollama" in source_counts:
        primary_provider = "ollama"
    elif "gemini" in source_counts:
        primary_provider = "gemini"
    elif "cache" in source_counts:
        primary_provider = "cache"
    else:
        primary_provider = "fallback"

    logger.info(
        "ai_triage_completed",
        scan_id=str(scan_job_id),
        provider=primary_provider,
        sources=source_counts,
        language=report_language,
        findings_count=len(triage_sources),
    )
    return len(triage_sources)


async def _build_and_persist_pdf_report(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    report_storage: ReportStorageProtocol,
    storage_backend: ReportStorageBackend | None = None,
    organization_id: UUID,
    domain_id: UUID,
    scan_job_id: UUID,
    hostname: str,
    score: int,
    summary: dict[str, int],
    generated_at: datetime,
) -> BuiltReportResult:
    """Assemble executive report data, render contained PDF off-loop, and upsert scan_reports."""
    severity_order = case(
        (findings_table.c.severity == "critical", 0),
        (findings_table.c.severity == "high", 1),
        (findings_table.c.severity == "medium", 2),
        (findings_table.c.severity == "low", 3),
        else_=4,
    )

    async with session_factory() as session:
        org_row = (
            await session.execute(
                select(
                    organizations_table.c.name,
                    organizations_table.c.plan_tier,
                    organizations_table.c.report_language,
                    organizations_table.c.brand_display_name,
                    organizations_table.c.brand_primary_color,
                    organizations_table.c.brand_logo_data_uri,
                ).where(organizations_table.c.id == organization_id)
            )
        ).first()
        org_name = str(org_row.name) if org_row is not None else "Organization"
        report_language = _normalize_report_language(
            org_row.report_language if org_row is not None else "en",
        )
        is_agency = org_row is not None and str(org_row.plan_tier) == "agency"
        brand_display_name = (
            str(org_row.brand_display_name)
            if is_agency and org_row is not None and org_row.brand_display_name is not None
            else None
        )
        brand_primary_color = (
            str(org_row.brand_primary_color)
            if is_agency and org_row is not None and org_row.brand_primary_color is not None
            else None
        )
        brand_logo_data_uri = (
            str(org_row.brand_logo_data_uri)
            if is_agency and org_row is not None and org_row.brand_logo_data_uri is not None
            else None
        )

        finding_rows = (
            await session.execute(
                select(
                    findings_table.c.title,
                    findings_table.c.severity,
                    findings_table.c.plugin_id,
                    findings_table.c.normalized_target,
                    findings_table.c.cwe_id,
                    findings_table.c.status,
                    findings_table.c.remediation_summary,
                    findings_table.c.ai_triage,
                    findings_table.c.evidence,
                )
                .where(
                    findings_table.c.organization_id == organization_id,
                    findings_table.c.domain_id == domain_id,
                    findings_table.c.status == "open",
                )
                .order_by(severity_order, findings_table.c.first_seen_at.desc())
            )
        ).all()

    report_entries: list[ReportFindingEntry] = []
    for row in finding_rows:
        triage = row.ai_triage if isinstance(row.ai_triage, dict) else {}
        exec_summary = str(
            triage.get("executive_summary")
            or f"Automated security finding detected on {hostname}: {row.title}.",
        )
        business_risk = str(
            triage.get("business_risk")
            or "Unmitigated exposures weaken defense-in-depth and may increase incident risk.",
        )
        raw_steps = triage.get("remediation_steps")
        if isinstance(raw_steps, list) and raw_steps:
            steps = [str(step) for step in raw_steps]
        elif row.remediation_summary:
            steps = [str(row.remediation_summary)]
        else:
            steps = ["Review the finding evidence and apply vendor-recommended hardening."]
        code_snippet = (
            str(triage["code_fix_snippet"])
            if triage.get("code_fix_snippet") is not None
            else None
        )
        report_entries.append(
            ReportFindingEntry(
                title=str(row.title),
                severity=_normalize_severity(row.severity),
                plugin_id=str(row.plugin_id),
                target=str(row.normalized_target or hostname),
                cwe_id=str(row.cwe_id) if row.cwe_id is not None else None,
                status=str(row.status),
                executive_summary=exec_summary,
                business_risk=business_risk,
                remediation_steps=steps,
                code_fix_snippet=code_snippet,
                evidence=row.evidence if isinstance(row.evidence, dict) else {},
            )
        )

    total_open = int(summary.get("total", len(report_entries)))
    if report_language == "ckb":
        overview = (
            f"پشکنینی خۆکاری ئاسایش بۆ دۆمەینی {hostname} بە نمرەی گشتی {score}/100 تەواو بوو "
            f"لەگەڵ {total_open} دۆزراوەی کراوە "
            f"({summary.get('critical', 0)} زۆر بەرز، {summary.get('high', 0)} بەرز، "
            f"{summary.get('medium', 0)} مامناوەند، {summary.get('low', 0)} نزم، "
            f"{summary.get('info', 0)} زانیاری)."
        )
    elif report_language == "ar":
        overview = (
            f"اكتمل التقييم الأمني الآلي للنطاق {hostname} بنتيجة إجمالية {score}/100 "
            f"مع {total_open} ملاحظة مفتوحة "
            f"({summary.get('critical', 0)} حرج، {summary.get('high', 0)} مرتفع، "
            f"{summary.get('medium', 0)} متوسط، {summary.get('low', 0)} منخفض، "
            f"{summary.get('info', 0)} معلوماتي)."
        )
    else:
        overview = (
            f"Automated security assessment for {hostname} completed with an overall security "
            f"score of {score}/100 across {total_open} open finding(s) "
            f"({summary.get('critical', 0)} critical, {summary.get('high', 0)} high, "
            f"{summary.get('medium', 0)} medium, {summary.get('low', 0)} low, "
            f"{summary.get('info', 0)} informational)."
        )

    report_data = ExecutiveReportData(
        organization_id=organization_id,
        organization_name=org_name,
        domain_hostname=hostname,
        scan_job_id=scan_job_id,
        generated_at=generated_at,
        report_language=report_language,
        security_score=score,
        severity_counts=summary,
        executive_overview=overview,
        findings=report_entries,
        brand_display_name=brand_display_name,
        brand_primary_color=brand_primary_color,
        brand_logo_data_uri=brand_logo_data_uri,
    )

    if isinstance(storage_backend, S3CompatibleReportStorage):
        html_doc = render_report_html(report_data)
        pdf_bytes, used_fetcher = await asyncio.to_thread(compile_html_to_pdf, html_doc)
        storage_key = await storage_backend.save_report(
            organization_id,
            scan_job_id,
            pdf_bytes,
        )
        built = BuiltReportResult(
            storage_key=storage_key,
            sha256_hash=hashlib.sha256(pdf_bytes).hexdigest(),
            file_size_bytes=len(pdf_bytes),
            pdf_bytes=pdf_bytes,
            blocked_fetch_attempts=used_fetcher.fetch_attempt_count,
        )
    else:
        built = await asyncio.to_thread(build_executive_pdf, report_data, storage=report_storage)

    async with session_factory() as session:
        upsert_stmt = (
            pg_insert(scan_reports_table)
            .values(
                id=uuid.uuid4(),
                organization_id=organization_id,
                scan_job_id=scan_job_id,
                format="pdf",
                storage_key=built.storage_key,
                sha256_hash=built.sha256_hash,
                file_size_bytes=built.file_size_bytes,
                generated_at=generated_at,
            )
            .on_conflict_do_update(
                constraint="uq_scan_reports_job_format",
                set_={
                    "storage_key": built.storage_key,
                    "sha256_hash": built.sha256_hash,
                    "file_size_bytes": built.file_size_bytes,
                    "generated_at": generated_at,
                },
            )
        )
        await session.execute(upsert_stmt)
        await session.commit()

    return built


async def run_scan_job(
    ctx: dict[str, Any],
    *,
    scan_job_id: str,
    organization_id: str,
    domain_id: str,
) -> dict[str, Any]:
    """Execute a queued security scan job with INV-01, SSRF, plugins, diffing, and AI triage."""
    job_uuid = UUID(scan_job_id)
    org_uuid = UUID(organization_id)
    domain_uuid = UUID(domain_id)

    settings: WorkerSettingsConfig = ctx.get("settings") or get_worker_settings()
    session_factory: async_sessionmaker[AsyncSession] = ctx["session_factory"]
    plugins: Sequence[BaseScannerPlugin] = ctx.get("plugins") or build_default_plugins()
    host_resolver: HostResolverProtocol | None = ctx.get("host_resolver")
    redis_client: Redis | None = ctx.get("redis_client")
    metrics: WorkerMetricsRecorder = ctx.get("metrics") or WorkerMetricsRecorder(redis_client)
    ai_pipeline: AITriagePipeline = ctx.get("ai_pipeline") or AITriagePipeline(
        cache=TwoTierAICache(
            redis_client=redis_client,
            ttl_seconds=settings.ai_cache_ttl_seconds,
        ),
        provider=build_ai_provider(settings),
        metrics=metrics,
    )
    report_storage: ReportStorageProtocol = ctx.get("report_storage") or LocalFileReportStorage(
        Path(settings.reports_dir),
    )
    notifier: NotificationDispatcher = ctx.get("notifier") or NotificationDispatcher(
        channel_encryption_key=settings.channel_encryption_key,
        env=settings.env,
        resend_api_key=settings.resend_api_key,
        resend_from_email=settings.resend_from_email,
        host_resolver=host_resolver,
    )

    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        scan_job_id=scan_job_id,
        organization_id=organization_id,
        domain_id=domain_id,
    )

    lock_acquired = await acquire_domain_lock(
        redis_client,
        domain_id=domain_uuid,
        owner_id=scan_job_id,
    )
    if not lock_acquired:
        logger.warning("scan_job_domain_lock_contended")
        structlog.contextvars.clear_contextvars()
        return {"status": "locked"}

    try:
        async with session_factory() as session:
            # 1. Load tenant-scoped scan_job and domain rows
            job_row = (
                await session.execute(
                    select(scan_jobs_table.c.id, scan_jobs_table.c.status).where(
                        scan_jobs_table.c.organization_id == org_uuid,
                        scan_jobs_table.c.id == job_uuid,
                    )
                )
            ).first()
            if job_row is None:
                logger.warning("scan_job_not_found")
                return {"status": "missing"}
            if str(job_row.status) == "cancelled":
                logger.info("scan_job_already_cancelled")
                return {"status": "cancelled"}

            domain_row = (
                await session.execute(
                    select(
                        domains_table.c.id,
                        domains_table.c.hostname,
                        domains_table.c.verification_token,
                        domains_table.c.verification_method,
                        domains_table.c.is_verified,
                        domains_table.c.verification_expires_at,
                    ).where(
                        domains_table.c.organization_id == org_uuid,
                        domains_table.c.id == domain_uuid,
                    )
                )
            ).first()
            if domain_row is None:
                await _fail_scan_job(
                    session,
                    organization_id=org_uuid,
                    scan_job_id=job_uuid,
                    error_code="DOMAIN_NOT_FOUND",
                    error_message="Target domain not found.",
                )
                return {"status": "failed", "error_code": "DOMAIN_NOT_FOUND"}

            # 2. INV-01 Defense-in-Depth: re-check live verification flag & expiry
            now_utc = datetime.now(UTC)
            expires_at: datetime | None = domain_row.verification_expires_at
            if not bool(domain_row.is_verified):
                await _fail_scan_job(
                    session,
                    organization_id=org_uuid,
                    scan_job_id=job_uuid,
                    error_code="DOMAIN_NOT_VERIFIED",
                    error_message="Domain ownership verification is missing.",
                )
                return {"status": "failed", "error_code": "DOMAIN_NOT_VERIFIED"}

            if expires_at is not None and expires_at <= now_utc:
                await _fail_scan_job(
                    session,
                    organization_id=org_uuid,
                    scan_job_id=job_uuid,
                    error_code="DOMAIN_VERIFICATION_EXPIRED",
                    error_message="Domain ownership verification has expired (90-day window).",
                )
                return {"status": "failed", "error_code": "DOMAIN_VERIFICATION_EXPIRED"}

            # 3. Validate hostname + SSRF check + live /.well-known re-verification parity
            verify_started = time.perf_counter()
            raw_hostname = str(domain_row.hostname)
            verification_method = str(domain_row.verification_method or "dns_txt")
            verification_token = str(domain_row.verification_token)
            try:
                hostname = normalize_and_validate_hostname(
                    raw_hostname,
                    allow_mock_hosts=settings.mock_target_hosts,
                    env=settings.env,
                )
                resolved_ips = await resolve_and_validate_host(
                    hostname,
                    resolver=host_resolver,
                    allow_mock_hosts=settings.mock_target_hosts,
                    env=settings.env,
                )
            except (InvalidHostnameError, SSRFBlockedError) as exc:
                await metrics.record_phase_duration(
                    "verifying_dns",
                    time.perf_counter() - verify_started,
                )
                await _fail_scan_job(
                    session,
                    organization_id=org_uuid,
                    scan_job_id=job_uuid,
                    error_code="SSRF_BLOCKED",
                    error_message=str(exc),
                )
                return {"status": "failed", "error_code": "SSRF_BLOCKED"}

            if verification_method == "http_well_known":
                well_known_reverifier: AsyncWellKnownReverifier = (
                    ctx.get("well_known_reverifier")
                    or HttpxWellKnownReverifier(
                        host_resolver=host_resolver,
                        allow_mock_hosts=settings.mock_target_hosts,
                        env=settings.env,
                    )
                )
                try:
                    wk_res = await well_known_reverifier.verify_token(
                        hostname,
                        verification_token,
                        resolved_ips=resolved_ips,
                    )
                except SSRFBlockedError as exc:
                    await metrics.record_phase_duration(
                        "verifying_dns",
                        time.perf_counter() - verify_started,
                    )
                    await _fail_scan_job(
                        session,
                        organization_id=org_uuid,
                        scan_job_id=job_uuid,
                        error_code="SSRF_BLOCKED",
                        error_message=str(exc),
                    )
                    return {"status": "failed", "error_code": "SSRF_BLOCKED"}

                if not wk_res.verified:
                    await metrics.record_phase_duration(
                        "verifying_dns",
                        time.perf_counter() - verify_started,
                    )
                    reason = wk_res.reason or "token_mismatch"
                    await _fail_scan_job(
                        session,
                        organization_id=org_uuid,
                        scan_job_id=job_uuid,
                        error_code="WELL_KNOWN_VERIFICATION_FAILED",
                        error_message=(
                            f"Live /.well-known ownership re-verification failed for "
                            f"'{hostname}' ({reason})."
                        ),
                    )
                    return {"status": "failed", "error_code": "WELL_KNOWN_VERIFICATION_FAILED"}

            await metrics.record_phase_duration(
                "verifying_dns",
                time.perf_counter() - verify_started,
            )

            raw_max_subdomains = await session.scalar(
                select(organizations_table.c.max_subdomains_per_domain).where(
                    organizations_table.c.id == org_uuid,
                )
            )
            max_hosts = max(1, int(raw_max_subdomains or 15))

            # 4. Transition to running, increment attempt_count, and stamp initial heartbeat
            await session.execute(
                update(scan_jobs_table)
                .where(
                    scan_jobs_table.c.organization_id == org_uuid,
                    scan_jobs_table.c.id == job_uuid,
                )
                .values(
                    status="running",
                    started_at=now_utc,
                    heartbeat_at=now_utc,
                    attempt_count=scan_jobs_table.c.attempt_count + 1,
                )
            )
            await session.commit()
            await metrics.record_heartbeat(scan_job_id)

        # 5. Execute plugins outside DB transaction ordered by phase (recon -> probe -> scan)
        is_mock = is_dev_mock_host(
            hostname,
            allow_mock_hosts=settings.mock_target_hosts,
            env=settings.env,
        )
        scheme: Literal["https", "http"] = "http" if is_mock else "https"
        port = settings.mock_target_port if is_mock else 443

        rate_limiter: AdaptiveWafRateLimiter = ctx.get("rate_limiter") or AdaptiveWafRateLimiter(
            host=hostname,
        )

        plugin_ctx = PluginContext(
            scan_job_id=job_uuid,
            organization_id=org_uuid,
            domain_id=domain_uuid,
            hostname=hostname,
            resolved_ips=tuple(resolved_ips),
            scheme=scheme,
            port=port,
            allow_mock_hosts=settings.mock_target_hosts,
            env=settings.env,
            max_hosts=max_hosts,
            discovered_hosts=[hostname],
            tech_stack_map={},
            rate_limiter=rate_limiter,
        )

        results: list[PluginResult] = []
        plugin_statuses: dict[str, str] = {}
        for phase in _PHASE_ORDER:
            phase_plugins = [
                plugin for plugin in plugins if getattr(plugin, "execution_phase", "scan") == phase
            ]
            if not phase_plugins:
                continue
            phase_started = time.perf_counter()
            phase_results = list(
                await asyncio.gather(
                    *(
                        _execute_plugin_isolated(plugin, plugin_ctx, metrics=metrics)
                        for plugin in phase_plugins
                    ),
                )
            )
            await metrics.record_phase_duration(phase, time.perf_counter() - phase_started)
            for plugin, res in zip(phase_plugins, phase_results, strict=True):
                results.append(res)
                plugin_statuses[plugin.name] = res.status

        succeeded_count = sum(1 for res in results if res.error is None)
        is_complete_scan = len(results) > 0 and succeeded_count == len(results)

        raw_assets: list[DiscoveredAsset] = []
        all_findings: list[UnifiedFinding] = []
        plugin_errors: list[str] = []
        for res in results:
            raw_assets.extend(res.assets)
            all_findings.extend(res.findings)
            if res.error is not None:
                plugin_errors.append(f"{res.plugin_id}: {res.error}")

        all_assets = _merge_discovered_assets(
            raw_assets,
            discovered_hosts=plugin_ctx.discovered_hosts,
            root_hostname=hostname,
            tech_stack_map=plugin_ctx.tech_stack_map,
            tls_metadata_map=plugin_ctx.tls_metadata_map,
        )

        # 6. Refresh heartbeat, persist diffs, and commit discovered assets + findings
        await _touch_heartbeat(
            session_factory,
            organization_id=org_uuid,
            scan_job_id=job_uuid,
            metrics=metrics,
        )
        diff_started = time.perf_counter()
        async with session_factory() as session:
            diff_stats = await persist_scan_results(
                session,
                organization_id=org_uuid,
                domain_id=domain_uuid,
                scan_job_id=job_uuid,
                assets=all_assets,
                findings=all_findings,
                is_complete_scan=is_complete_scan,
            )
            await session.commit()
        await metrics.record_phase_duration("diff", time.perf_counter() - diff_started)

        # 7. Refresh heartbeat and run bounded AI triage on open findings (never fails job)
        await _touch_heartbeat(
            session_factory,
            organization_id=org_uuid,
            scan_job_id=job_uuid,
            metrics=metrics,
        )
        triage_started = time.perf_counter()
        triaged_count = 0
        try:
            triaged_count = await _run_ai_triage_for_scan(
                session_factory=session_factory,
                ai_pipeline=ai_pipeline,
                organization_id=org_uuid,
                domain_id=domain_uuid,
                scan_job_id=job_uuid,
                hostname=hostname,
                incoming_findings=all_findings,
                discovered_assets=all_assets,
                tech_stack_map=plugin_ctx.tech_stack_map,
                max_concurrency=settings.ai_max_concurrency,
            )
        except Exception as exc:
            logger.warning("ai_triage_batch_error", error_type=type(exc).__name__)
        await metrics.record_phase_duration("ai_triage", time.perf_counter() - triage_started)

        # 8. Compute final security score and finalize scan_job
        async with session_factory() as session:
            open_severities = [
                str(row[0])
                for row in (
                    await session.execute(
                        select(findings_table.c.severity).where(
                            findings_table.c.organization_id == org_uuid,
                            findings_table.c.domain_id == domain_uuid,
                            findings_table.c.status == "open",
                        )
                    )
                ).all()
            ]
            score, summary = compute_score_and_summary(open_severities)

            if is_complete_scan:
                final_status = "completed"
                error_code: str | None = None
                error_message: str | None = None
            elif succeeded_count > 0:
                final_status = "partial"
                error_code = "PARTIAL_PLUGIN_FAILURE"
                error_message = redact_text("; ".join(plugin_errors), max_length=500)
            else:
                final_status = "failed"
                error_code = "ALL_PLUGINS_FAILED"
                error_message = redact_text("; ".join(plugin_errors), max_length=500)

            completed_at = datetime.now(UTC)
            persisted_summary = {
                **summary,
                "new_findings": diff_stats["detected"],
                "fixed_findings": diff_stats["resolved"],
                "persisting_findings": diff_stats["persisting"],
                "reopened_findings": diff_stats["reopened"],
            }
            await session.execute(
                update(scan_jobs_table)
                .where(
                    scan_jobs_table.c.organization_id == org_uuid,
                    scan_jobs_table.c.id == job_uuid,
                )
                .values(
                    status=final_status,
                    score=score,
                    findings_summary=persisted_summary,
                    error_code=error_code,
                    error_message=error_message,
                    completed_at=completed_at,
                )
            )
            if final_status in {"completed", "partial"}:
                await session.execute(
                    update(domains_table)
                    .where(
                        domains_table.c.organization_id == org_uuid,
                        domains_table.c.id == domain_uuid,
                    )
                    .values(last_security_score=score)
                )
            await session.commit()

        # 9. Refresh heartbeat, build executive PDF report (INV-09), and dispatch notifications
        await _touch_heartbeat(
            session_factory,
            organization_id=org_uuid,
            scan_job_id=job_uuid,
            metrics=metrics,
        )
        report_storage_key: str | None = None
        notification_stats: dict[str, int] = {"delivered": 0, "failed": 0, "skipped": 0}
        if final_status in {"completed", "partial"}:
            pdf_started = time.perf_counter()
            try:
                storage_backend: ReportStorageBackend | None = ctx.get("report_storage_backend")
                built_report = await _build_and_persist_pdf_report(
                    session_factory=session_factory,
                    report_storage=report_storage,
                    storage_backend=storage_backend,
                    organization_id=org_uuid,
                    domain_id=domain_uuid,
                    scan_job_id=job_uuid,
                    hostname=hostname,
                    score=score,
                    summary=summary,
                    generated_at=completed_at,
                )
                report_storage_key = built_report.storage_key
            except RenderContainmentViolationError as exc:
                await metrics.record_pdf_fetch_attempt(1)
                logger.critical(
                    "pdf_render_containment_violation",
                    error=str(exc),
                )
                async with session_factory() as err_session:
                    await err_session.execute(
                        update(scan_jobs_table)
                        .where(
                            scan_jobs_table.c.organization_id == org_uuid,
                            scan_jobs_table.c.id == job_uuid,
                        )
                        .values(
                            error_code="RENDER_CONTAINMENT_VIOLATION",
                            error_message=redact_text(str(exc), max_length=500),
                        )
                    )
                    await err_session.commit()
            except Exception as exc:
                logger.warning(
                    "pdf_report_generation_failed",
                    error_type=type(exc).__name__,
                )
            finally:
                await metrics.record_phase_duration("pdf_render", time.perf_counter() - pdf_started)

            try:
                sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
                top_alert_findings = tuple(
                    AlertFindingSummary(
                        title=f.title,
                        severity=f.severity,
                        affected_url=f.location,
                        cwe_id=f.cwe_id,
                    )
                    for f in sorted(
                        all_findings,
                        key=lambda item: (sev_rank.get(item.severity, 5), item.title),
                    )[:5]
                )
                async with session_factory() as notify_session:
                    notify_org = (
                        await notify_session.execute(
                            select(
                                organizations_table.c.plan_tier,
                                organizations_table.c.report_language,
                                organizations_table.c.brand_display_name,
                                organizations_table.c.brand_primary_color,
                            ).where(organizations_table.c.id == org_uuid)
                        )
                    ).first()
                    notify_lang = _normalize_report_language(
                        notify_org.report_language if notify_org is not None else "en"
                    )
                    notify_is_agency = (
                        notify_org is not None and str(notify_org.plan_tier) == "agency"
                    )
                    notification_stats = await notifier.dispatch_scan_completed(
                        notify_session,
                        organization_id=org_uuid,
                        scan_job_id=job_uuid,
                        domain_hostname=hostname,
                        score=score,
                        findings_summary=summary,
                        new_findings_count=diff_stats.get("detected", 0),
                        reopened_findings_count=diff_stats.get("reopened", 0),
                        resolved_findings_count=diff_stats.get("resolved", 0),
                        top_findings=top_alert_findings,
                        report_language=notify_lang,
                        brand_display_name=(
                            str(notify_org.brand_display_name)
                            if notify_is_agency
                            and notify_org is not None
                            and notify_org.brand_display_name is not None
                            else None
                        ),
                        brand_primary_color=(
                            str(notify_org.brand_primary_color)
                            if notify_is_agency
                            and notify_org is not None
                            and notify_org.brand_primary_color is not None
                            else None
                        ),
                    )
                    await notify_session.commit()
            except Exception as exc:
                logger.warning(
                    "notification_dispatch_error",
                    error_type=type(exc).__name__,
                )

        logger.info(
            "scan_job_finished",
            status=final_status,
            score=score,
            triaged_count=triaged_count,
            diff_stats=diff_stats,
            report_storage_key=report_storage_key,
            notification_stats=notification_stats,
        )
        return {
            "status": final_status,
            "score": score,
            "summary": summary,
            "diff_stats": diff_stats,
            "triaged_count": triaged_count,
            "report_storage_key": report_storage_key,
            "notification_stats": notification_stats,
            "plugin_statuses": plugin_statuses,
        }
    finally:
        await metrics.clear_heartbeat(scan_job_id)
        await release_domain_lock(
            redis_client,
            domain_id=domain_uuid,
            owner_id=scan_job_id,
        )
        structlog.contextvars.clear_contextvars()


async def startup(ctx: dict[str, Any]) -> None:
    """Initialize worker logging, AsyncEngine, Redis, AI triage pipeline, and plugins."""
    settings = get_worker_settings()
    configure_logging(settings.log_level)
    engine = create_worker_engine(settings)
    redis_client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
    )
    metrics = WorkerMetricsRecorder(redis_client)
    ai_cache = TwoTierAICache(
        redis_client=redis_client,
        ttl_seconds=settings.ai_cache_ttl_seconds,
    )
    ai_provider = build_ai_provider(settings)

    ctx["settings"] = settings
    ctx["db_engine"] = engine
    ctx["session_factory"] = create_worker_session_factory(engine)
    ctx["redis_client"] = redis_client
    ctx["metrics"] = metrics
    ctx["ai_pipeline"] = AITriagePipeline(
        cache=ai_cache,
        provider=ai_provider,
        metrics=metrics,
    )
    ctx["report_storage"] = LocalFileReportStorage(Path(settings.reports_dir))
    ctx["report_storage_backend"] = build_worker_report_storage(settings)
    ctx["notifier"] = NotificationDispatcher(
        channel_encryption_key=settings.channel_encryption_key,
        env=settings.env,
        resend_api_key=settings.resend_api_key,
        resend_from_email=settings.resend_from_email,
    )
    ctx["plugins"] = build_default_plugins()
    logger.info(
        "scanner_worker_started",
        env=settings.env,
        max_jobs=settings.worker_max_jobs,
        ai_provider=settings.ai_provider,
    )


async def shutdown(ctx: dict[str, Any]) -> None:
    """Dispose AsyncEngine and close Redis client cleanly on ARQ shutdown."""
    redis_client: Redis | None = ctx.get("redis_client")
    if redis_client is not None:
        await redis_client.aclose()
    engine: AsyncEngine | None = ctx.get("db_engine")
    if engine is not None:
        await engine.dispose()
    logger.info("scanner_worker_stopped")


_BOOT_SETTINGS = get_worker_settings()


class WorkerSettings:
    """ARQ worker configuration listening on queue:fast with reaper & scheduler crons."""

    functions: ClassVar[list[Any]] = [run_scan_job, run_org_purge_job]
    cron_jobs: ClassVar[list[Any]] = [
        cron(reap_stale_scan_jobs, minute=set(range(0, 60, 2))),
        cron(dispatch_due_scheduled_scans, minute=set(range(0, 60, 5))),
    ]
    queue_name = "queue:fast"
    redis_settings = RedisSettings.from_dsn(str(_BOOT_SETTINGS.redis_url))
    max_jobs = _BOOT_SETTINGS.worker_max_jobs
    job_timeout = _BOOT_SETTINGS.worker_job_timeout_seconds
    on_startup = startup
    on_shutdown = shutdown
