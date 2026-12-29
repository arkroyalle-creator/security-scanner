"""ARQ scanner worker entrypoint enforcing INV-01, SSRF guardrails, and plugin isolation."""

import asyncio
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, ClassVar, Literal
from uuid import UUID

import structlog
from arq.connections import RedisSettings
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import WorkerSettingsConfig, get_worker_settings
from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    domains_table,
    findings_table,
    scan_jobs_table,
)
from scanner_worker.diff_engine import persist_scan_results
from scanner_worker.guardrails import (
    HostResolverProtocol,
    InvalidHostnameError,
    SSRFBlockedError,
    is_dev_mock_host,
    normalize_and_validate_hostname,
    redact_text,
    resolve_and_validate_host,
)
from scanner_worker.logging import configure_logging, get_logger
from scanner_worker.plugins import DnsHygienePlugin, PassiveHttpHygienePlugin
from scanner_worker.scorer import compute_score_and_summary

logger = get_logger(__name__)


def build_default_plugins() -> tuple[BaseScannerPlugin, ...]:
    """Return the default curated set of non-destructive scanner plugins."""
    return (
        PassiveHttpHygienePlugin(),
        DnsHygienePlugin(),
    )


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
) -> PluginResult:
    started = time.perf_counter()
    try:
        return await asyncio.wait_for(plugin.run(ctx), timeout=plugin.timeout_seconds)
    except TimeoutError:
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning("plugin_timeout", plugin_id=plugin.plugin_id, duration_ms=duration_ms)
        return PluginResult(
            plugin_id=plugin.plugin_id,
            assets=(),
            findings=(),
            duration_ms=duration_ms,
            error=f"Plugin '{plugin.plugin_id}' timed out after {plugin.timeout_seconds:.1f}s.",
        )
    except Exception as exc:
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning(
            "plugin_failed",
            plugin_id=plugin.plugin_id,
            error_type=type(exc).__name__,
            duration_ms=duration_ms,
        )
        return PluginResult(
            plugin_id=plugin.plugin_id,
            assets=(),
            findings=(),
            duration_ms=duration_ms,
            error=redact_text(f"{type(exc).__name__}: {exc}", max_length=300),
        )


async def run_scan_job(
    ctx: dict[str, Any],
    *,
    scan_job_id: str,
    organization_id: str,
    domain_id: str,
) -> dict[str, Any]:
    """Execute a queued security scan job with INV-01, SSRF, plugin isolation, and diffing."""
    job_uuid = UUID(scan_job_id)
    org_uuid = UUID(organization_id)
    domain_uuid = UUID(domain_id)

    settings: WorkerSettingsConfig = ctx.get("settings") or get_worker_settings()
    session_factory: async_sessionmaker[AsyncSession] = ctx["session_factory"]
    plugins: Sequence[BaseScannerPlugin] = ctx.get("plugins") or build_default_plugins()
    host_resolver: HostResolverProtocol | None = ctx.get("host_resolver")

    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        scan_job_id=scan_job_id,
        organization_id=organization_id,
        domain_id=domain_id,
    )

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
            is_expired = expires_at is not None and expires_at <= now_utc
            if not bool(domain_row.is_verified) or is_expired:
                await _fail_scan_job(
                    session,
                    organization_id=org_uuid,
                    scan_job_id=job_uuid,
                    error_code="DOMAIN_NOT_VERIFIED",
                    error_message="Domain ownership verification is missing or expired.",
                )
                return {"status": "failed", "error_code": "DOMAIN_NOT_VERIFIED"}

            # 3. Validate hostname + SSRF check
            raw_hostname = str(domain_row.hostname)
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
                await _fail_scan_job(
                    session,
                    organization_id=org_uuid,
                    scan_job_id=job_uuid,
                    error_code="SSRF_BLOCKED",
                    error_message=str(exc),
                )
                return {"status": "failed", "error_code": "SSRF_BLOCKED"}

            # 4. Transition to running
            await session.execute(
                update(scan_jobs_table)
                .where(
                    scan_jobs_table.c.organization_id == org_uuid,
                    scan_jobs_table.c.id == job_uuid,
                )
                .values(status="running", started_at=now_utc)
            )
            await session.commit()

        # 5. Execute plugins outside DB transaction with per-plugin timeout & isolation
        is_mock = is_dev_mock_host(
            hostname,
            allow_mock_hosts=settings.mock_target_hosts,
            env=settings.env,
        )
        scheme: Literal["https", "http"] = "http" if is_mock else "https"
        port = settings.mock_target_port if is_mock else 443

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
        )

        results = list(
            await asyncio.gather(
                *(_execute_plugin_isolated(plugin, plugin_ctx) for plugin in plugins),
            )
        )

        succeeded_count = sum(1 for res in results if res.error is None)
        is_complete_scan = len(results) > 0 and succeeded_count == len(results)

        all_assets: list[DiscoveredAsset] = []
        all_findings: list[UnifiedFinding] = []
        plugin_errors: list[str] = []
        for res in results:
            all_assets.extend(res.assets)
            all_findings.extend(res.findings)
            if res.error is not None:
                plugin_errors.append(f"{res.plugin_id}: {res.error}")

        # 6. Persist diffs and score currently open findings for the domain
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
            await session.execute(
                update(scan_jobs_table)
                .where(
                    scan_jobs_table.c.organization_id == org_uuid,
                    scan_jobs_table.c.id == job_uuid,
                )
                .values(
                    status=final_status,
                    score=score,
                    findings_summary=summary,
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

        logger.info(
            "scan_job_finished",
            status=final_status,
            score=score,
            diff_stats=diff_stats,
        )
        return {
            "status": final_status,
            "score": score,
            "summary": summary,
            "diff_stats": diff_stats,
        }
    finally:
        structlog.contextvars.clear_contextvars()


async def startup(ctx: dict[str, Any]) -> None:
    """Initialize worker logging, AsyncEngine, and plugin registry on ARQ startup."""
    settings = get_worker_settings()
    configure_logging(settings.log_level)
    engine = create_worker_engine(settings)
    ctx["settings"] = settings
    ctx["db_engine"] = engine
    ctx["session_factory"] = create_worker_session_factory(engine)
    ctx["plugins"] = build_default_plugins()
    logger.info("scanner_worker_started", env=settings.env, max_jobs=settings.worker_max_jobs)


async def shutdown(ctx: dict[str, Any]) -> None:
    """Dispose AsyncEngine cleanly on ARQ shutdown."""
    engine: AsyncEngine | None = ctx.get("db_engine")
    if engine is not None:
        await engine.dispose()
    logger.info("scanner_worker_stopped")


_BOOT_SETTINGS = get_worker_settings()


class WorkerSettings:
    """ARQ worker configuration listening on queue:fast."""

    functions: ClassVar[list[Any]] = [run_scan_job]
    queue_name = "queue:fast"
    redis_settings = RedisSettings.from_dsn(str(_BOOT_SETTINGS.redis_url))
    max_jobs = _BOOT_SETTINGS.worker_max_jobs
    job_timeout = _BOOT_SETTINGS.worker_job_timeout_seconds
    on_startup = startup
    on_shutdown = shutdown
