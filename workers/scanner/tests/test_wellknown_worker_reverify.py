"""Tests for Worker Phase 0 http_well_known INV-01 parity & expiry enforcement (Build #19)."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.config import get_worker_settings
from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    PluginContext,
    PluginResult,
)
from scanner_worker.db import (
    create_worker_engine,
    create_worker_session_factory,
    scan_jobs_table,
)
from scanner_worker.guardrails import (
    WELL_KNOWN_MAX_BYTES,
    WELL_KNOWN_PATH,
    HttpxWellKnownReverifier,
    SSRFBlockedError,
)
from scanner_worker.worker import run_scan_job


class _StubHostResolver:
    def __init__(self, ips_by_host: dict[str, list[str]]) -> None:
        self._ips_by_host = ips_by_host

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips_by_host.get(hostname, ["93.184.216.34"]))


class _NoOpScanPlugin(BaseScannerPlugin):
    plugin_id = "noop_probe"
    version = "1.0.0"
    execution_phase = "scan"
    timeout_seconds = 5.0

    async def run(self, ctx: PluginContext) -> PluginResult:
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(
                DiscoveredAsset(
                    asset_type="http_service",
                    value=f"https://{ctx.hostname}",
                    ip_addresses=ctx.resolved_ips,
                    ports=(443,),
                ),
            ),
            findings=(),
            duration_ms=5,
        )


class _ChunkedByteStream(httpx.AsyncByteStream):
    def __init__(self, chunk: bytes, count: int) -> None:
        self._chunk = chunk
        self._count = count
        self.chunks_yielded = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._count):
            self.chunks_yielded += 1
            yield self._chunk

    async def aclose(self) -> None:
        return None


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_worker_settings()
    engine = create_worker_engine(settings, use_null_pool=True)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


async def _seed_well_known_scan(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    hostname: str,
    token: str,
    verification_method: str = "http_well_known",
    is_verified: bool = True,
    expires_delta: timedelta | None = timedelta(days=90),
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)
    expires_at = (now + expires_delta) if expires_delta is not None else None

    async with session_factory() as session:
        await session.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, :name, :slug)"),
            {"id": org_id, "name": "WK Worker Org", "slug": f"wk-{org_id.hex[:10]}"},
        )
        await session.execute(
            text(
                "INSERT INTO domains (id, organization_id, hostname, verification_token, "
                "verification_method, is_verified, verified_at, verification_expires_at) "
                "VALUES (:id, :org_id, :hostname, :token, :method, :verified, :vat, :exp)"
            ),
            {
                "id": domain_id,
                "org_id": org_id,
                "hostname": hostname,
                "token": token,
                "method": verification_method,
                "verified": is_verified,
                "vat": now if is_verified else None,
                "exp": expires_at,
            },
        )
        await session.execute(
            text(
                "INSERT INTO scan_jobs (id, organization_id, domain_id, trigger_type, status) "
                "VALUES (:id, :org_id, :domain_id, 'manual', 'queued')"
            ),
            {"id": scan_id, "org_id": org_id, "domain_id": domain_id},
        )
        await session.commit()
    return (org_id, domain_id, scan_id)


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(text("DELETE FROM organizations WHERE id = :id"), {"id": org_id})
        await session.commit()


# ---------------------------------------------------------------------------
# Unit Tests: Worker HttpxWellKnownReverifier (ADR-007, INV-01, INV-10)
# ---------------------------------------------------------------------------


async def test_worker_reverifier_exact_token_and_ascii_str_sni() -> None:
    expected = "secscan-verify=" + "a" * 64
    seen_sni: list[object] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_sni.append(request.extensions.get("sni_hostname"))
        assert request.url.path == WELL_KNOWN_PATH
        assert request.url.host == "93.184.216.34"
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            content=f"{expected}\n".encode(),
        )

    reverifier = HttpxWellKnownReverifier(
        host_resolver=_StubHostResolver({"ok.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await reverifier.verify_token("ok.example.com", expected)
    assert res.verified is True
    assert seen_sni == ["ok.example.com"]
    assert isinstance(seen_sni[0], str)


async def test_worker_reverifier_rejects_html_content_type() -> None:
    expected = "secscan-verify=" + "b" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            content=f"<html>{expected}</html>".encode(),
        )

    reverifier = HttpxWellKnownReverifier(
        host_resolver=_StubHostResolver({"html.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await reverifier.verify_token("html.example.com", expected)
    assert res.verified is False
    assert res.reason == "html_content_type_rejected"


async def test_worker_reverifier_rejects_cross_host_redirect() -> None:
    expected = "secscan-verify=" + "c" * 64

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "https://evil.example/.well-known/secscan-verify.txt"},
        )

    reverifier = HttpxWellKnownReverifier(
        host_resolver=_StubHostResolver({"redir.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await reverifier.verify_token("redir.example.com", expected)
    assert res.verified is False
    assert res.reason == "redirect_not_allowed"


async def test_worker_reverifier_allows_same_host_http_to_https_upgrade() -> None:
    expected = "secscan-verify=" + "d" * 64
    attempts = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ConnectError("TLS unavailable initially")
        if attempts == 2:
            assert request.url.scheme == "http"
            return httpx.Response(
                308,
                headers={"Location": "https://upg.example.com/.well-known/secscan-verify.txt"},
            )
        assert request.url.scheme == "https"
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            content=expected.encode(),
        )

    reverifier = HttpxWellKnownReverifier(
        host_resolver=_StubHostResolver({"upg.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(_handler),
    )
    res = await reverifier.verify_token("upg.example.com", expected)
    assert res.verified is True
    assert attempts == 3


@pytest.mark.parametrize("private_ip", ["127.0.0.1", "169.254.169.254", "::ffff:169.254.169.254"])
async def test_worker_reverifier_blocks_private_and_imds_ips(private_ip: str) -> None:
    expected = "secscan-verify=" + "e" * 64
    reverifier = HttpxWellKnownReverifier(
        host_resolver=_StubHostResolver({"ssrf.example.com": [private_ip]}),
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=expected.encode())),
    )
    with pytest.raises(SSRFBlockedError):
        await reverifier.verify_token("ssrf.example.com", expected)


async def test_worker_reverifier_enforces_4kib_stream_cap() -> None:
    expected = "secscan-verify=" + "f" * 64
    stream = _ChunkedByteStream(b"Z" * 1024, 50)
    reverifier = HttpxWellKnownReverifier(
        host_resolver=_StubHostResolver({"cap.example.com": ["93.184.216.34"]}),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                stream=stream,
            )
        ),
    )
    res = await reverifier.verify_token("cap.example.com", expected)
    assert res.verified is False
    assert res.reason == "response_too_large"
    assert stream.chunks_yielded <= (WELL_KNOWN_MAX_BYTES // 1024) + 1


# ---------------------------------------------------------------------------
# Phase 0 Integration Tests: run_scan_job INV-01 Parity
# ---------------------------------------------------------------------------


async def test_phase0_well_known_matching_token_completes_scan(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = get_worker_settings()
    token = "secscan-verify=" + "1" * 64
    host = f"wk-pass-{uuid.uuid4().hex[:8]}.example.com"
    org_id, domain_id, scan_id = await _seed_well_known_scan(
        session_factory,
        hostname=host,
        token=token,
    )

    try:
        resolver = _StubHostResolver({host: ["93.184.216.34"]})
        reverifier = HttpxWellKnownReverifier(
            host_resolver=resolver,
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    headers={"Content-Type": "text/plain"},
                    content=f"{token}\n".encode(),
                )
            ),
        )
        ctx: dict[str, Any] = {
            "settings": settings,
            "session_factory": session_factory,
            "plugins": (_NoOpScanPlugin(),),
            "host_resolver": resolver,
            "well_known_reverifier": reverifier,
        }
        outcome = await run_scan_job(
            ctx,
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "completed"
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_phase0_well_known_wrong_token_fails_closed(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = get_worker_settings()
    token = "secscan-verify=" + "2" * 64
    host = f"wk-fail-{uuid.uuid4().hex[:8]}.example.com"
    org_id, domain_id, scan_id = await _seed_well_known_scan(
        session_factory,
        hostname=host,
        token=token,
    )

    try:
        resolver = _StubHostResolver({host: ["93.184.216.34"]})
        reverifier = HttpxWellKnownReverifier(
            host_resolver=resolver,
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    headers={"Content-Type": "text/plain"},
                    content=b"wrong-token-value\n",
                )
            ),
        )
        ctx: dict[str, Any] = {
            "settings": settings,
            "session_factory": session_factory,
            "plugins": (_NoOpScanPlugin(),),
            "host_resolver": resolver,
            "well_known_reverifier": reverifier,
        }
        outcome = await run_scan_job(
            ctx,
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "failed"
        assert outcome["error_code"] == "WELL_KNOWN_VERIFICATION_FAILED"

        async with session_factory() as session:
            row = (
                await session.execute(
                    select(scan_jobs_table.c.status, scan_jobs_table.c.error_code).where(
                        scan_jobs_table.c.id == scan_id,
                    )
                )
            ).one()
        assert row.status == "failed"
        assert row.error_code == "WELL_KNOWN_VERIFICATION_FAILED"
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_phase0_expired_verification_fails_closed_with_expired_code(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = get_worker_settings()
    token = "secscan-verify=" + "3" * 64
    host = f"wk-exp-{uuid.uuid4().hex[:8]}.example.com"
    org_id, domain_id, scan_id = await _seed_well_known_scan(
        session_factory,
        hostname=host,
        token=token,
        expires_delta=timedelta(hours=-1),
    )

    try:
        ctx: dict[str, Any] = {
            "settings": settings,
            "session_factory": session_factory,
            "plugins": (_NoOpScanPlugin(),),
        }
        outcome = await run_scan_job(
            ctx,
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "failed"
        assert outcome["error_code"] == "DOMAIN_VERIFICATION_EXPIRED"
    finally:
        await _cleanup_org(session_factory, org_id)


async def test_phase0_well_known_private_ip_fails_closed_ssrf_blocked(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = get_worker_settings()
    token = "secscan-verify=" + "4" * 64
    host = f"wk-ssrf-{uuid.uuid4().hex[:8]}.example.com"
    org_id, domain_id, scan_id = await _seed_well_known_scan(
        session_factory,
        hostname=host,
        token=token,
    )

    try:
        ctx: dict[str, Any] = {
            "settings": settings,
            "session_factory": session_factory,
            "plugins": (_NoOpScanPlugin(),),
            "host_resolver": _StubHostResolver({host: ["169.254.169.254"]}),
        }
        outcome = await run_scan_job(
            ctx,
            scan_job_id=str(scan_id),
            organization_id=str(org_id),
            domain_id=str(domain_id),
        )
        assert outcome["status"] == "failed"
        assert outcome["error_code"] == "SSRF_BLOCKED"
    finally:
        await _cleanup_org(session_factory, org_id)
