"""Build #25 Pillar 2 Red-Team: CWE-1236 CSV Injection, /.well-known SSRF/Bomb & ILIKE Fuzz."""

import csv
import io
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.guardrails.http_verify import HttpxWellKnownVerifier
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import Asset, Domain, Finding, Organization, OrganizationMember
from app.services.export_service import sanitize_csv_cell

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _StaticPublicResolver:
    async def resolve_ips(self, hostname: str) -> list[str]:
        _ = hostname
        return ["93.184.216.34"]


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID,
) -> FastAPI:
    base = get_settings()
    settings = Settings(
        env="development",
        app_name="SecScan-RedTeam",
        log_level="WARNING",
        redis_url=RedisDsn(str(base.redis_url)),
        database_url=PostgresDsn(str(base.database_url)),
        jwt_dev_bypass=False,
        ip_hash_salt=base.ip_hash_salt,
        channel_encryption_key=_TEST_AES_KEY,
    )
    app = create_app(settings=settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


# ---------------------------------------------------------------------------
# 1. CWE-1236 CSV Formula Injection Matrix (Including Whitespace & Newline Bypasses)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "=cmd|' /C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(1+1)",
        '\t=HYPERLINK("http://evil.com","click")',
        "\r\n=1+1",
        "   =1+1",
        "\n=1+1",
        "\u00a0=1+1",
    ],
)
def test_redteam_sanitize_csv_cell_neutralizes_all_formula_vectors(payload: str) -> None:
    sanitized = sanitize_csv_cell(payload)
    assert sanitized.startswith("'"), f"Formula payload was NOT neutralized: {payload!r}"


async def test_redteam_csv_export_neutralizes_hostile_finding_fields(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    admin_id = uuid.uuid4()
    slug = f"csv-rt-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    hostile_payloads = [
        "=cmd|' /C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(1+1)",
        '\t=HYPERLINK("http://evil.com","click")',
        "\r\n=1+1",
        "   =1+1",
        "\n=1+1",
    ]

    async with session_factory() as session:
        org = Organization(name="CSV RedTeam Org", slug=slug, plan_tier="pro")
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"))
        domain = Domain(
            organization_id=org.id,
            hostname=f"{slug}.example.com",
            verification_token=f"secscan-verify={'f' * 64}",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.flush()

        for idx, payload in enumerate(hostile_payloads):
            session.add(
                Finding(
                    organization_id=org.id,
                    domain_id=domain.id,
                    fingerprint=f"csv-{idx}-{uuid.uuid4().hex}",
                    normalized_target=payload,
                    plugin_id="passive_http_hygiene",
                    title=payload,
                    severity="high",
                    status="open",
                    remediation_summary=payload,
                    suppression_reason=payload,
                    evidence={"location": payload},
                )
            )
        await session.commit()
        org_id = org.id
        domain_id = domain.id

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "csv"},
            )
        assert resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(resp.text)))
        assert len(rows) == len(hostile_payloads)
        for row in rows:
            for col in ("title", "affected_url", "ai_summary"):
                val = row[col]
                assert val.startswith("'"), f"Unneutralized CSV cell in {col}: {val!r}"
    finally:
        async with session_factory() as session:
            await session.execute(delete(Organization).where(Organization.id == org_id))
            await session.commit()


# ---------------------------------------------------------------------------
# 2. API HTTP /.well-known SSRF Redirect, HTML Spoof, 16 KiB Bomb & CT Compare
# ---------------------------------------------------------------------------


async def test_redteam_api_well_known_blocks_ssrf_redirects_html_and_16kib_bomb() -> None:
    expected_token = f"secscan-verify={'a' * 64}"

    # 2a. 302 redirect to AWS IMDS metadata endpoint -> blocked (follow_redirects=False)
    def _imds_redirect(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    v_imds = HttpxWellKnownVerifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(_imds_redirect),
    )
    res_imds = await v_imds.verify_token("target.example.com", expected_token)
    assert res_imds.verified is False
    assert res_imds.reason == "redirect_not_allowed"

    # 2b. 301 redirect to IPv4-mapped IPv6 loopback -> blocked
    def _ipv6_redirect(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            301,
            headers={"Location": "http://[::ffff:127.0.0.1]/"},
        )

    v_ipv6 = HttpxWellKnownVerifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(_ipv6_redirect),
    )
    res_ipv6 = await v_ipv6.verify_token("target.example.com", expected_token)
    assert res_ipv6.verified is False
    assert res_ipv6.reason == "redirect_not_allowed"

    # 2c. 200 OK text/html with token hidden inside HTML comment -> rejected
    def _html_comment(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            content=f"<html><!--\n{expected_token}\n--></html>".encode(),
        )

    v_html = HttpxWellKnownVerifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(_html_comment),
    )
    res_html = await v_html.verify_token("target.example.com", expected_token)
    assert res_html.verified is False
    assert res_html.reason == "html_content_type_rejected"

    # 2d. Streamed 16 KiB plain-text response (> 4 KiB cap) -> stopped early and rejected!
    chunks_yielded = 0

    class _CountingBombStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            nonlocal chunks_yielded
            # First chunk contains valid token; remaining 15 KiB exceeds 4 KiB cap!
            chunks_yielded += 1
            yield (expected_token + "\n" + "X" * 950).encode("ascii")
            for _ in range(15):
                chunks_yielded += 1
                yield b"Y" * 1024

    def _bomb_handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            stream=_CountingBombStream(),
        )

    v_bomb = HttpxWellKnownVerifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(_bomb_handler),
    )
    res_bomb = await v_bomb.verify_token("target.example.com", expected_token)
    assert res_bomb.verified is False
    assert res_bomb.reason == "response_too_large"
    assert chunks_yielded < 10  # Stopped streaming immediately past 4 KiB cap

    # 2e. Off-by-one token mismatch -> rejected via constant-time compare
    wrong_token = f"secscan-verify={'a' * 63}b"

    def _mismatch_handler(request: httpx.Request) -> httpx.Response:
        _ = request
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            content=(wrong_token + "\n").encode("ascii"),
        )

    v_mismatch = HttpxWellKnownVerifier(
        host_resolver=_StaticPublicResolver(),
        transport=httpx.MockTransport(_mismatch_handler),
    )
    res_mismatch = await v_mismatch.verify_token("target.example.com", expected_token)
    assert res_mismatch.verified is False
    assert res_mismatch.reason == "token_mismatch"


# ---------------------------------------------------------------------------
# 3. ILIKE Wildcard Injection & Malformed Cursor Fuzzing (Zero 500s!)
# ---------------------------------------------------------------------------


async def test_redteam_ilike_wildcard_escaping_and_malformed_cursor_fuzzing(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    admin_id = uuid.uuid4()
    slug = f"fuzz-rt-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(name="Fuzz RedTeam Org", slug=slug, plan_tier="pro")
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"))
        domain = Domain(
            organization_id=org.id,
            hostname=f"{slug}.example.com",
            verification_token=f"secscan-verify={'e' * 64}",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.flush()
        session.add(
            Asset(
                organization_id=org.id,
                domain_id=domain.id,
                asset_type="http_service",
                value=f"https://plain.{slug}.example.com",
                is_active=True,
            )
        )
        await session.commit()
        org_id = org.id
        domain_id = domain.id

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            # ILIKE wildcards %, _, and SQLi probe must NOT match plain hostname
            for hostile_q in ("%", "_", "' OR 1=1 --"):
                r = await client.get(
                    f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                    params={"q": hostile_q},
                )
                assert r.status_code == 200
                assert r.json()["items"] == [], f"Wildcard/SQLi query {hostile_q!r} leaked assets!"

            # Malformed cursors across assets, findings, and audit-logs -> clean 422, NEVER 500
            bad_cursors = ("!!!not-valid-base64!!!", "eyJ0ZXN0IjoxfQ==")
            cursor_endpoints = [
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
                f"/api/v1/orgs/{org_id}/audit-logs",
            ]
            for endpoint in cursor_endpoints:
                for bad_cursor in bad_cursors:
                    r_bad = await client.get(endpoint, params={"cursor": bad_cursor})
                    assert r_bad.status_code in {400, 422}, (
                        f"Malformed cursor on {endpoint} returned {r_bad.status_code}"
                    )
                    assert r_bad.headers["content-type"].startswith("application/problem+json")
    finally:
        async with session_factory() as session:
            await session.execute(delete(Organization).where(Organization.id == org_id))
            await session.commit()
