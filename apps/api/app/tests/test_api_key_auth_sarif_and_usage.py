"""Integration, RBAC, RLS, SARIF 2.1.0, and Billing/Usage tests (Build #14)."""

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import AuthContext, get_current_user_id
from app.core.config import Settings, get_settings
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.core.security import hash_api_key
from app.db.repositories import api_key_repo
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    ApiKey,
    Asset,
    AuditLog,
    Domain,
    Finding,
    Organization,
    OrganizationMember,
    ScanJob,
)
from app.services.api_key_service import ApiKeyService
from app.services.billing import PLAN_CATALOG, ManualBillingProvider
from app.services.sarif_service import SARIF_SCHEMA_URI, build_sarif_report

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _RecordingScanQueue:
    def __init__(self) -> None:
        self.enqueued: list[dict[str, str]] = []

    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        self.enqueued.append(
            {
                "scan_job_id": str(scan_job_id),
                "organization_id": str(organization_id),
                "domain_id": str(domain_id),
                "queue_name": queue_name,
            }
        )
        return str(scan_job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        self.enqueued.append(
            {
                "purge_job_id": str(purge_job_id),
                "organization_id": str(organization_id),
                "queue_name": queue_name,
            }
        )
        return f"purge:{purge_job_id}"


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


def _test_settings() -> Settings:
    base = get_settings()
    return Settings(
        env="development",
        app_name="SecScan-Test",
        log_level="INFO",
        redis_url=RedisDsn(str(base.redis_url)),
        database_url=PostgresDsn(str(base.database_url)),
        jwt_dev_bypass=False,
        ip_hash_salt=base.ip_hash_salt,
        channel_encryption_key=_TEST_AES_KEY,
    )


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID | None = None,
    queue: _RecordingScanQueue | None = None,
) -> FastAPI:
    app = create_app(settings=_test_settings())
    active_queue = queue if queue is not None else _RecordingScanQueue()

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_scan_queue] = lambda: active_queue
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org_domain_and_scan(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    plan_tier: str = "pro",
    hostname_prefix: str = "ci",
) -> dict[str, uuid.UUID | str]:
    owner_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{hostname_prefix}-{uuid.uuid4().hex[:8]}"
    hostname = f"{slug}.example.com"
    now = datetime.now(UTC)
    ent = PLAN_CATALOG["pro" if plan_tier == "pro" else "free"]

    async with session_factory() as session:
        org = Organization(
            name=f"Org {slug}",
            slug=slug,
            plan_tier=plan_tier,
            max_domains=ent.max_domains,
            max_subdomains_per_domain=ent.max_subdomains_per_domain,
            max_scans_per_month=ent.max_scans_per_month,
            billing_provider="manual",
        )
        session.add(org)
        await session.flush()

        session.add_all(
            [
                OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
                OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
            ]
        )

        domain = Domain(
            organization_id=org.id,
            hostname=hostname,
            verification_token=f"secscan-verify={uuid.uuid4().hex}",
            is_verified=True,
            verified_at=now,
            verification_expires_at=now + timedelta(days=90),
            scan_cadence="weekly",
        )
        session.add(domain)
        await session.flush()

        scan = ScanJob(
            organization_id=org.id,
            domain_id=domain.id,
            trigger_type="manual",
            status="completed",
            score=84,
            findings_summary={
                "new_findings": 2,
                "fixed_findings": 0,
                "persisting_findings": 0,
                "reopened_findings": 0,
            },
            completed_at=now - timedelta(hours=1),
        )
        session.add(scan)
        await session.flush()

        asset = Asset(
            organization_id=org.id,
            domain_id=domain.id,
            asset_type="http_service",
            value=f"https://{hostname}",
            ip_addresses=["93.184.216.34"],
            tech_stack=["nginx", "cloudflare"],
            is_active=True,
        )
        session.add(asset)
        await session.flush()

        finding_open = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            asset_id=asset.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
            normalized_target=f"https://{hostname}/.git/HEAD",
            plugin_id="api_security",
            title="Exposed .git/HEAD Metadata",
            severity="critical",
            status="open",
            cwe_id="CWE-538",
            evidence={
                "check_id": "exposed_git_head",
                "cve_ids": ["CVE-2026-0001"],
                "location": f"https://{hostname}/.git/HEAD",
            },
            ai_triage={"executive_summary": "Restrict public access to .git directories."},
        )
        finding_fp = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            asset_id=asset.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
            normalized_target=f"https://{hostname}/",
            plugin_id="passive_http_hygiene",
            title="Suppressed Banner Header",
            severity="low",
            status="false_positive",
            evidence={"check_id": "server_banner"},
        )
        finding_accepted = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            asset_id=asset.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
            normalized_target=f"https://{hostname}/openapi.json",
            plugin_id="api_security",
            title="Accepted Public OpenAPI Spec",
            severity="medium",
            status="accepted_risk",
            evidence={"check_id": "exposed_openapi_spec"},
        )
        session.add_all([finding_open, finding_fp, finding_accepted])
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "viewer_id": viewer_id,
            "domain_id": domain.id,
            "scan_id": scan.id,
            "hostname": hostname,
        }


async def _create_scoped_key(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    org_id: uuid.UUID,
    owner_id: uuid.UUID,
    scopes: list[str],
    name: str = "CI Runner Key",
) -> tuple[ApiKey, str]:
    settings = _test_settings()
    auth = AuthContext(user_id=owner_id, organization_id=org_id, role="owner")
    async with session_factory() as session:
        service = ApiKeyService(session=session, settings=settings)
        return await service.create_api_key(
            auth,
            name=name,
            scopes=scopes,
            ip_address="127.0.0.1",
        )


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


# ---------------------------------------------------------------------------
# 1. Scoped X-API-Key Machine Authentication Tests (§5.1, INV-02)
# ---------------------------------------------------------------------------


async def test_api_key_triggers_domain_scan_default_api_trigger_and_audits(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        key_rec, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["scans:trigger"],
        )
        queue = _RecordingScanQueue()
        app = _build_app(db_engine, session_factory, queue=queue)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                headers={"X-API-Key": plaintext},
            )

        assert resp.status_code == 202
        body = resp.json()
        assert body["trigger_type"] == "api"
        assert body["status"] == "queued"
        assert len(queue.enqueued) == 1

        async with session_factory() as verify_sess:
            refreshed = (
                await verify_sess.execute(select(ApiKey).where(ApiKey.id == key_rec.id))
            ).scalar_one()
            assert refreshed.last_used_at is not None

            used_logs = list(
                (
                    await verify_sess.execute(
                        select(AuditLog).where(
                            AuditLog.organization_id == org_id,
                            AuditLog.action == "api_key.used",
                            AuditLog.resource_id == key_rec.id,
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(used_logs) == 1
            meta = used_logs[0].event_metadata
            assert meta["key_prefix"] == key_rec.key_prefix
            assert meta["scope"] == "scans:trigger"
            assert plaintext not in json.dumps(meta)
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_api_key_triggers_domain_scan_with_github_action_header(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        _key, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["scans:trigger"],
        )
        app = _build_app(db_engine, session_factory)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                headers={
                    "X-API-Key": plaintext,
                    "X-SecScan-Trigger": "github_action",
                    "Idempotency-Key": "github-999-1",
                },
            )

        assert resp.status_code == 202
        assert resp.json()["trigger_type"] == "github_action"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_api_key_triggers_legacy_scans_endpoint_with_api_trigger(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        _key, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["scans:trigger"],
        )
        app = _build_app(db_engine, session_factory)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/scans",
                headers={"X-API-Key": plaintext},
                json={"domain_id": str(domain_id)},
            )

        assert resp.status_code == 202
        assert resp.json()["trigger_type"] == "api"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_api_key_findings_read_reads_findings_assets_trends_scans_and_sarif(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    scan_id = seed["scan_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(scan_id, uuid.UUID)

    try:
        _key, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["findings:read"],
        )
        app = _build_app(db_engine, session_factory)
        headers = {"X-API-Key": plaintext}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_findings = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
                headers=headers,
            )
            r_assets = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                headers=headers,
            )
            r_trends = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends",
                headers=headers,
            )
            r_scan = await client.get(
                f"/api/v1/orgs/{org_id}/scans/{scan_id}",
                headers=headers,
            )
            r_dom_scans = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                headers=headers,
            )
            r_sarif = await client.get(
                f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.sarif",
                headers=headers,
            )

        assert r_findings.status_code == 200
        assert len(r_findings.json()["items"]) == 3
        assert r_assets.status_code == 200
        assert len(r_assets.json()["items"]) == 1
        assert r_trends.status_code == 200
        assert r_trends.json()["current_score"] == 84
        assert r_scan.status_code == 200
        assert r_dom_scans.status_code == 200
        assert r_sarif.status_code == 200
        assert r_sarif.headers["content-type"].startswith("application/sarif+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_api_key_missing_required_scope_returns_rfc7807_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    scan_id = seed["scan_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)
    assert isinstance(scan_id, uuid.UUID)

    try:
        _k1, read_only_key = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["findings:read"],
            name="Read Only Key",
        )
        _k2, trigger_only_key = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["scans:trigger"],
            name="Trigger Only Key",
        )
        app = _build_app(db_engine, session_factory)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_trigger = await client.post(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                headers={"X-API-Key": read_only_key},
            )
            assert r_trigger.status_code == 403
            assert r_trigger.headers["content-type"].startswith("application/problem+json")
            assert "scans:trigger" in r_trigger.json()["detail"]

            for path in (
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets",
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/trends",
                f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.sarif",
            ):
                r_denied = await client.get(path, headers={"X-API-Key": trigger_only_key})
                assert r_denied.status_code == 403
                assert r_denied.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_revoked_api_key_rejected_with_rfc7807_401(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        key_rec, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["scans:trigger", "findings:read"],
        )
        auth = AuthContext(user_id=owner_id, organization_id=org_id, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            await svc.revoke_api_key(auth, key_id=key_rec.id, ip_address="127.0.0.1")

        app = _build_app(db_engine, session_factory)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r1 = await client.post(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/scans",
                headers={"X-API-Key": plaintext},
            )
            r2 = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
                headers={"X-API-Key": plaintext},
            )

        assert r1.status_code == 401
        assert r1.headers["content-type"].startswith("application/problem+json")
        assert r2.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize(
    "bad_key",
    [
        "",
        "   ",
        "not-a-valid-secscan-key",
        "secscan_" + "k_" + ("a" * 300),
    ],
)
async def test_invalid_and_oversized_api_keys_rejected_with_401(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    bad_key: str,
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
                headers={"X-API-Key": bad_key},
            )
        assert resp.status_code == 401
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_cross_tenant_api_key_rejected_with_401_zero_leak(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_domain_and_scan(session_factory, hostname_prefix="org-a")
        seed_b = await _seed_org_domain_and_scan(session_factory, hostname_prefix="org-b")
        org_a = seed_a["org_id"]
        owner_a = seed_a["owner_id"]
        org_b = seed_b["org_id"]
        dom_b = seed_b["domain_id"]
        scan_b = seed_b["scan_id"]
        assert isinstance(org_a, uuid.UUID)
        assert isinstance(owner_a, uuid.UUID)
        assert isinstance(org_b, uuid.UUID)
        assert isinstance(dom_b, uuid.UUID)
        assert isinstance(scan_b, uuid.UUID)
        org_ids.extend([org_a, org_b])

        _key_a, plaintext_a = await _create_scoped_key(
            session_factory,
            org_id=org_a,
            owner_id=owner_a,
            scopes=["scans:trigger", "scans:read", "findings:read", "reports:read"],
        )
        app = _build_app(db_engine, session_factory)
        headers = {"X-API-Key": plaintext_a}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            for path in (
                f"/api/v1/orgs/{org_b}/domains/{dom_b}/findings",
                f"/api/v1/orgs/{org_b}/domains/{dom_b}/assets",
                f"/api/v1/orgs/{org_b}/domains/{dom_b}/trends",
                f"/api/v1/orgs/{org_b}/scans/{scan_b}",
                f"/api/v1/orgs/{org_b}/scans/{scan_b}/report.sarif",
            ):
                resp = await client.get(path, headers=headers)
                assert resp.status_code == 401
                assert resp.headers["content-type"].startswith("application/problem+json")

            r_post = await client.post(
                f"/api/v1/orgs/{org_b}/domains/{dom_b}/scans",
                headers=headers,
            )
            assert r_post.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize(
    ("method", "path_suffix", "json_body"),
    [
        ("DELETE", "", None),
        ("POST", "/api-keys", {"name": "Escalated Key", "scopes": ["findings:read"]}),
        ("GET", "/api-keys", None),
        ("PATCH", "/settings", {"report_language": "ckb"}),
        (
            "POST",
            "/notification-channels",
            {
                "name": "Bad Channel",
                "channel_type": "email",
                "config": {"email": "sec@example.com"},
            },
        ),
    ],
)
async def test_api_key_rejected_on_human_only_endpoints(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    method: str,
    path_suffix: str,
    json_body: dict[str, object] | None,
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)

    try:
        _key, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=[
                "scans:trigger",
                "scans:read",
                "findings:read",
                "findings:write",
                "domains:read",
                "reports:read",
            ],
        )
        app = _build_app(db_engine, session_factory)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.request(
                method,
                f"/api/v1/orgs/{org_id}{path_suffix}",
                headers={"X-API-Key": plaintext},
                json=json_body,
            )

        assert resp.status_code in (401, 403)
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_bearer_api_key_header_works_on_machine_route_and_blocked_on_human_route(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        _key, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["findings:read"],
        )
        app = _build_app(db_engine, session_factory)
        auth_headers = {"Authorization": f"Bearer {plaintext}"}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_ok = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
                headers=auth_headers,
            )
            r_blocked = await client.delete(
                f"/api/v1/orgs/{org_id}",
                headers=auth_headers,
            )

        assert r_ok.status_code == 200
        assert r_blocked.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, [org_id])


# ---------------------------------------------------------------------------
# 2. OASIS SARIF 2.1.0 Export Tests
# ---------------------------------------------------------------------------


def test_sarif_builder_pure_structure_dedup_levels_and_fingerprints() -> None:
    org_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    f1 = Finding(
        organization_id=org_id,
        domain_id=domain_id,
        fingerprint="a" * 64,
        normalized_target="https://app.example.com/.git/HEAD",
        plugin_id="api_security",
        title="Exposed .git/HEAD",
        severity="critical",
        status="open",
        cwe_id="CWE-538",
        evidence={"check_id": "exposed_git_head", "cve_ids": ["CVE-2026-1234"]},
        ai_triage={"executive_summary": "Block public .git paths immediately."},
    )
    f2 = Finding(
        organization_id=org_id,
        domain_id=domain_id,
        fingerprint="b" * 64,
        normalized_target="https://api.example.com/.git/HEAD",
        plugin_id="api_security",
        title="Exposed .git/HEAD",
        severity="high",
        status="open",
        cwe_id="CWE-538",
        evidence={"check_id": "exposed_git_head"},
    )
    f3 = Finding(
        organization_id=org_id,
        domain_id=domain_id,
        fingerprint="c" * 64,
        normalized_target="https://app.example.com/",
        plugin_id="passive_http_hygiene",
        title="Missing CSP Header",
        severity="medium",
        status="open",
        evidence={"check_id": "missing_csp"},
    )
    f4 = Finding(
        organization_id=org_id,
        domain_id=domain_id,
        fingerprint="d" * 64,
        normalized_target=None,
        plugin_id="dns_hygiene",
        title="Missing CAA Record",
        severity="info",
        status="open",
        evidence={"check_id": "missing_caa"},
    )
    f_suppressed = Finding(
        organization_id=org_id,
        domain_id=domain_id,
        fingerprint="e" * 64,
        plugin_id="dns_hygiene",
        title="Suppressed Record",
        severity="low",
        status="false_positive",
        evidence={"check_id": "suppressed_check"},
    )

    sarif = build_sarif_report(
        [f1, f2, f3, f4, f_suppressed],
        default_uri="https://app.example.com",
    )

    assert sarif["$schema"] == SARIF_SCHEMA_URI
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "SecScan AI"
    assert driver["version"] == "1.0.0"

    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    # f1 and f2 share api_security/exposed_git_head -> deduplicated to 3 sorted rules!
    assert rule_ids == [
        "api_security/exposed_git_head",
        "dns_hygiene/missing_caa",
        "passive_http_hygiene/missing_csp",
    ]
    assert rules[0]["properties"]["security-severity"] == "9.5"
    assert "CWE-538" in rules[0]["properties"]["tags"]
    assert rules[1]["properties"]["security-severity"] == "0.5"
    assert rules[2]["properties"]["security-severity"] == "5.0"

    results = run["results"]
    assert len(results) == 4
    assert results[0]["level"] == "error"
    assert results[0]["partialFingerprints"]["primaryLocationLineHash"] == "a" * 64
    assert "Block public .git paths immediately." in results[0]["message"]["text"]
    assert results[0]["properties"]["cve_ids"] == ["CVE-2026-1234"]
    assert results[2]["level"] == "warning"
    assert results[3]["level"] == "note"
    assert (
        results[3]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "https://app.example.com"
    )


async def test_sarif_endpoint_returns_valid_sarif_and_include_suppressed_toggle(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    scan_id = seed["scan_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(scan_id, uuid.UUID)

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_default = await client.get(f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.sarif")
            r_all = await client.get(
                f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.sarif",
                params={"include_suppressed": "true"},
            )

        assert r_default.status_code == 200
        assert r_default.headers["content-type"] == "application/sarif+json; charset=utf-8"
        assert f'filename="secscan-{scan_id}.sarif"' in r_default.headers["content-disposition"]

        doc_default = r_default.json()
        assert doc_default["version"] == "2.1.0"
        assert len(doc_default["runs"][0]["results"]) == 1
        assert doc_default["runs"][0]["results"][0]["properties"]["severity"] == "critical"

        doc_all = r_all.json()
        assert len(doc_all["runs"][0]["results"]) == 3
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("pending_status", ["queued", "running", "failed"])
async def test_sarif_endpoint_incomplete_scan_returns_rfc7807_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    pending_status: str,
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    viewer_id = seed["viewer_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    try:
        async with session_factory() as session:
            incomplete = ScanJob(
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status=pending_status,
            )
            session.add(incomplete)
            await session.commit()
            scan_id = incomplete.id

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.sarif")

        assert resp.status_code == 409
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_sarif_endpoint_cross_tenant_and_missing_scan_returns_rfc7807_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_domain_and_scan(session_factory, hostname_prefix="sarif-a")
        seed_b = await _seed_org_domain_and_scan(session_factory, hostname_prefix="sarif-b")
        org_a = seed_a["org_id"]
        scan_a = seed_a["scan_id"]
        org_b = seed_b["org_id"]
        viewer_b = seed_b["viewer_id"]
        assert isinstance(org_a, uuid.UUID)
        assert isinstance(scan_a, uuid.UUID)
        assert isinstance(org_b, uuid.UUID)
        assert isinstance(viewer_b, uuid.UUID)
        org_ids.extend([org_a, org_b])

        app_b = _build_app(db_engine, session_factory, actor_user_id=viewer_b)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client:
            r_cross = await client.get(f"/api/v1/orgs/{org_b}/scans/{scan_a}/report.sarif")
            r_missing = await client.get(
                f"/api/v1/orgs/{org_b}/scans/{uuid.uuid4()}/report.sarif"
            )

        assert r_cross.status_code == 404
        assert r_cross.headers["content-type"].startswith("application/problem+json")
        assert r_missing.status_code == 404
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_sarif_endpoint_accepts_reports_read_scope(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    scan_id = seed["scan_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(scan_id, uuid.UUID)

    try:
        _key, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["reports:read"],
        )
        app = _build_app(db_engine, session_factory)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/scans/{scan_id}/report.sarif",
                headers={"X-API-Key": plaintext},
            )
        assert resp.status_code == 200
        assert resp.json()["version"] == "2.1.0"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


# ---------------------------------------------------------------------------
# 3. BillingProvider (§9.1, ADR-009) & Org Usage API Tests
# ---------------------------------------------------------------------------


def test_plan_catalog_matches_architecture_v4_all_four_tiers() -> None:
    assert set(PLAN_CATALOG.keys()) == {"free", "starter", "pro", "agency"}

    free = PLAN_CATALOG["free"]
    assert (
        free.monthly_price_usd,
        free.max_domains,
        free.max_subdomains_per_domain,
        free.max_scans_per_month,
        free.max_seats,
        free.active_nuclei_enabled,
        free.white_label_pdf,
        free.api_keys_enabled,
    ) == (0, 1, 15, 4, 1, False, False, False)

    starter = PLAN_CATALOG["starter"]
    assert (
        starter.monthly_price_usd,
        starter.max_domains,
        starter.max_subdomains_per_domain,
        starter.max_scans_per_month,
        starter.max_seats,
        starter.active_nuclei_enabled,
        starter.white_label_pdf,
    ) == (49, 3, 100, 12, 2, True, False)

    pro = PLAN_CATALOG["pro"]
    assert (
        pro.monthly_price_usd,
        pro.max_domains,
        pro.max_subdomains_per_domain,
        pro.max_scans_per_month,
        pro.max_seats,
        pro.api_keys_enabled,
    ) == (99, 10, 300, 60, 5, True)

    agency = PLAN_CATALOG["agency"]
    assert (
        agency.monthly_price_usd,
        agency.max_domains,
        agency.max_subdomains_per_domain,
        agency.max_scans_per_month,
        agency.max_seats,
        agency.white_label_pdf,
        agency.api_keys_enabled,
    ) == (199, 30, 500, 300, 15, True, True)
    assert "webhook" in agency.notification_channels_allowed


async def test_manual_billing_provider_checkout_and_subscription_status() -> None:
    provider = ManualBillingProvider()
    org_id = uuid.uuid4()

    ent = provider.get_entitlements("pro")
    assert ent.monthly_price_usd == 99

    checkout = await provider.create_checkout_session(
        organization_id=org_id,
        target_tier="agency",
        success_url="https://app.secscan.ai/billing/ok",
        cancel_url="https://app.secscan.ai/billing/cancel",
    )
    assert checkout.provider == "manual"
    assert checkout.target_tier == "agency"
    assert checkout.checkout_url is None
    assert str(org_id) in checkout.instructions

    sub = await provider.get_subscription_status(
        organization_id=org_id,
        plan_tier="starter",
        external_customer_id="manual-123",
    )
    assert sub.provider == "manual"
    assert sub.status == "manual"
    assert sub.plan_tier == "starter"


async def test_org_usage_endpoint_returns_accurate_live_counts_and_entitlements(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory, plan_tier="pro")
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    viewer_id = seed["viewer_id"]
    domain_id = seed["domain_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)
    assert isinstance(viewer_id, uuid.UUID)
    assert isinstance(domain_id, uuid.UUID)

    now = datetime.now(UTC)
    prev_month = datetime(now.year, now.month, 1, tzinfo=UTC) - timedelta(days=5)

    try:
        async with session_factory() as session:
            # Add a 2nd domain
            d2 = Domain(
                organization_id=org_id,
                hostname=f"second-{uuid.uuid4().hex[:8]}.example.com",
                verification_token=f"secscan-verify={uuid.uuid4().hex}",
                is_verified=False,
                scan_cadence="weekly",
            )
            session.add(d2)
            # Add a 2nd scan in current month and 1 scan in previous month (excluded!)
            session.add_all(
                [
                    ScanJob(
                        organization_id=org_id,
                        domain_id=domain_id,
                        trigger_type="api",
                        status="completed",
                        score=90,
                        created_at=now,
                    ),
                    ScanJob(
                        organization_id=org_id,
                        domain_id=domain_id,
                        trigger_type="scheduled",
                        status="completed",
                        score=80,
                        created_at=prev_month,
                    ),
                ]
            )
            await session.commit()

        # Create 2 active API keys and 1 revoked API key (revoked must be excluded)
        await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["findings:read"],
            name="Key 1",
        )
        await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["scans:trigger"],
            name="Key 2",
        )
        revoked_key, _ = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["findings:read"],
            name="Revoked Key",
        )
        auth_owner = AuthContext(user_id=owner_id, organization_id=org_id, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            await svc.revoke_api_key(auth_owner, key_id=revoked_key.id, ip_address="127.0.0.1")

        app = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/usage")

        assert resp.status_code == 200
        body = resp.json()
        assert body["organization_id"] == str(org_id)
        assert body["plan_tier"] == "pro"
        assert body["billing_provider"] == "manual"
        assert body["domains_used"] == 2
        assert body["max_domains"] == 10
        assert body["scans_used_this_month"] == 2
        assert body["max_scans_per_month"] == 60
        assert body["max_subdomains_per_domain"] == 300
        assert body["active_api_keys"] == 2
        assert body["entitlements"]["monthly_price_usd"] == 99
        assert body["entitlements"]["api_keys_enabled"] is True
        assert body["entitlements"]["max_seats"] == 5
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_org_usage_endpoint_rejects_cross_tenant_and_unauthenticated(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org_domain_and_scan(session_factory, hostname_prefix="use-a")
        seed_b = await _seed_org_domain_and_scan(session_factory, hostname_prefix="use-b")
        org_a = seed_a["org_id"]
        org_b = seed_b["org_id"]
        viewer_b = seed_b["viewer_id"]
        assert isinstance(org_a, uuid.UUID)
        assert isinstance(org_b, uuid.UUID)
        assert isinstance(viewer_b, uuid.UUID)
        org_ids.extend([org_a, org_b])

        app_b = _build_app(db_engine, session_factory, actor_user_id=viewer_b)
        app_unauth = _build_app(db_engine, session_factory, actor_user_id=None)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client_b:
            r_403 = await client_b.get(f"/api/v1/orgs/{org_a}/usage")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_unauth),
            base_url="http://testserver",
        ) as client_unauth:
            r_401 = await client_unauth.get(f"/api/v1/orgs/{org_a}/usage")

        assert r_403.status_code == 403
        assert r_401.status_code == 401
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_direct_api_key_repo_get_by_hash_fails_closed_without_rls_guc(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org_domain_and_scan(session_factory)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    assert isinstance(org_id, uuid.UUID)
    assert isinstance(owner_id, uuid.UUID)

    try:
        key_rec, plaintext = await _create_scoped_key(
            session_factory,
            org_id=org_id,
            owner_id=owner_id,
            scopes=["findings:read"],
        )
        key_hash = hash_api_key(plaintext, salt=_test_settings().ip_hash_salt)

        async with session_factory() as setup_sess:
            await setup_sess.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_apikey_role') "
                    "THEN CREATE ROLE app_rls_apikey_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await setup_sess.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_apikey_role"))
            await setup_sess.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_apikey_role"
                )
            )
            await setup_sess.commit()

        # Without SET LOCAL app.current_org_id -> MUST return None (fail-closed!)
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_apikey_role"))
            missing = await api_key_repo.get_by_hash(rls_sess, org_id, key_hash=key_hash)
            assert missing is None

        # With matching SET LOCAL app.current_org_id -> returns exact ApiKey row
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_apikey_role"))
            await set_tenant_rls_context(rls_sess, org_id)
            found = await api_key_repo.get_by_hash(rls_sess, org_id, key_hash=key_hash)
            assert found is not None
            assert found.id == key_rec.id
    finally:
        await _cleanup_orgs(session_factory, [org_id])
