"""Integration tests for Domain Verification API v1, RBAC, tenant isolation, and audit logs."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Literal

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.guardrails.dns_verify import TxtRecordInput
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import AuditLog, Domain, Organization, OrganizationMember
from app.services.domain_service import get_dns_resolver, get_host_resolver


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _ConfigurableDNSResolver:
    def __init__(self, records_by_host: dict[str, list[TxtRecordInput]] | None = None) -> None:
        self.records_by_host: dict[str, list[TxtRecordInput]] = records_by_host or {}

    async def resolve_txt(self, hostname: str) -> list[TxtRecordInput]:
        return list(self.records_by_host.get(hostname, []))


class _ConfigurableHostResolver:
    def __init__(self, ips_by_host: dict[str, list[str]] | None = None) -> None:
        self.ips_by_host: dict[str, list[str]] = ips_by_host or {}

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self.ips_by_host.get(hostname, ["93.184.216.34"]))


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


def _build_api_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    env: Literal["development", "staging", "production", "test"] = "test",
    jwt_dev_bypass: bool = False,
    actor_user_id: uuid.UUID | None = None,
    dns_resolver: _ConfigurableDNSResolver | None = None,
    host_resolver: _ConfigurableHostResolver | None = None,
) -> FastAPI:
    live_settings = get_settings()
    settings = Settings(
        env=env,
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn(str(live_settings.database_url)),
        log_level="WARNING",
        jwt_dev_bypass=jwt_dev_bypass,
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)

    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    if dns_resolver is not None:
        app.dependency_overrides[get_dns_resolver] = lambda: dns_resolver
    if host_resolver is not None:
        app.dependency_overrides[get_host_resolver] = lambda: host_resolver

    return app


async def _create_org_with_member(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    max_domains: int = 3,
    role: str = "admin",
) -> tuple[uuid.UUID, uuid.UUID]:
    user_id = uuid.uuid4()
    async with session_factory() as session:
        org = Organization(
            name=f"Test Org {uuid.uuid4().hex[:6]}",
            slug=f"org-{uuid.uuid4().hex[:10]}",
            max_domains=max_domains,
        )
        session.add(org)
        await session.flush()
        session.add(OrganizationMember(organization_id=org.id, user_id=user_id, role=role))
        await session.commit()
        return (org.id, user_id)


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    if not org_ids:
        return
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id.in_(org_ids)))
        await session.commit()


async def test_register_domain_creates_record_instructions_and_audit_log(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, max_domains=3)
        org_ids.append(org_id)
        app = _build_api_app(db_engine, session_factory, actor_user_id=admin_id)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "  App.Example.COM. ", "scan_cadence": "weekly"},
            )

        assert resp.status_code == 201
        body = resp.json()
        assert body["hostname"] == "app.example.com"
        assert body["organization_id"] == str(org_id)
        assert body["is_verified"] is False
        assert body["verification_token"].startswith("secscan-verify=")
        assert len(body["verification_token"]) == len("secscan-verify=") + 64
        assert body["verification_instructions"] == {
            "method": "dns_txt",
            "record_type": "TXT",
            "host": "app.example.com",
            "value": body["verification_token"],
        }

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.created",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
            assert logs[0].actor_user_id == admin_id
            assert logs[0].resource_type == "domain"
            assert str(logs[0].resource_id) == body["id"]
            assert logs[0].event_metadata["hostname"] == "app.example.com"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_register_domain_rejects_duplicate_invalid_and_quota_exceeded(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, owner_id = await _create_org_with_member(
            session_factory,
            max_domains=1,
            role="owner",
        )
        org_ids.append(org_id)
        app = _build_api_app(db_engine, session_factory, actor_user_id=owner_id)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            invalid_resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "evil.com;cat /etc/passwd"},
            )
            assert invalid_resp.status_code == 422
            assert invalid_resp.headers["content-type"].startswith("application/problem+json")
            assert invalid_resp.json()["type"] == "urn:secscan:error:invalid-hostname"

            first_resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "first.example.com"},
            )
            assert first_resp.status_code == 201

            dup_resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "FIRST.EXAMPLE.COM."},
            )
            assert dup_resp.status_code == 409
            assert dup_resp.headers["content-type"].startswith("application/problem+json")
            assert dup_resp.json()["type"] == "urn:secscan:error:domain-already-exists"

            quota_resp = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "second.example.com"},
            )
            assert quota_resp.status_code == 403
            assert quota_resp.headers["content-type"].startswith("application/problem+json")
            assert quota_resp.json()["type"] == "urn:secscan:error:quota-exceeded"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_verify_domain_success_sets_90_day_expiry_and_audit_log(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, max_domains=3)
        org_ids.append(org_id)

        dns_resolver = _ConfigurableDNSResolver()
        host_resolver = _ConfigurableHostResolver({"verified.example.com": ["93.184.216.34"]})
        app = _build_api_app(
            db_engine,
            session_factory,
            actor_user_id=admin_id,
            dns_resolver=dns_resolver,
            host_resolver=host_resolver,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "verified.example.com", "scan_cadence": "weekly"},
            )
            assert created.status_code == 201
            domain_id = created.json()["id"]
            token = created.json()["verification_token"]

            dns_resolver.records_by_host["verified.example.com"] = [f'"{token}"']
            verify_resp = await client.post(f"/api/v1/orgs/{org_id}/domains/{domain_id}/verify")

        assert verify_resp.status_code == 200
        body = verify_resp.json()
        assert body["verified"] is True
        assert body["method"] == "dns_txt"
        assert body["resolved_ips"] == ["93.184.216.34"]
        assert body["domain"]["is_verified"] is True
        assert body["domain"]["verified_at"] is not None
        assert body["domain"]["next_scan_at"] is not None

        verified_at = datetime.fromisoformat(body["domain"]["verified_at"])
        expires_at = datetime.fromisoformat(body["domain"]["verification_expires_at"])
        delta = expires_at - verified_at
        assert timedelta(days=89, hours=23) <= delta <= timedelta(days=90, minutes=1)

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.verified",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
            assert logs[0].event_metadata["resolved_ips"] == ["93.184.216.34"]
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_verify_domain_fails_when_txt_missing_and_writes_audit_log(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, max_domains=3)
        org_ids.append(org_id)

        dns_resolver = _ConfigurableDNSResolver({"missing-txt.example.com": []})
        host_resolver = _ConfigurableHostResolver({"missing-txt.example.com": ["93.184.216.34"]})
        app = _build_api_app(
            db_engine,
            session_factory,
            actor_user_id=admin_id,
            dns_resolver=dns_resolver,
            host_resolver=host_resolver,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "missing-txt.example.com"},
            )
            domain_id = created.json()["id"]
            verify_resp = await client.post(f"/api/v1/orgs/{org_id}/domains/{domain_id}/verify")

        assert verify_resp.status_code == 422
        assert verify_resp.headers["content-type"].startswith("application/problem+json")
        assert verify_resp.json()["type"] == "urn:secscan:error:domain-verification-failed"

        async with session_factory() as session:
            domain = await session.get(Domain, uuid.UUID(domain_id))
            assert domain is not None
            assert domain.is_verified is False

            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.verification_failed",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
            assert logs[0].event_metadata["reason"] == "TOKEN_MISMATCH"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_verify_domain_blocked_when_resolving_to_private_ip_ssrf(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, max_domains=3)
        org_ids.append(org_id)

        dns_resolver = _ConfigurableDNSResolver()
        host_resolver = _ConfigurableHostResolver(
            {"rebind.example.com": ["::ffff:169.254.169.254"]},
        )
        app = _build_api_app(
            db_engine,
            session_factory,
            actor_user_id=admin_id,
            dns_resolver=dns_resolver,
            host_resolver=host_resolver,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "rebind.example.com"},
            )
            domain_id = created.json()["id"]
            token = created.json()["verification_token"]
            dns_resolver.records_by_host["rebind.example.com"] = [token]

            verify_resp = await client.post(f"/api/v1/orgs/{org_id}/domains/{domain_id}/verify")

        assert verify_resp.status_code == 403
        assert verify_resp.headers["content-type"].startswith("application/problem+json")
        assert verify_resp.json()["type"] == "urn:secscan:error:ssrf-blocked"

        async with session_factory() as session:
            domain = await session.get(Domain, uuid.UUID(domain_id))
            assert domain is not None
            assert domain.is_verified is False

            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.verification_failed",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
            assert logs[0].event_metadata["reason"] == "ssrf_blocked"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_list_domains_cursor_pagination_and_delete_domain_with_audit(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, max_domains=5)
        org_ids.append(org_id)
        app = _build_api_app(db_engine, session_factory, actor_user_id=admin_id)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created_ids: list[str] = []
            for idx in range(3):
                resp = await client.post(
                    f"/api/v1/orgs/{org_id}/domains",
                    json={"hostname": f"d{idx}.example.com", "scan_cadence": "manual"},
                )
                assert resp.status_code == 201
                created_ids.append(resp.json()["id"])

            page1 = await client.get(f"/api/v1/orgs/{org_id}/domains", params={"limit": 2})
            assert page1.status_code == 200
            p1_body = page1.json()
            assert len(p1_body["items"]) == 2
            assert p1_body["next_cursor"] is not None

            page2 = await client.get(
                f"/api/v1/orgs/{org_id}/domains",
                params={"limit": 2, "cursor": p1_body["next_cursor"]},
            )
            assert page2.status_code == 200
            p2_body = page2.json()
            assert len(p2_body["items"]) == 1
            assert p2_body["next_cursor"] is None

            seen_ids = [item["id"] for item in p1_body["items"] + p2_body["items"]]
            assert sorted(seen_ids) == sorted(created_ids)

            del_resp = await client.delete(f"/api/v1/orgs/{org_id}/domains/{created_ids[0]}")
            assert del_resp.status_code == 204

            del_again = await client.delete(f"/api/v1/orgs/{org_id}/domains/{created_ids[0]}")
            assert del_again.status_code == 404

        async with session_factory() as session:
            logs = (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.organization_id == org_id,
                        AuditLog.action == "domain.deleted",
                    )
                )
            ).scalars().all()
            assert len(logs) == 1
            assert str(logs[0].resource_id) == created_ids[0]
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_rbac_viewer_can_read_but_cannot_mutate_domains(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(
            session_factory,
            max_domains=3,
            role="admin",
        )
        org_ids.append(org_id)
        viewer_id = uuid.uuid4()
        async with session_factory() as session:
            session.add(
                OrganizationMember(organization_id=org_id, user_id=viewer_id, role="viewer"),
            )
            await session.commit()

        admin_app = _build_api_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=admin_app),
            base_url="http://testserver",
        ) as admin_client:
            created = await admin_client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "viewer-test.example.com"},
            )
            assert created.status_code == 201
            domain_id = created.json()["id"]

        viewer_app = _build_api_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=viewer_app),
            base_url="http://testserver",
        ) as viewer_client:
            list_resp = await viewer_client.get(f"/api/v1/orgs/{org_id}/domains")
            assert list_resp.status_code == 200
            assert len(list_resp.json()["items"]) == 1

            create_resp = await viewer_client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "blocked.example.com"},
            )
            assert create_resp.status_code == 403

            verify_resp = await viewer_client.post(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/verify",
            )
            assert verify_resp.status_code == 403

            delete_resp = await viewer_client.delete(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}",
            )
            assert delete_resp.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_strict_multi_tenant_isolation_blocks_cross_org_access(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_a_id, admin_a_id = await _create_org_with_member(session_factory, role="admin")
        org_b_id, admin_b_id = await _create_org_with_member(session_factory, role="admin")
        org_ids.extend([org_a_id, org_b_id])

        # Org B admin creates a domain inside Org B.
        app_b = _build_api_app(db_engine, session_factory, actor_user_id=admin_b_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client_b:
            created_b = await client_b.post(
                f"/api/v1/orgs/{org_b_id}/domains",
                json={"hostname": "secret-tenant-b.example.com"},
            )
            assert created_b.status_code == 201
            domain_b_id = created_b.json()["id"]

        # Org A admin attempts to read, verify, and delete Org B's domain.
        app_a = _build_api_app(
            db_engine,
            session_factory,
            actor_user_id=admin_a_id,
            dns_resolver=_ConfigurableDNSResolver(
                {"secret-tenant-b.example.com": [created_b.json()["verification_token"]]},
            ),
            host_resolver=_ConfigurableHostResolver(
                {"secret-tenant-b.example.com": ["93.184.216.34"]},
            ),
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            # Direct Org B path -> 403 Forbidden.
            assert (await client_a.get(f"/api/v1/orgs/{org_b_id}/domains")).status_code == 403
            assert (
                await client_a.post(f"/api/v1/orgs/{org_b_id}/domains/{domain_b_id}/verify")
            ).status_code == 403
            assert (
                await client_a.delete(f"/api/v1/orgs/{org_b_id}/domains/{domain_b_id}")
            ).status_code == 403

            # IDOR attempt: pass Org B's domain_id under Org A's org_id -> 404 Not Found.
            assert (
                await client_a.post(f"/api/v1/orgs/{org_a_id}/domains/{domain_b_id}/verify")
            ).status_code == 404
            assert (
                await client_a.delete(f"/api/v1/orgs/{org_a_id}/domains/{domain_b_id}")
            ).status_code == 404

        # Verify Org B's domain remains completely intact and unverified.
        async with session_factory() as session:
            domain_b = await session.get(Domain, uuid.UUID(domain_b_id))
            assert domain_b is not None
            assert domain_b.organization_id == org_b_id
            assert domain_b.is_verified is False
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_auth_x_user_id_header_fails_closed_outside_development(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, role="admin")
        org_ids.append(org_id)

        # Production mode MUST reject X-User-ID header with 401.
        prod_app = _build_api_app(db_engine, session_factory, env="production")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=prod_app),
            base_url="http://testserver",
        ) as prod_client:
            resp = await prod_client.get(
                f"/api/v1/orgs/{org_id}/domains",
                headers={"X-User-ID": str(admin_id)},
            )
            assert resp.status_code == 401
            assert resp.headers.get("WWW-Authenticate") == "Bearer"

        # Development mode with JWT_DEV_BYPASS=False MUST still reject X-User-ID with 401.
        dev_no_bypass_app = _build_api_app(
            db_engine,
            session_factory,
            env="development",
            jwt_dev_bypass=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=dev_no_bypass_app),
            base_url="http://testserver",
        ) as dev_no_bypass_client:
            resp = await dev_no_bypass_client.get(
                f"/api/v1/orgs/{org_id}/domains",
                headers={"X-User-ID": str(admin_id)},
            )
            assert resp.status_code == 401

        # Development mode with JWT_DEV_BYPASS=True rejects missing/invalid X-User-ID (401)
        # and non-members (403), and allows verified org members (200).
        dev_app = _build_api_app(
            db_engine,
            session_factory,
            env="development",
            jwt_dev_bypass=True,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=dev_app),
            base_url="http://testserver",
        ) as dev_client:
            assert (await dev_client.get(f"/api/v1/orgs/{org_id}/domains")).status_code == 401
            assert (
                await dev_client.get(
                    f"/api/v1/orgs/{org_id}/domains",
                    headers={"X-User-ID": "not-a-uuid"},
                )
            ).status_code == 401
            assert (
                await dev_client.get(
                    f"/api/v1/orgs/{org_id}/domains",
                    headers={"X-User-ID": str(uuid.uuid4())},
                )
            ).status_code == 403
            assert (
                await dev_client.get(
                    f"/api/v1/orgs/{org_id}/domains",
                    headers={"X-User-ID": str(admin_id)},
                )
            ).status_code == 200
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_verify_domain_manual_cadence_leaves_next_scan_at_none(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        org_id, admin_id = await _create_org_with_member(session_factory, max_domains=3)
        org_ids.append(org_id)

        dns_resolver = _ConfigurableDNSResolver()
        host_resolver = _ConfigurableHostResolver({"manual.example.com": ["93.184.216.34"]})
        app = _build_api_app(
            db_engine,
            session_factory,
            actor_user_id=admin_id,
            dns_resolver=dns_resolver,
            host_resolver=host_resolver,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{org_id}/domains",
                json={"hostname": "manual.example.com", "scan_cadence": "manual"},
            )
            assert created.status_code == 201
            domain_id = created.json()["id"]
            dns_resolver.records_by_host["manual.example.com"] = [
                created.json()["verification_token"],
            ]
            verify_resp = await client.post(f"/api/v1/orgs/{org_id}/domains/{domain_id}/verify")

        assert verify_resp.status_code == 200
        body = verify_resp.json()
        assert body["domain"]["is_verified"] is True
        assert body["domain"]["next_scan_at"] is None
        assert datetime.fromisoformat(body["checked_at"]).tzinfo == UTC
    finally:
        await _cleanup_orgs(session_factory, org_ids)
