"""Integration, RBAC, CWE-1236, and RLS tests for Team Members & Findings Export API (Build #18)."""

import csv
import io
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
from app.core.redis import get_redis
from app.db.repositories import finding_repo
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import AuditLog, Domain, Finding, Organization, OrganizationMember
from app.services.api_key_service import ApiKeyService
from app.services.export_service import EXPORT_COLUMNS, sanitize_csv_cell

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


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
) -> FastAPI:
    app = create_app(settings=_test_settings())

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    plan_tier: str = "pro",
    roles: tuple[str, ...] = ("owner",),
    prefix: str = "team",
) -> dict[str, uuid.UUID]:
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    result: dict[str, uuid.UUID] = {}
    async with session_factory() as session:
        org = Organization(name=f"Org {slug}", slug=slug, plan_tier=plan_tier)
        session.add(org)
        await session.flush()
        result["org_id"] = org.id

        for role in roles:
            uid = uuid.uuid4()
            member = OrganizationMember(organization_id=org.id, user_id=uid, role=role)
            session.add(member)
            await session.flush()
            result[role] = uid
            result[f"{role}_member_id"] = member.id

        await session.commit()
    return result


async def _seed_domain(
    session_factory: async_sessionmaker[AsyncSession],
    organization_id: uuid.UUID,
    *,
    hostname: str | None = None,
) -> uuid.UUID:
    host = hostname or f"export-{uuid.uuid4().hex[:8]}.example.com"
    async with session_factory() as session:
        domain = Domain(
            organization_id=organization_id,
            hostname=host,
            verification_token=f"secscan-verify={uuid.uuid4().hex}",
            is_verified=True,
        )
        session.add(domain)
        await session.flush()
        domain_id = domain.id
        await session.commit()
    return domain_id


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
# Workstream A: Team Members & RBAC Management API Tests
# ---------------------------------------------------------------------------


async def test_members_list_returns_roster_seats_and_plan_tier(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(
        session_factory,
        plan_tier="pro",
        roles=("owner", "admin", "member", "viewer"),
    )
    org_id = seed["org_id"]

    try:
        # Even a viewer can read the team roster.
        app = _build_app(db_engine, session_factory, actor_user_id=seed["viewer"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(f"/api/v1/orgs/{org_id}/members")

        assert resp.status_code == 200
        body = resp.json()
        assert body["seats_used"] == 4
        assert body["max_seats"] == 5
        assert body["plan_tier"] == "pro"
        assert len(body["items"]) == 4
        assert {item["role"] for item in body["items"]} == {
            "owner",
            "admin",
            "member",
            "viewer",
        }
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_owner_full_lifecycle_and_audit_logs(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="agency", roles=("owner",))
    org_id = seed["org_id"]
    owner_id = seed["owner"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=owner_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            added_ids: dict[str, str] = {}
            for role in ("admin", "member", "viewer", "owner"):
                target_uid = str(uuid.uuid4())
                r_add = await client.post(
                    f"/api/v1/orgs/{org_id}/members",
                    json={"user_id": target_uid, "role": role},
                )
                assert r_add.status_code == 201
                data = r_add.json()
                assert data["user_id"] == target_uid
                assert data["role"] == role
                added_ids[role] = data["id"]

            # Update viewer -> admin
            r_patch = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{added_ids['viewer']}",
                json={"role": "admin"},
            )
            assert r_patch.status_code == 200
            assert r_patch.json()["role"] == "admin"

            # Remove member
            r_del = await client.delete(
                f"/api/v1/orgs/{org_id}/members/{added_ids['member']}",
            )
            assert r_del.status_code == 204

            r_list = await client.get(f"/api/v1/orgs/{org_id}/members")
            assert r_list.status_code == 200
            assert r_list.json()["seats_used"] == 4
            assert r_list.json()["max_seats"] == 15

        async with session_factory() as session:
            rows = list(
                (
                    await session.execute(
                        select(AuditLog).where(AuditLog.organization_id == org_id)
                    )
                )
                .scalars()
                .all()
            )
        actions = [row.action for row in rows]
        assert actions.count("member.added") == 4
        assert actions.count("member.role_updated") == 1
        assert actions.count("member.removed") == 1

        role_update_log = next(row for row in rows if row.action == "member.role_updated")
        assert role_update_log.event_metadata["previous_role"] == "viewer"
        assert role_update_log.event_metadata["new_role"] == "admin"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_free_plan_seat_cap_enforced_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="free", roles=("owner",))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "member"},
            )
        assert resp.status_code == 409
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert "seat limit" in resp.json()["detail"].lower()
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_starter_plan_seat_cap_enforced_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="starter", roles=("owner",))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_ok = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "member"},
            )
            assert r_ok.status_code == 201

            r_cap = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "viewer"},
            )
            assert r_cap.status_code == 409
            assert r_cap.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_duplicate_user_id_returns_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "member"))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(seed["member"]), "role": "viewer"},
            )
        assert resp.status_code == 409
        assert resp.headers["content-type"].startswith("application/problem+json")
        assert "already a member" in resp.json()["detail"].lower()
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_admin_can_manage_non_owner_roles(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "admin"))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_add = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "viewer"},
            )
            assert r_add.status_code == 201
            member_id = r_add.json()["id"]

            r_upd = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{member_id}",
                json={"role": "admin"},
            )
            assert r_upd.status_code == 200
            assert r_upd.json()["role"] == "admin"

            r_del = await client.delete(f"/api/v1/orgs/{org_id}/members/{member_id}")
            assert r_del.status_code == 204
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_admin_cannot_add_owner_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "admin"))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "owner"},
            )
        assert resp.status_code == 403
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_admin_cannot_promote_member_to_owner_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(
        session_factory,
        plan_tier="pro",
        roles=("owner", "admin", "member"),
    )
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{seed['member_member_id']}",
                json={"role": "owner"},
            )
        assert resp.status_code == 403
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_admin_cannot_demote_or_remove_owner_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "admin"))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["admin"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_demote = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{seed['owner_member_id']}",
                json={"role": "admin"},
            )
            r_remove = await client.delete(
                f"/api/v1/orgs/{org_id}/members/{seed['owner_member_id']}",
            )
        assert r_demote.status_code == 403
        assert r_remove.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, [org_id])


@pytest.mark.parametrize("low_role", ["member", "viewer"])
async def test_members_member_and_viewer_cannot_mutate_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    low_role: str,
) -> None:
    seed = await _seed_org(
        session_factory,
        plan_tier="pro",
        roles=("owner", "member", "viewer"),
    )
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed[low_role])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_post = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "viewer"},
            )
            r_patch = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{seed['viewer_member_id']}",
                json={"role": "member"},
            )
            r_del = await client.delete(
                f"/api/v1/orgs/{org_id}/members/{seed['viewer_member_id']}",
            )
        assert r_post.status_code == 403
        assert r_patch.status_code == 403
        assert r_del.status_code == 403
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_api_key_rejected_on_all_endpoints(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "member"))
    org_id = seed["org_id"]

    try:
        auth = AuthContext(user_id=seed["owner"], organization_id=org_id, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            _key, plaintext = await svc.create_api_key(
                auth,
                name="Machine Key",
                scopes=["scans:trigger", "findings:read", "domains:read", "reports:read"],
                ip_address="127.0.0.1",
            )

        app = _build_app(db_engine, session_factory, actor_user_id=None)
        headers = {"X-API-Key": plaintext}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_get = await client.get(f"/api/v1/orgs/{org_id}/members", headers=headers)
            r_post = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(uuid.uuid4()), "role": "viewer"},
                headers=headers,
            )
            r_patch = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{seed['member_member_id']}",
                json={"role": "viewer"},
                headers=headers,
            )
            r_del = await client.delete(
                f"/api/v1/orgs/{org_id}/members/{seed['member_member_id']}",
                headers=headers,
            )

        for resp in (r_get, r_post, r_patch, r_del):
            assert resp.status_code in (401, 403)
            assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_last_owner_cannot_be_demoted_or_removed_409(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "admin"))
    org_id = seed["org_id"]

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_demote = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{seed['owner_member_id']}",
                json={"role": "admin"},
            )
            r_remove = await client.delete(
                f"/api/v1/orgs/{org_id}/members/{seed['owner_member_id']}",
            )
        assert r_demote.status_code == 409
        assert "last remaining" in r_demote.json()["detail"].lower()
        assert r_remove.status_code == 409
        assert "last remaining" in r_remove.json()["detail"].lower()
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_second_owner_allows_demotion_and_removal_of_first_owner(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]
    first_owner_member_id = seed["owner_member_id"]
    second_owner_uid = uuid.uuid4()

    try:
        app_owner1 = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_owner1),
            base_url="http://testserver",
        ) as client:
            r_add = await client.post(
                f"/api/v1/orgs/{org_id}/members",
                json={"user_id": str(second_owner_uid), "role": "owner"},
            )
            assert r_add.status_code == 201

            # With 2 owners, demoting owner 1 succeeds.
            r_demote = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{first_owner_member_id}",
                json={"role": "admin"},
            )
            assert r_demote.status_code == 200
            assert r_demote.json()["role"] == "admin"

        # Now act as second owner: promote owner 1 back to owner, then remove owner 1 cleanly.
        app_owner2 = _build_app(db_engine, session_factory, actor_user_id=second_owner_uid)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_owner2),
            base_url="http://testserver",
        ) as client:
            r_promote = await client.patch(
                f"/api/v1/orgs/{org_id}/members/{first_owner_member_id}",
                json={"role": "owner"},
            )
            assert r_promote.status_code == 200

            r_remove = await client.delete(
                f"/api/v1/orgs/{org_id}/members/{first_owner_member_id}",
            )
            assert r_remove.status_code == 204
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_members_cross_tenant_isolation_403_and_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "member"))
        seed_b = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_b = _build_app(db_engine, session_factory, actor_user_id=seed_b["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client:
            # Org B owner accessing Org A path -> 403
            r_list_a = await client.get(f"/api/v1/orgs/{seed_a['org_id']}/members")
            assert r_list_a.status_code == 403

            # Org B owner referencing Org A's member_id under Org B's path -> 404
            r_patch_cross = await client.patch(
                f"/api/v1/orgs/{seed_b['org_id']}/members/{seed_a['member_member_id']}",
                json={"role": "viewer"},
            )
            r_del_cross = await client.delete(
                f"/api/v1/orgs/{seed_b['org_id']}/members/{seed_a['member_member_id']}",
            )
            assert r_patch_cross.status_code == 404
            assert r_del_cross.status_code == 404
    finally:
        await _cleanup_orgs(session_factory, org_ids)


# ---------------------------------------------------------------------------
# Workstream B: CWE-1236 CSV & JSON Findings Export API Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_val", "expected"),
    [
        (None, ""),
        ("", ""),
        ("Missing HSTS header", "Missing HSTS header"),
        ("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"),
        ("+SUM(1,2)", "'+SUM(1,2)"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=1+1", "'\r=1+1"),
        ("  =1+1", "'  =1+1"),
        (" +HYPERLINK(\"http://evil\")", "' +HYPERLINK(\"http://evil\")"),
        ("safe\x00value", "safevalue"),
    ],
)
def test_sanitize_csv_cell_unit_cwe1236_matrix(raw_val: str | None, expected: str) -> None:
    assert sanitize_csv_cell(raw_val) == expected


async def test_export_findings_csv_headers_content_and_audit_log(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner", "viewer"))
    org_id = seed["org_id"]

    try:
        domain_id = await _seed_domain(
            session_factory,
            org_id,
            hostname="export-csv.example.com",
        )
        t0 = datetime(2026, 7, 1, 10, 0, 0, tzinfo=UTC)
        async with session_factory() as session:
            session.add_all(
                [
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-low-1",
                        normalized_target="https://export-csv.example.com/info",
                        plugin_id="passive_http_hygiene",
                        title="Low severity header issue",
                        severity="low",
                        status="open",
                        cwe_id="CWE-693",
                        evidence={
                            "check_id": "missing_referrer_policy",
                            "cve_ids": [],
                        },
                        ai_triage={
                            "executive_summary": "Referrer policy is missing on target responses.",
                            "business_risk": "Path metadata could leak in Referer headers.",
                            "triage_source": "deterministic_fallback",
                        },
                        first_seen_at=t0,
                        last_seen_at=t0 + timedelta(hours=1),
                    ),
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-crit-1",
                        normalized_target="https://export-csv.example.com:443",
                        plugin_id="tls_deep_audit",
                        title="Expired TLS certificate",
                        severity="critical",
                        status="open",
                        cwe_id="CWE-295",
                        evidence={
                            "check_id": "tls_cert_expired",
                            "cve_ids": ["CVE-2025-10001", "CVE-2025-10002"],
                        },
                        ai_triage={
                            "executive_summary": "Production TLS certificate expired.",
                            "business_risk": "Browsers block user traffic with security warnings.",
                            "triage_source": "ollama",
                        },
                        first_seen_at=t0,
                        last_seen_at=t0 + timedelta(hours=2),
                    ),
                ]
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=seed["viewer"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "csv"},
            )

        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/csv")
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert (
            resp.headers["content-disposition"]
            == 'attachment; filename="secscan-findings-export-csv.example.com.csv"'
        )

        reader = csv.DictReader(io.StringIO(resp.text))
        assert tuple(reader.fieldnames or ()) == EXPORT_COLUMNS
        rows = list(reader)
        assert len(rows) == 2
        # Ordered by severity priority: critical first, then low.
        assert rows[0]["severity"] == "critical"
        assert rows[0]["rule_id"] == "tls_deep_audit/tls_cert_expired"
        assert rows[0]["cve_ids"] == "CVE-2025-10001;CVE-2025-10002"
        assert rows[0]["ai_triage_source"] == "ollama"
        assert rows[1]["severity"] == "low"

        async with session_factory() as session:
            audit_rows = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.organization_id == org_id,
                            AuditLog.action == "findings.exported",
                        )
                    )
                )
                .scalars()
                .all()
            )
        assert len(audit_rows) == 1
        assert audit_rows[0].resource_type == "domain"
        assert audit_rows[0].resource_id == domain_id
        assert audit_rows[0].event_metadata["format"] == "csv"
        assert audit_rows[0].event_metadata["row_count"] == 2
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_export_findings_csv_neutralizes_all_cwe1236_formula_payloads(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]
    payloads = [
        "=cmd|' /C calc'!A0",
        "+SUM(1,2)",
        "-2+3",
        "@SUM(A1:A2)",
        "\t=1+1",
        "  =1+1",
    ]

    try:
        domain_id = await _seed_domain(
            session_factory,
            org_id,
            hostname="formula-test.example.com",
        )
        async with session_factory() as session:
            for idx, dangerous in enumerate(payloads):
                session.add(
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint=f"fp-cwe1236-{idx}",
                        normalized_target=f"https://formula-test.example.com/{idx}",
                        plugin_id="passive_http_hygiene",
                        title=dangerous,
                        severity="high",
                        status="open",
                        cwe_id="CWE-1236",
                        evidence={"check_id": f"formula_{idx}"},
                        ai_triage={
                            "executive_summary": dangerous,
                            "business_risk": dangerous,
                            "triage_source": "deterministic_fallback",
                        },
                    )
                )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "csv"},
            )

        assert resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(resp.text)))
        assert len(rows) == len(payloads)

        exported_titles = {row["title"] for row in rows}
        for dangerous in payloads:
            expected_neutralized = "'" + dangerous
            assert expected_neutralized in exported_titles

        for row in rows:
            assert row["title"].startswith("'")
            assert row["ai_summary"].startswith("'")
            assert row["ai_business_risk"].startswith("'")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_export_findings_json_structure_and_filters(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]

    try:
        domain_id = await _seed_domain(
            session_factory,
            org_id,
            hostname="export-json.example.com",
        )
        async with session_factory() as session:
            session.add_all(
                [
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-j1",
                        normalized_target="https://export-json.example.com/a",
                        plugin_id="api_security",
                        title="Open GraphQL introspection",
                        severity="high",
                        status="open",
                        cwe_id="CWE-200",
                        evidence={
                            "check_id": "graphql_introspection_enabled",
                            "cve_ids": ["CVE-2026-0001"],
                        },
                    ),
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-j2",
                        normalized_target="https://export-json.example.com/b",
                        plugin_id="api_security",
                        title="Resolved issue",
                        severity="high",
                        status="fixed",
                        cwe_id="CWE-200",
                        evidence={"check_id": "exposed_openapi_spec"},
                    ),
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-j3",
                        normalized_target="https://export-json.example.com/c",
                        plugin_id="passive_http_hygiene",
                        title="Medium open issue",
                        severity="medium",
                        status="open",
                        cwe_id="CWE-693",
                        evidence={"check_id": "missing_csp"},
                    ),
                ]
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "json", "severity": "high", "status": "open"},
            )

        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("application/json")
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert (
            resp.headers["content-disposition"]
            == 'attachment; filename="secscan-findings-export-json.example.com.json"'
        )
        payload = resp.json()
        assert payload["domain_id"] == str(domain_id)
        assert payload["hostname"] == "export-json.example.com"
        assert payload["count"] == 1
        assert len(payload["items"]) == 1
        item = payload["items"][0]
        assert set(item.keys()) == set(EXPORT_COLUMNS)
        assert item["title"] == "Open GraphQL introspection"
        assert item["cve_ids"] == ["CVE-2026-0001"]
        assert item["status"] == "open"
        assert item["severity"] == "high"
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_export_findings_csv_respects_status_and_severity_filters(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]

    try:
        domain_id = await _seed_domain(session_factory, org_id)
        async with session_factory() as session:
            session.add_all(
                [
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-f1",
                        plugin_id="api_security",
                        title="Keep me",
                        severity="medium",
                        status="acknowledged",
                        evidence={"check_id": "c1"},
                    ),
                    Finding(
                        organization_id=org_id,
                        domain_id=domain_id,
                        fingerprint="fp-f2",
                        plugin_id="api_security",
                        title="Filter me out",
                        severity="low",
                        status="open",
                        evidence={"check_id": "c2"},
                    ),
                ]
            )
            await session.commit()

        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "csv", "severity": "medium", "status": "acknowledged"},
            )
        assert resp.status_code == 200
        rows = list(csv.DictReader(io.StringIO(resp.text)))
        assert [row["title"] for row in rows] == ["Keep me"]
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_export_findings_api_key_with_scope_succeeds_and_missing_scope_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]

    try:
        domain_id = await _seed_domain(session_factory, org_id)
        auth = AuthContext(user_id=seed["owner"], organization_id=org_id, role="owner")
        async with session_factory() as sess:
            svc = ApiKeyService(session=sess, settings=_test_settings())
            _k1, key_with_scope = await svc.create_api_key(
                auth,
                name="Exporter Key",
                scopes=["findings:read"],
                ip_address="127.0.0.1",
            )
            _k2, key_without_scope = await svc.create_api_key(
                auth,
                name="Trigger Only Key",
                scopes=["scans:trigger"],
                ip_address="127.0.0.1",
            )

        app = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            r_ok = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "json"},
                headers={"X-API-Key": key_with_scope},
            )
            r_denied = await client.get(
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings/export",
                params={"format": "csv"},
                headers={"X-API-Key": key_without_scope},
            )

        assert r_ok.status_code == 200
        assert r_ok.json()["count"] == 0
        assert r_denied.status_code == 403
        assert r_denied.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, [org_id])


async def test_export_findings_cross_tenant_domain_returns_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
        seed_b = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])
        domain_a = await _seed_domain(session_factory, seed_a["org_id"])

        app_b = _build_app(db_engine, session_factory, actor_user_id=seed_b["owner"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{seed_b['org_id']}/domains/{domain_a}/findings/export",
                params={"format": "csv"},
            )
        assert resp.status_code == 404
        assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_direct_export_findings_repo_fails_closed_without_rls_guc(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, plan_tier="pro", roles=("owner",))
    org_id = seed["org_id"]

    try:
        domain_id = await _seed_domain(session_factory, org_id)
        async with session_factory() as session:
            session.add(
                Finding(
                    organization_id=org_id,
                    domain_id=domain_id,
                    fingerprint="fp-rls-export",
                    plugin_id="passive_http_hygiene",
                    title="RLS protected finding",
                    severity="high",
                    status="open",
                    evidence={},
                )
            )
            await session.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_export_role') "
                    "THEN CREATE ROLE app_rls_export_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await session.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_export_role"))
            await session.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_export_role"
                )
            )
            await session.commit()

        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_export_role"))
            no_ctx = await finding_repo.list_findings_for_export(rls_sess, org_id, domain_id)
            assert no_ctx == []

        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_export_role"))
            await set_tenant_rls_context(rls_sess, org_id)
            with_ctx = await finding_repo.list_findings_for_export(rls_sess, org_id, domain_id)
            assert len(with_ctx) == 1
            assert with_ctx[0].title == "RLS protected finding"
    finally:
        await _cleanup_orgs(session_factory, [org_id])
