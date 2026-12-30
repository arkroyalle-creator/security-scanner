"""Build #29 API tests: Finding Assignment, GUC-RLS Remediation Comments & Filters."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, func, select, text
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
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    AuditLog,
    Domain,
    Finding,
    FindingComment,
    Organization,
    OrganizationMember,
)
from app.services.api_key_service import ApiKeyService

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _NoopQueue:
    async def enqueue_scan_job(
        self,
        *,
        scan_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        domain_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, domain_id, queue_name)
        return str(scan_job_id)

    async def enqueue_org_purge_job(
        self,
        *,
        purge_job_id: uuid.UUID,
        organization_id: uuid.UUID,
        queue_name: str = "queue:fast",
    ) -> str:
        _ = (organization_id, queue_name)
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
        app_name="SecScan-Collab-Test",
        log_level="WARNING",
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
    app.dependency_overrides[get_scan_queue] = lambda: _NoopQueue()
    if actor_user_id is not None:
        app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    return app


async def _seed_collab_org(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str,
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    member_a_id = uuid.uuid4()
    member_b_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(
            name=f"Collab Org {slug}",
            slug=slug,
            plan_tier="pro",
            max_domains=10,
            max_subdomains_per_domain=50,
            max_scans_per_month=100,
        )
        session.add(org)
        await session.flush()

        for uid, role in (
            (owner_id, "owner"),
            (admin_id, "admin"),
            (member_a_id, "member"),
            (member_b_id, "member"),
            (viewer_id, "viewer"),
        ):
            session.add(OrganizationMember(organization_id=org.id, user_id=uid, role=role))

        domain = Domain(
            organization_id=org.id,
            hostname=f"{slug}.example.org",
            verification_token=f"secscan-verify-{uuid.uuid4().hex}",
            verification_method="dns_txt",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.flush()

        f1 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint=f"fp-{uuid.uuid4().hex}",
            plugin_id="passive_http_hygiene",
            title="Missing Strict-Transport-Security Header",
            severity="high",
            status="open",
            evidence={"header": "Strict-Transport-Security"},
            first_seen_at=now,
            last_seen_at=now,
        )
        f2 = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            fingerprint=f"fp-{uuid.uuid4().hex}",
            plugin_id="passive_http_hygiene",
            title="Missing Content-Security-Policy Header",
            severity="medium",
            status="open",
            evidence={"header": "Content-Security-Policy"},
            first_seen_at=now,
            last_seen_at=now,
        )
        session.add_all([f1, f2])
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "admin_id": admin_id,
            "member_a_id": member_a_id,
            "member_b_id": member_b_id,
            "viewer_id": viewer_id,
            "domain_id": domain.id,
            "f1_id": f1.id,
            "f2_id": f2.id,
        }


async def _create_api_key(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    org_id: uuid.UUID,
    owner_id: uuid.UUID,
    scopes: list[str],
    name: str,
) -> str:
    async with session_factory() as session:
        svc = ApiKeyService(session=session, settings=_test_settings())
        auth = AuthContext(
            user_id=owner_id,
            organization_id=org_id,
            role="owner",
            auth_method="jwt",
        )
        _rec, plaintext = await svc.create_api_key(
            auth,
            name=name,
            scopes=scopes,
            ip_address="127.0.0.1",
        )
        return plaintext


async def _cleanup_orgs(
    session_factory: async_sessionmaker[AsyncSession],
    org_ids: list[uuid.UUID],
) -> None:
    async with session_factory() as session:
        for org_id in org_ids:
            await session.execute(delete(Organization).where(Organization.id == org_id))
        await session.commit()


# ---------------------------------------------------------------------------
# 1. Assignment Lifecycle, Org Membership Validation, Filters & Audit Logs
# ---------------------------------------------------------------------------


async def test_assignment_lifecycle_filters_and_audit_logs(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_collab_org(session_factory, prefix="assign")
    org_id = seed["org_id"]
    domain_id = seed["domain_id"]
    f1_id = seed["f1_id"]
    f2_id = seed["f2_id"]
    member_a_id = seed["member_a_id"]
    member_b_id = seed["member_b_id"]

    try:
        read_api_key = await _create_api_key(
            session_factory,
            org_id=org_id,
            owner_id=seed["owner_id"],
            scopes=["findings:read"],
            name="Findings Reader Key",
        )

        # Member B assigns f1 -> Member A
        app_b = _build_app(db_engine, session_factory, actor_user_id=member_b_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://test",
        ) as client:
            r_assign = await client.patch(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/assignee",
                json={"assigned_to_user_id": str(member_a_id)},
            )
            assert r_assign.status_code == 200
            assert r_assign.json()["assigned_to_user_id"] == str(member_a_id)

            # Detail endpoint exposes assigned_to_user_id
            r_detail = await client.get(f"/api/v1/orgs/{org_id}/findings/{f1_id}")
            assert r_detail.status_code == 200
            assert r_detail.json()["assigned_to_user_id"] == str(member_a_id)

            # Assigning to a non-member UUID MUST fail with RFC 7807 422
            outsider_id = uuid.uuid4()
            r_non_member = await client.patch(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/assignee",
                json={"assigned_to_user_id": str(outsider_id)},
            )
            assert r_non_member.status_code == 422
            assert r_non_member.headers["content-type"].startswith("application/problem+json")
            assert "member of this organization" in r_non_member.json()["detail"]

            # Invalid assigned_to filter string -> 422
            r_bad_filter = await client.get(
                f"/api/v1/orgs/{org_id}/findings",
                params={"assigned_to": "not-a-uuid"},
            )
            assert r_bad_filter.status_code == 422
            assert r_bad_filter.headers["content-type"].startswith("application/problem+json")

        # Verify assigned_to filters as Member A on both org-wide and domain-scoped lists
        app_a = _build_app(db_engine, session_factory, actor_user_id=member_a_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://test",
        ) as client:
            for base_path in (
                f"/api/v1/orgs/{org_id}/findings",
                f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings",
            ):
                r_me = await client.get(base_path, params={"assigned_to": "me"})
                assert r_me.status_code == 200
                assert [item["id"] for item in r_me.json()["items"]] == [str(f1_id)]

                r_uuid = await client.get(base_path, params={"assigned_to": str(member_a_id)})
                assert r_uuid.status_code == 200
                assert [item["id"] for item in r_uuid.json()["items"]] == [str(f1_id)]

                r_unassigned = await client.get(base_path, params={"assigned_to": "unassigned"})
                assert r_unassigned.status_code == 200
                assert [item["id"] for item in r_unassigned.json()["items"]] == [str(f2_id)]

        # X-API-Key calling assigned_to=me MUST return 422 cleanly; UUID & unassigned work
        app_key = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_key),
            base_url="http://test",
        ) as client:
            headers = {"X-API-Key": read_api_key}
            r_key_me = await client.get(
                f"/api/v1/orgs/{org_id}/findings",
                params={"assigned_to": "me"},
                headers=headers,
            )
            assert r_key_me.status_code == 422
            assert r_key_me.headers["content-type"].startswith("application/problem+json")

            r_key_uuid = await client.get(
                f"/api/v1/orgs/{org_id}/findings",
                params={"assigned_to": str(member_a_id)},
                headers=headers,
            )
            assert r_key_uuid.status_code == 200
            assert [item["id"] for item in r_key_uuid.json()["items"]] == [str(f1_id)]

        # Unassign f1 (assigned_to_user_id = null)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://test",
        ) as client:
            r_unassign = await client.patch(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/assignee",
                json={"assigned_to_user_id": None},
            )
            assert r_unassign.status_code == 200
            assert r_unassign.json()["assigned_to_user_id"] is None

        # Verify immutable audit_logs for both finding.assigned and finding.unassigned
        async with session_factory() as session:
            logs = list(
                (
                    await session.execute(
                        select(AuditLog)
                        .where(
                            AuditLog.organization_id == org_id,
                            AuditLog.action.in_(["finding.assigned", "finding.unassigned"]),
                        )
                        .order_by(AuditLog.created_at.asc())
                    )
                )
                .scalars()
                .all()
            )
            actions = [log.action for log in logs]
            assert actions == ["finding.assigned", "finding.unassigned"]
            assert logs[0].event_metadata["finding_id"] == str(f1_id)
            assert logs[0].event_metadata["old_assignee"] is None
            assert logs[0].event_metadata["new_assignee"] == str(member_a_id)
            assert logs[1].event_metadata["old_assignee"] == str(member_a_id)
            assert logs[1].event_metadata["new_assignee"] is None
    finally:
        await _cleanup_orgs(session_factory, [org_id])


# ---------------------------------------------------------------------------
# 2. Remediation Comments, INV-06 Secret Scrubbing & RBAC Enforcement
# ---------------------------------------------------------------------------


async def test_remediation_comments_redaction_and_rbac(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_collab_org(session_factory, prefix="comments")
    org_id = seed["org_id"]
    f1_id = seed["f1_id"]
    member_a_id = seed["member_a_id"]
    member_b_id = seed["member_b_id"]
    admin_id = seed["admin_id"]
    viewer_id = seed["viewer_id"]

    # Construct synthetic secrets via concatenation (Push Protection clean)
    synthetic_stripe = "sk_" + "live_" + "99887766554433221100aabbcc"
    synthetic_gh = "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"

    try:
        full_api_key = await _create_api_key(
            session_factory,
            org_id=org_id,
            owner_id=seed["owner_id"],
            scopes=["findings:read", "findings:write"],
            name="Findings RW Key",
        )
        scan_only_key = await _create_api_key(
            session_factory,
            org_id=org_id,
            owner_id=seed["owner_id"],
            scopes=["scans:read"],
            name="Scans Only Key",
        )

        # Member A posts a comment containing synthetic secrets + BiDi control char
        app_a = _build_app(db_engine, session_factory, actor_user_id=member_a_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://test",
        ) as client:
            r_blank = await client.post(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                json={"body": "   \u202e\t  "},
            )
            assert r_blank.status_code == 422

            raw_note = (
                f"  Patched HSTS in nginx \u202e; rotated {synthetic_stripe} and {synthetic_gh}  "
            )
            r_c1 = await client.post(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                json={"body": raw_note},
            )
            assert r_c1.status_code == 201
            c1 = r_c1.json()
            c1_id = c1["id"]
            assert synthetic_stripe not in c1["body"]
            assert synthetic_gh not in c1["body"]
            assert "[REDACTED_STRIPE_KEY]" in c1["body"]
            assert "[REDACTED_GITHUB_TOKEN]" in c1["body"]
            assert "\u202e" not in c1["body"]
            assert c1["author_user_id"] == str(member_a_id)

        # Member B posts second comment and tries to delete Member A's comment -> 403
        app_b = _build_app(db_engine, session_factory, actor_user_id=member_b_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://test",
        ) as client:
            r_c2 = await client.post(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                json={"body": "Verified fix in staging after PR #412."},
            )
            assert r_c2.status_code == 201
            c2_id = r_c2.json()["id"]

            r_list = await client.get(f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments")
            assert r_list.status_code == 200
            list_payload = r_list.json()
            assert list_payload["total"] == 2
            assert [item["id"] for item in list_payload["items"]] == [c1_id, c2_id]

            r_forbidden_del = await client.delete(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments/{c1_id}",
            )
            assert r_forbidden_del.status_code == 403
            assert r_forbidden_del.headers["content-type"].startswith("application/problem+json")

        # Viewer can read comments (200) but receives 403 on assign and comment POST/DELETE
        app_viewer = _build_app(db_engine, session_factory, actor_user_id=viewer_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_viewer),
            base_url="http://test",
        ) as client:
            r_v_list = await client.get(f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments")
            assert r_v_list.status_code == 200
            assert r_v_list.json()["total"] == 2

            r_v_assign = await client.patch(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/assignee",
                json={"assigned_to_user_id": str(member_a_id)},
            )
            assert r_v_assign.status_code == 403

            r_v_post = await client.post(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                json={"body": "Viewer note attempt"},
            )
            assert r_v_post.status_code == 403

            r_v_del = await client.delete(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments/{c1_id}",
            )
            assert r_v_del.status_code == 403

        # X-API-Key: findings:read allowed on GET /comments; human-only mutations -> 403
        app_key = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_key),
            base_url="http://test",
        ) as client:
            rw_headers = {"X-API-Key": full_api_key}
            r_k_get = await client.get(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                headers=rw_headers,
            )
            assert r_k_get.status_code == 200
            assert r_k_get.json()["total"] == 2

            r_k_noscope = await client.get(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                headers={"X-API-Key": scan_only_key},
            )
            assert r_k_noscope.status_code == 403

            r_k_assign = await client.patch(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/assignee",
                json={"assigned_to_user_id": str(member_a_id)},
                headers=rw_headers,
            )
            assert r_k_assign.status_code == 403

            r_k_post = await client.post(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments",
                json={"body": "Bot comment"},
                headers=rw_headers,
            )
            assert r_k_post.status_code == 403

            r_k_del = await client.delete(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments/{c1_id}",
                headers=rw_headers,
            )
            assert r_k_del.status_code == 403

        # Author (Member A) can delete own comment c1 -> 204
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://test",
        ) as client:
            r_author_del = await client.delete(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments/{c1_id}",
            )
            assert r_author_del.status_code == 204

        # Admin can delete another member's comment c2 -> 204
        app_admin = _build_app(db_engine, session_factory, actor_user_id=admin_id)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_admin),
            base_url="http://test",
        ) as client:
            r_admin_del = await client.delete(
                f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments/{c2_id}",
            )
            assert r_admin_del.status_code == 204

            r_empty = await client.get(f"/api/v1/orgs/{org_id}/findings/{f1_id}/comments")
            assert r_empty.status_code == 200
            assert r_empty.json() == {"items": [], "total": 0}

        # Verify audit_logs recorded comment creation/deletion and NEVER logged raw text
        async with session_factory() as session:
            logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.organization_id == org_id,
                            AuditLog.action.in_(
                                ["finding.comment_created", "finding.comment_deleted"]
                            ),
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 4
            for log in logs:
                meta = log.event_metadata
                assert "body" not in meta
                assert "Patched HSTS" not in str(meta)
                assert synthetic_stripe not in str(meta)
                assert meta["finding_id"] == str(f1_id)
                assert "comment_id" in meta
    finally:
        await _cleanup_orgs(session_factory, [org_id])


# ---------------------------------------------------------------------------
# 3. Multi-Tenant Cross-Org Isolation & Direct app_authenticated GUC RLS Proof
# ---------------------------------------------------------------------------


async def test_collaboration_multitenant_idor_and_app_authenticated_guc_rls(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_a = await _seed_collab_org(session_factory, prefix="rls-collab-a")
    org_b = await _seed_collab_org(session_factory, prefix="rls-collab-b")

    try:
        # Seed one comment in Org A and one in Org B
        async with session_factory() as session:
            ca = FindingComment(
                organization_id=org_a["org_id"],
                finding_id=org_a["f1_id"],
                author_user_id=org_a["owner_id"],
                body="Tenant A confidential remediation note",
            )
            cb = FindingComment(
                organization_id=org_b["org_id"],
                finding_id=org_b["f1_id"],
                author_user_id=org_b["owner_id"],
                body="Tenant B confidential remediation note",
            )
            session.add_all([ca, cb])
            await session.commit()
            cb_id = cb.id

        # 1. Cross-org API IDOR probes from Org A Owner against Org B resources -> 404
        app_a = _build_app(db_engine, session_factory, actor_user_id=org_a["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://test",
        ) as client:
            r_patch = await client.patch(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{org_b['f1_id']}/assignee",
                json={"assigned_to_user_id": str(org_a["owner_id"])},
            )
            assert r_patch.status_code == 404

            r_get = await client.get(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{org_b['f1_id']}/comments",
            )
            assert r_get.status_code == 404

            r_post = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{org_b['f1_id']}/comments",
                json={"body": "Cross-tenant injection attempt"},
            )
            assert r_post.status_code == 404

            r_del_foreign_finding = await client.delete(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{org_b['f1_id']}/comments/{cb_id}",
            )
            assert r_del_foreign_finding.status_code == 404

            r_del_foreign_comment = await client.delete(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{org_a['f1_id']}/comments/{cb_id}",
            )
            assert r_del_foreign_comment.status_code == 404

            # Assigning Org A finding to Org B member -> 422 (strict org membership check)
            r_cross_member = await client.patch(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{org_a['f1_id']}/assignee",
                json={"assigned_to_user_id": str(org_b["owner_id"])},
            )
            assert r_cross_member.status_code == 422

        # 2. Direct PostgreSQL GUC RLS proof as non-superuser role app_authenticated
        # Without SET LOCAL app.current_org_id -> MUST return 0 rows!
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_authenticated"))
            no_guc_count = int(
                (await sess.execute(select(func.count(FindingComment.id)))).scalar_one()
            )
            assert no_guc_count == 0

        # With Org B GUC active -> sees Org B comment only; 0 Org A rows!
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_authenticated"))
            await set_tenant_rls_context(sess, org_b["org_id"])
            org_b_visible = int(
                (await sess.execute(select(func.count(FindingComment.id)))).scalar_one()
            )
            org_a_leaked = int(
                (
                    await sess.execute(
                        select(func.count(FindingComment.id)).where(
                            FindingComment.organization_id == org_a["org_id"]
                        )
                    )
                ).scalar_one()
            )
            assert org_b_visible == 1
            assert org_a_leaked == 0

        # With Org A GUC active -> sees Org A comment only; 0 Org B rows!
        async with session_factory() as sess:
            await sess.execute(text("SET LOCAL ROLE app_authenticated"))
            await set_tenant_rls_context(sess, org_a["org_id"])
            org_a_visible = int(
                (await sess.execute(select(func.count(FindingComment.id)))).scalar_one()
            )
            org_b_leaked = int(
                (
                    await sess.execute(
                        select(func.count(FindingComment.id)).where(
                            FindingComment.organization_id == org_b["org_id"]
                        )
                    )
                ).scalar_one()
            )
            assert org_a_visible == 1
            assert org_b_leaked == 0
    finally:
        await _cleanup_orgs(session_factory, [org_a["org_id"], org_b["org_id"]])
