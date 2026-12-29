"""Red-team GUC RLS fail-closed tests and Reports / Notification Channels API v1 tests."""

import base64
import hashlib
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import get_current_user_id
from app.core.config import Settings, get_settings
from app.core.crypto import EnvelopeCryptoError, decrypt_config, encrypt_config
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger, set_tenant_rls_context
from app.main import create_app
from app.models import (
    AuditLog,
    Domain,
    Finding,
    NotificationChannel,
    Organization,
    OrganizationMember,
    ScanJob,
    ScanReport,
)
from app.services.domain_service import get_host_resolver

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="
_MINIMAL_PDF = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _ConfigurableHostResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    async def resolve_ips(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname.lower(), ["93.184.216.34"])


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


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    actor_user_id: uuid.UUID,
    reports_dir: Path,
    host_resolver: _ConfigurableHostResolver | None = None,
) -> FastAPI:
    live_settings = get_settings()
    settings = Settings(
        env="test",
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn(str(live_settings.database_url)),
        log_level="WARNING",
        supabase_jwks_url="https://auth.example.test/.well-known/jwks.json",
        supabase_jwt_issuer="https://auth.example.test/auth/v1",
        jwt_dev_bypass=False,
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key=_TEST_AES_KEY,
        reports_dir=str(reports_dir),
    )
    app = create_app(settings=settings)

    async def _override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_current_user_id] = lambda: actor_user_id
    app.dependency_overrides[get_host_resolver] = lambda: (
        host_resolver if host_resolver is not None else _ConfigurableHostResolver({})
    )
    return app


async def _seed_tenant_with_scan_and_report(
    session_factory: async_sessionmaker[AsyncSession],
    reports_dir: Path,
    *,
    write_pdf_file: bool = True,
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    admin_id = uuid.uuid4()
    member_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(
            name=f"Tenant {uuid.uuid4().hex[:6]}",
            slug=f"rls-org-{uuid.uuid4().hex[:10]}",
        )
        session.add(org)
        await session.flush()

        session.add_all([
            OrganizationMember(organization_id=org.id, user_id=owner_id, role="owner"),
            OrganizationMember(organization_id=org.id, user_id=admin_id, role="admin"),
            OrganizationMember(organization_id=org.id, user_id=member_id, role="member"),
            OrganizationMember(organization_id=org.id, user_id=viewer_id, role="viewer"),
        ])

        domain = Domain(
            organization_id=org.id,
            hostname=f"app-{uuid.uuid4().hex[:8]}.example.com",
            verification_token=f"secscan-verify={'e' * 64}",
            is_verified=True,
            verified_at=now,
        )
        session.add(domain)
        await session.flush()

        scan_with_report = ScanJob(
            organization_id=org.id,
            domain_id=domain.id,
            trigger_type="manual",
            status="completed",
            score=90,
            findings_summary={"high": 0, "medium": 2, "total": 2},
        )
        scan_without_report = ScanJob(
            organization_id=org.id,
            domain_id=domain.id,
            trigger_type="manual",
            status="queued",
        )
        session.add_all([scan_with_report, scan_without_report])
        await session.flush()

        finding = Finding(
            organization_id=org.id,
            domain_id=domain.id,
            first_scan_id=scan_with_report.id,
            last_scan_id=scan_with_report.id,
            fingerprint=uuid.uuid4().hex + uuid.uuid4().hex,
            normalized_target=f"https://{domain.hostname}/",
            plugin_id="passive_http_hygiene",
            title="Missing HSTS",
            severity="medium",
            status="open",
            evidence={"url": f"https://{domain.hostname}/"},
        )
        session.add(finding)

        storage_key = f"{org.id}/{scan_with_report.id}.pdf"
        if write_pdf_file:
            target_file = reports_dir / storage_key
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_bytes(_MINIMAL_PDF)

        report = ScanReport(
            organization_id=org.id,
            scan_job_id=scan_with_report.id,
            format="pdf",
            storage_key=storage_key,
            sha256_hash=hashlib.sha256(_MINIMAL_PDF).hexdigest(),
            file_size_bytes=len(_MINIMAL_PDF),
            generated_at=now,
        )
        session.add(report)
        await session.commit()

        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "admin_id": admin_id,
            "member_id": member_id,
            "viewer_id": viewer_id,
            "domain_id": domain.id,
            "scan_id": scan_with_report.id,
            "scan_no_report_id": scan_without_report.id,
            "report_id": report.id,
            "finding_id": finding.id,
        }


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
# 1. Red-Team GUC RLS Fail-Closed Tests (INV-02 / ADR-011)
# ---------------------------------------------------------------------------


async def test_redteam_guc_rls_fails_closed_without_context_and_isolates_tenants(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        seed_b = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        # Ensure non-superuser NOBYPASSRLS role exists with table privileges.
        async with session_factory() as admin_sess:
            await admin_sess.execute(
                text(
                    "DO $$ BEGIN "
                    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rls_test_role') "
                    "THEN CREATE ROLE app_rls_test_role NOLOGIN NOBYPASSRLS; "
                    "END IF; END $$;"
                )
            )
            await admin_sess.execute(text("GRANT USAGE ON SCHEMA public TO app_rls_test_role"))
            await admin_sess.execute(
                text(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON ALL TABLES IN SCHEMA public TO app_rls_test_role"
                )
            )
            await admin_sess.commit()

        # 1. WITHOUT set_tenant_rls_context -> MUST return 0 rows (fail-closed!).
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_test_role"))
            domains_no_ctx = (await rls_sess.execute(select(Domain.id))).scalars().all()
            findings_no_ctx = (await rls_sess.execute(select(Finding.id))).scalars().all()
            reports_no_ctx = (await rls_sess.execute(select(ScanReport.id))).scalars().all()
            assert domains_no_ctx == []
            assert findings_no_ctx == []
            assert reports_no_ctx == []

        # 2. WITH set_tenant_rls_context(org_a) -> returns ONLY org_a rows, 0 org_b rows!
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_test_role"))
            await set_tenant_rls_context(rls_sess, seed_a["org_id"])

            domains_a = (await rls_sess.execute(select(Domain.organization_id))).scalars().all()
            findings_a = (await rls_sess.execute(select(Finding.organization_id))).scalars().all()
            reports_a = (await rls_sess.execute(select(ScanReport.organization_id))).scalars().all()
            assert domains_a == [seed_a["org_id"]]
            assert findings_a == [seed_a["org_id"]]
            assert reports_a == [seed_a["org_id"]]

            # 3. Attempting cross-tenant INSERT for org_b under org_a GUC violates WITH CHECK!
            with pytest.raises(DBAPIError):
                await rls_sess.execute(
                    text(
                        "INSERT INTO domains (organization_id, hostname, verification_token) "
                        "VALUES (:org_id, 'evil-cross.example.com', :tok)"
                    ),
                    {"org_id": seed_b["org_id"], "tok": f"secscan-verify={'f' * 64}"},
                )
            await rls_sess.rollback()

        # 4. WITH set_tenant_rls_context(org_b) -> returns ONLY org_b rows!
        async with session_factory() as rls_sess:
            await rls_sess.execute(text("SET LOCAL ROLE app_rls_test_role"))
            await set_tenant_rls_context(rls_sess, seed_b["org_id"])
            domains_b = (await rls_sess.execute(select(Domain.organization_id))).scalars().all()
            findings_b = (await rls_sess.execute(select(Finding.organization_id))).scalars().all()
            assert domains_b == [seed_b["org_id"]]
            assert findings_b == [seed_b["org_id"]]
    finally:
        await _cleanup_orgs(session_factory, org_ids)


# ---------------------------------------------------------------------------
# 2. Envelope Encryption Unit Tests (apps/api/app/core/crypto.py)
# ---------------------------------------------------------------------------


def test_api_envelope_crypto_round_trip_and_tamper_detection() -> None:
    key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    payload = {"url": "https://hooks.example.com/events", "secret": "whsec_api_123456"}
    encrypted = encrypt_config(payload, key)

    assert decrypt_config(encrypted, key) == payload
    tampered = bytearray(encrypted)
    tampered[-1] ^= 0x55
    with pytest.raises(InvalidTag):
        decrypt_config(bytes(tampered), key)

    with pytest.raises(EnvelopeCryptoError):
        encrypt_config(payload, "not-valid-key")


# ---------------------------------------------------------------------------
# 3. Reports Download API Tests
# ---------------------------------------------------------------------------


async def test_reports_metadata_and_pdf_download_succeed_for_viewer(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.append(seed["org_id"])
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["viewer_id"],
            reports_dir=tmp_path,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            meta = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/scans/{seed['scan_id']}/report",
            )
            assert meta.status_code == 200
            meta_body = meta.json()
            assert meta_body["id"] == str(seed["report_id"])
            assert meta_body["format"] == "pdf"
            assert meta_body["sha256_hash"] == hashlib.sha256(_MINIMAL_PDF).hexdigest()
            assert meta_body["file_size_bytes"] == len(_MINIMAL_PDF)
            assert (
                meta_body["download_url"]
                == f"/api/v1/orgs/{seed['org_id']}/scans/{seed['scan_id']}/report.pdf"
            )

            pdf_resp = await client.get(meta_body["download_url"])
            assert pdf_resp.status_code == 200
            assert pdf_resp.headers["content-type"] == "application/pdf"
            expected_fname = f'secscan-report-{seed["scan_id"]}.pdf'
            assert expected_fname in pdf_resp.headers["content-disposition"]
            assert pdf_resp.content == _MINIMAL_PDF
            assert pdf_resp.content.startswith(b"%PDF-")
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_reports_api_handles_missing_corrupted_and_cross_tenant_reports(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        seed_b = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_a = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed_a["viewer_id"],
            reports_dir=tmp_path,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            # Scan exists but report not generated -> 404 RFC 7807.
            no_rep = await client_a.get(
                f"/api/v1/orgs/{seed_a['org_id']}/scans/{seed_a['scan_no_report_id']}/report",
            )
            assert no_rep.status_code == 404
            assert no_rep.headers["content-type"].startswith("application/problem+json")

            # Cross-tenant IDOR on Org A URL -> 404; on Org B URL -> 403.
            assert (
                await client_a.get(
                    f"/api/v1/orgs/{seed_a['org_id']}/scans/{seed_b['scan_id']}/report.pdf",
                )
            ).status_code == 404
            assert (
                await client_a.get(
                    f"/api/v1/orgs/{seed_b['org_id']}/scans/{seed_b['scan_id']}/report.pdf",
                )
            ).status_code == 403

            # Tamper PDF bytes on disk -> SHA-256 integrity failure (500 RFC 7807).
            pdf_path = tmp_path / f"{seed_a['org_id']}/{seed_a['scan_id']}.pdf"
            pdf_path.write_bytes(b"%PDF-1.4\nTAMPERED\n%%EOF\n")
            corrupted = await client_a.get(
                f"/api/v1/orgs/{seed_a['org_id']}/scans/{seed_a['scan_id']}/report.pdf",
            )
            assert corrupted.status_code == 500
            assert corrupted.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, org_ids)


# ---------------------------------------------------------------------------
# 4. Notification Channels CRUD, Secret Masking, SSRF, RBAC & Audit Tests
# ---------------------------------------------------------------------------


async def test_notification_channels_crud_encrypts_in_db_masks_secrets_and_writes_audit_logs(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.append(seed["org_id"])
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["admin_id"],
            reports_dir=tmp_path,
            host_resolver=_ConfigurableHostResolver(
                {"hooks.secops.example.com": ["93.184.216.34"]},
            ),
        )

        raw_secret = "whsec_" + "super_secret_token_987654"
        raw_url = "https://user:pass@hooks.secops.example.com/services/T123/B456/SECRETTOKEN?k=1"

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            created = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/notification-channels",
                json={
                    "name": "Primary SOC Webhook",
                    "channel_type": "webhook",
                    "config": {"url": raw_url, "secret": raw_secret},
                    "min_severity": "high",
                },
            )
            assert created.status_code == 201
            created_body = created.json()
            channel_id = uuid.UUID(created_body["id"])
            assert created_body["has_signing_secret"] is True
            assert created_body["target_hint"] == "https://hooks.secops.example.com/..."
            assert raw_secret not in created.text
            assert "SECRETTOKEN" not in created.text
            assert "user:pass" not in created.text

            listed = await client.get(f"/api/v1/orgs/{seed['org_id']}/notification-channels")
            assert listed.status_code == 200
            assert len(listed.json()["items"]) == 1
            assert raw_secret not in listed.text
            assert "SECRETTOKEN" not in listed.text

            # Verify DB row stores AES-256-GCM ciphertext (never plaintext secret/URL).
            async with session_factory() as session:
                db_channel = await session.get(NotificationChannel, channel_id)
                assert db_channel is not None
                assert raw_secret.encode() not in db_channel.encrypted_config
                assert b"SECRETTOKEN" not in db_channel.encrypted_config
                decrypted = decrypt_config(db_channel.encrypted_config, _TEST_AES_KEY)
                assert decrypted == {"url": raw_url, "secret": raw_secret}

            deleted = await client.delete(
                f"/api/v1/orgs/{seed['org_id']}/notification-channels/{channel_id}",
            )
            assert deleted.status_code == 204

            # Verify both created & deleted audit_logs written without leaking secrets.
            async with session_factory() as session:
                audits = (
                    await session.execute(
                        select(AuditLog)
                        .where(
                            AuditLog.organization_id == seed["org_id"],
                            AuditLog.resource_id == channel_id,
                        )
                        .order_by(AuditLog.created_at.asc())
                    )
                ).scalars().all()
                assert [a.action for a in audits] == [
                    "notification_channel.created",
                    "notification_channel.deleted",
                ]
                assert raw_secret not in str(audits[0].event_metadata)
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_notification_channels_owner_creates_email_and_telegram_masked(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.append(seed["org_id"])
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["owner_id"],
            reports_dir=tmp_path,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            email_resp = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/notification-channels",
                json={
                    "name": "CISO Email",
                    "channel_type": "email",
                    "config": {"email": "ciso@acme-corp.example.com"},
                    "min_severity": "critical",
                },
            )
            assert email_resp.status_code == 201
            assert email_resp.json()["target_hint"] == "c***@acme-corp.example.com"

            tg_resp = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/notification-channels",
                json={
                    "name": "Telegram Ops",
                    "channel_type": "telegram",
                    "config": {
                        "bot_token": "123456:synthetic_bot_token",
                        "chat_id": "-10099887766",
                    },
                    "min_severity": "high",
                },
            )
            assert tg_resp.status_code == 201
            assert tg_resp.json()["target_hint"] == "telegram:***7766"
            assert tg_resp.json()["has_signing_secret"] is True
            assert "synthetic_bot_token" not in tg_resp.text
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize(
    "ssrf_url",
    [
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/hook",
        "https://100.64.0.10/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://metadata.internal/hook",
        "https://evil-private.example.com/hook",
        "file:///etc/passwd",
    ],
)
async def test_notification_channels_rejects_ssrf_webhook_urls_with_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    ssrf_url: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.append(seed["org_id"])
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["admin_id"],
            reports_dir=tmp_path,
            host_resolver=_ConfigurableHostResolver({"evil-private.example.com": ["10.0.0.42"]}),
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/notification-channels",
                json={
                    "name": "Bad SSRF Channel",
                    "channel_type": "webhook",
                    "config": {"url": ssrf_url},
                },
            )
            assert resp.status_code == 403
            assert resp.headers["content-type"].startswith("application/problem+json")
            assert resp.json()["type"] == "urn:secscan:error:ssrf-blocked"
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize(
    ("channel_type", "bad_config"),
    [
        ("webhook", {"url": "http://hooks.example.com/insecure"}),
        ("webhook", {"url": "https://hooks.example.com/ok", "secret": "short"}),
        ("email", {"email": "not-an-email"}),
        ("telegram", {"bot_token": "", "chat_id": "123"}),
    ],
)
async def test_notification_channels_rejects_invalid_config_with_422(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    channel_type: str,
    bad_config: dict[str, str],
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.append(seed["org_id"])
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed["admin_id"],
            reports_dir=tmp_path,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.post(
                f"/api/v1/orgs/{seed['org_id']}/notification-channels",
                json={
                    "name": "Invalid Config",
                    "channel_type": channel_type,
                    "config": bad_config,
                },
            )
            assert resp.status_code == 422
            assert resp.headers["content-type"].startswith("application/problem+json")
    finally:
        await _cleanup_orgs(session_factory, org_ids)


@pytest.mark.parametrize("role_key", ["viewer_id", "member_id"])
async def test_notification_channels_rejects_viewer_and_member_with_403(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    role_key: str,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.append(seed["org_id"])
        app = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed[role_key],
            reports_dir=tmp_path,
        )

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            assert (
                await client.post(
                    f"/api/v1/orgs/{seed['org_id']}/notification-channels",
                    json={
                        "name": "Denied",
                        "channel_type": "email",
                        "config": {"email": "a@example.com"},
                    },
                )
            ).status_code == 403
            assert (
                await client.get(f"/api/v1/orgs/{seed['org_id']}/notification-channels")
            ).status_code == 403
            assert (
                await client.delete(
                    f"/api/v1/orgs/{seed['org_id']}/notification-channels/{uuid.uuid4()}",
                )
            ).status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)


async def test_notification_channels_blocks_cross_tenant_delete_with_404(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_ids: list[uuid.UUID] = []
    try:
        seed_a = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        seed_b = await _seed_tenant_with_scan_and_report(session_factory, tmp_path)
        org_ids.extend([seed_a["org_id"], seed_b["org_id"]])

        app_b = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed_b["admin_id"],
            reports_dir=tmp_path,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://testserver",
        ) as client_b:
            created_b = await client_b.post(
                f"/api/v1/orgs/{seed_b['org_id']}/notification-channels",
                json={
                    "name": "Org B Email",
                    "channel_type": "email",
                    "config": {"email": "orgb@example.com"},
                },
            )
            assert created_b.status_code == 201
            ch_b_id = created_b.json()["id"]

        app_a = _build_app(
            db_engine,
            session_factory,
            actor_user_id=seed_a["admin_id"],
            reports_dir=tmp_path,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_a),
            base_url="http://testserver",
        ) as client_a:
            assert (
                await client_a.delete(
                    f"/api/v1/orgs/{seed_a['org_id']}/notification-channels/{ch_b_id}",
                )
            ).status_code == 404
            assert (
                await client_a.delete(
                    f"/api/v1/orgs/{seed_b['org_id']}/notification-channels/{ch_b_id}",
                )
            ).status_code == 403
    finally:
        await _cleanup_orgs(session_factory, org_ids)
