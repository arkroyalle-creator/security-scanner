"""Build #28 tests: 15-min HMAC signed report links, Local & SigV4 S3/R2 storage, INV-11 purge."""

import base64
import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from pydantic import PostgresDsn, RedisDsn
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import Settings, get_settings
from app.core.queue import get_scan_queue
from app.core.rate_limit import RateLimitResult, get_rate_limiter
from app.core.redis import get_redis
from app.core.security import hash_api_key
from app.core.signed_urls import (
    InvalidSignedTokenError,
    mint_report_download_token,
    verify_report_download_token,
)
from app.core.storage import (
    LocalReportStorage,
    S3CompatibleReportStorage,
    validate_report_storage_key,
)
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import (
    ApiKey,
    AuditLog,
    Domain,
    Organization,
    OrganizationMember,
    ScanJob,
    ScanReport,
)

_TEST_AES_KEY = "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE="
_TEST_IP_SALT = "signed-url-test-salt-min-16-chars"
_TEST_SIGNING_KEY = "build28-signed-report-" + "hmac-master-key-v1"
_SAMPLE_PDF_BYTES = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


class _AllowAllRateLimiter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int, int]] = []

    async def enforce(
        self,
        *,
        scope: str,
        identifier: str,
        limit: int,
        window_seconds: int,
    ) -> RateLimitResult:
        self.calls.append((scope, identifier, limit, window_seconds))
        return RateLimitResult(
            allowed=True,
            limit=limit,
            remaining=max(0, limit - len(self.calls)),
            reset_after_seconds=window_seconds,
        )


class _NoopScanQueue:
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


def _build_app(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    *,
    reports_dir: Path,
    rate_limiter: _AllowAllRateLimiter | None = None,
) -> FastAPI:
    base_settings = get_settings()
    test_settings = Settings(
        ENV="development",
        APP_NAME="SecScan-SignedURL-Test",
        REDIS_URL=RedisDsn("redis://redis:6379/0"),
        DATABASE_URL=PostgresDsn(str(base_settings.database_url)),
        JWT_DEV_BYPASS=True,
        IP_HASH_SALT=_TEST_IP_SALT,
        CHANNEL_ENCRYPTION_KEY=_TEST_AES_KEY,
        REPORTS_DIR=str(reports_dir),
        REPORT_SIGNING_SECRET=_TEST_SIGNING_KEY,
    )
    app = create_app(settings=test_settings)

    async def _override_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    limiter = rate_limiter if rate_limiter is not None else _AllowAllRateLimiter()
    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
    app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
    app.dependency_overrides[get_scan_queue] = lambda: _NoopScanQueue()
    app.dependency_overrides[get_rate_limiter] = lambda: limiter
    return app


async def _seed_org_scan_and_pdf(
    session_factory: async_sessionmaker[AsyncSession],
    reports_dir: Path,
    *,
    scan_status: str = "completed",
    create_pdf: bool = True,
) -> dict[str, uuid.UUID]:
    org_id = uuid.uuid4()
    owner_id = uuid.uuid4()
    domain_id = uuid.uuid4()
    scan_id = uuid.uuid4()
    now = datetime.now(UTC)

    storage = LocalReportStorage(reports_dir)
    storage_key: str | None = None
    if create_pdf:
        storage_key = await storage.save_report(org_id, scan_id, _SAMPLE_PDF_BYTES)

    async with session_factory() as session:
        session.add(
            Organization(
                id=org_id,
                name=f"Signed Link Org {org_id.hex[:6]}",
                slug=f"signed-{org_id.hex[:10]}",
                plan_tier="pro",
                max_domains=10,
                max_scans_per_month=100,
            )
        )
        await session.flush()
        session.add(
            OrganizationMember(
                organization_id=org_id,
                user_id=owner_id,
                role="owner",
            )
        )
        session.add(
            Domain(
                id=domain_id,
                organization_id=org_id,
                hostname=f"signed-{org_id.hex[:6]}.example.com",
                verification_token="secscan-verify=" + "b" * 64,
                verification_method="dns_txt",
                is_verified=True,
                verified_at=now,
                verification_expires_at=now + timedelta(days=90),
            )
        )
        await session.flush()
        session.add(
            ScanJob(
                id=scan_id,
                organization_id=org_id,
                domain_id=domain_id,
                trigger_type="manual",
                status=scan_status,
                score=91 if scan_status == "completed" else None,
                findings_summary={"total": 0},
                started_at=now - timedelta(seconds=30),
                completed_at=now if scan_status == "completed" else None,
            )
        )
        await session.flush()
        if create_pdf and storage_key is not None:
            session.add(
                ScanReport(
                    organization_id=org_id,
                    scan_job_id=scan_id,
                    format="pdf",
                    storage_key=storage_key,
                    sha256_hash=hashlib.sha256(_SAMPLE_PDF_BYTES).hexdigest(),
                    file_size_bytes=len(_SAMPLE_PDF_BYTES),
                    generated_at=now,
                )
            )
        await session.commit()

    return {
        "org_id": org_id,
        "owner_id": owner_id,
        "domain_id": domain_id,
        "scan_id": scan_id,
    }


async def _cleanup_org(
    session_factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> None:
    async with session_factory() as session:
        await session.execute(delete(Organization).where(Organization.id == org_id))
        await session.commit()


# ---------------------------------------------------------------------------
# 1. End-to-End Mint + Public Download + Security Headers + INV-11 Invalidation
# ---------------------------------------------------------------------------


async def test_e2e_mint_15m_link_audit_public_download_and_purge_invalidation(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    seed = await _seed_org_scan_and_pdf(session_factory, tmp_path)
    org_id = seed["org_id"]
    owner_id = seed["owner_id"]
    scan_id = seed["scan_id"]
    limiter = _AllowAllRateLimiter()

    try:
        app = _build_app(
            db_engine,
            session_factory,
            reports_dir=tmp_path,
            rate_limiter=limiter,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # Mint with omitted body -> defaults to 900s (15 minutes)
            mint_res = await client.post(
                f"/api/v1/orgs/{org_id}/scans/{scan_id}/report-link",
                headers={"X-User-ID": str(owner_id)},
            )
            assert mint_res.status_code == 200
            minted = mint_res.json()
            assert minted["ttl_seconds"] == 900
            download_url: str = minted["download_url"]
            assert download_url.startswith("/api/v1/public/reports/download?token=")
            raw_token = download_url.split("token=", 1)[1]

            # Verify audit_logs entry exists and contains ZERO raw token substring
            async with session_factory() as session:
                logs = (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.organization_id == org_id,
                            AuditLog.action == "report.signed_link_created",
                        )
                    )
                ).scalars().all()
                assert len(logs) == 1
                meta = logs[0].event_metadata
                assert meta["scan_id"] == str(scan_id)
                assert meta["ttl_seconds"] == 900
                assert isinstance(meta["jti"], str) and len(meta["jti"]) >= 8
                assert raw_token not in json.dumps(meta)

            # Public download with ZERO auth headers returns PDF + strict security headers
            dl_res = await client.get(download_url)
            assert dl_res.status_code == 200
            assert dl_res.content == _SAMPLE_PDF_BYTES
            assert dl_res.content.startswith(b"%PDF-")
            assert dl_res.headers["content-type"].startswith("application/pdf")
            assert dl_res.headers["content-disposition"] == (
                f'attachment; filename="secscan-report-{scan_id}.pdf"'
            )
            assert dl_res.headers["cache-control"] == "private, no-store"
            assert dl_res.headers["x-content-type-options"] == "nosniff"
            assert dl_res.headers["referrer-policy"] == "no-referrer"
            assert len(limiter.calls) == 1
            assert limiter.calls[0][0] == "public_report_download"
            assert limiter.calls[0][2] == 30

            # INV-11 instant invalidation when org purge is requested
            async with session_factory() as session:
                await session.execute(
                    update(Organization)
                    .where(Organization.id == org_id)
                    .values(purge_requested_at=datetime.now(UTC), purge_state="requested")
                )
                await session.commit()

            purged_dl = await client.get(download_url)
            assert purged_dl.status_code == 404
    finally:
        await _cleanup_org(session_factory, org_id)


# ---------------------------------------------------------------------------
# 2. Token Tampering, Mutated Payload & Expiry Rejection (HTTP 401)
# ---------------------------------------------------------------------------


async def test_signed_report_download_rejects_tampered_expired_and_garbage_tokens(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    seed = await _seed_org_scan_and_pdf(session_factory, tmp_path)
    org_id = seed["org_id"]
    scan_id = seed["scan_id"]

    valid_token, _, _ = mint_report_download_token(
        org_id,
        scan_id,
        ttl_seconds=900,
        secret=_TEST_SIGNING_KEY,
    )
    payload_b64, sig_b64 = valid_token.split(".", 1)

    # 1. Mutated signature
    flipped_char = "A" if sig_b64[0] != "A" else "B"
    mutated_sig_token = f"{payload_b64}.{flipped_char}{sig_b64[1:]}"

    # 2. Mutated payload (different scan_id with original signature)
    fake_payload = base64.urlsafe_b64encode(
        json.dumps({
            "v": 1,
            "org_id": str(org_id),
            "scan_id": str(uuid.uuid4()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=15)).timestamp()),
            "jti": "deadbeef12345678",
        }).encode()
    ).decode("ascii").rstrip("=")
    mutated_payload_token = f"{fake_payload}.{sig_b64}"

    # 3. Expired token (exp in the past)
    expired_token, _, _ = mint_report_download_token(
        org_id,
        scan_id,
        ttl_seconds=60,
        secret=_TEST_SIGNING_KEY,
        now=datetime.now(UTC) - timedelta(minutes=10),
    )

    with pytest.raises(InvalidSignedTokenError):
        verify_report_download_token(expired_token, secret=_TEST_SIGNING_KEY)

    try:
        app = _build_app(db_engine, session_factory, reports_dir=tmp_path)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            for bad_token in (
                mutated_sig_token,
                mutated_payload_token,
                expired_token,
                "not-a-valid-token",
                "onlyonepart",
                ".emptypayload",
            ):
                res = await client.get(
                    "/api/v1/public/reports/download",
                    params={"token": bad_token},
                )
                assert res.status_code == 401, (
                    f"Expected 401 for {bad_token!r}, got {res.status_code}"
                )
    finally:
        await _cleanup_org(session_factory, org_id)


# ---------------------------------------------------------------------------
# 3. Validation (422), Cross-Org Isolation (404), Non-Completed (409) & X-API-Key
# ---------------------------------------------------------------------------


async def test_signed_link_validation_rls_state_conflict_and_scoped_api_key(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    org_a = await _seed_org_scan_and_pdf(session_factory, tmp_path)
    org_b = await _seed_org_scan_and_pdf(session_factory, tmp_path)
    running_org = await _seed_org_scan_and_pdf(
        session_factory,
        tmp_path,
        scan_status="running",
        create_pdf=False,
    )

    good_key_plain = "secscan_k_" + "validScansReadKey1234567890"
    weak_key_plain = "secscan_k_" + "domainsOnlyScopeKey12345678"

    async with session_factory() as session:
        session.add_all([
            ApiKey(
                organization_id=org_a["org_id"],
                name="CI Report Reader",
                key_prefix=good_key_plain[:14],
                key_hash=hash_api_key(good_key_plain, salt=_TEST_IP_SALT),
                scopes=["scans:read"],
            ),
            ApiKey(
                organization_id=org_a["org_id"],
                name="Domains Only Key",
                key_prefix=weak_key_plain[:14],
                key_hash=hash_api_key(weak_key_plain, salt=_TEST_IP_SALT),
                scopes=["domains:read"],
            ),
        ])
        await session.commit()

    try:
        app = _build_app(db_engine, session_factory, reports_dir=tmp_path)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # TTL bounds validation (422)
            for invalid_ttl in (30, 7200):
                res_ttl = await client.post(
                    f"/api/v1/orgs/{org_a['org_id']}/scans/{org_a['scan_id']}/report-link",
                    headers={"X-User-ID": str(org_a["owner_id"])},
                    json={"ttl_seconds": invalid_ttl},
                )
                assert res_ttl.status_code == 422

            # Cross-org mint (Org A owner attempting Org B scan under Org A path) -> 404
            res_idor = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/scans/{org_b['scan_id']}/report-link",
                headers={"X-User-ID": str(org_a["owner_id"])},
                json={"ttl_seconds": 900},
            )
            assert res_idor.status_code == 404

            # Non-completed scan -> 409 Conflict
            res_running = await client.post(
                f"/api/v1/orgs/{running_org['org_id']}/scans/{running_org['scan_id']}/report-link",
                headers={"X-User-ID": str(running_org["owner_id"])},
                json={"ttl_seconds": 900},
            )
            assert res_running.status_code == 409

            # Scoped X-API-Key with scans:read -> 200 OK
            res_key_ok = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/scans/{org_a['scan_id']}/report-link",
                headers={"X-API-Key": good_key_plain},
                json={"ttl_seconds": 300},
            )
            assert res_key_ok.status_code == 200
            assert res_key_ok.json()["ttl_seconds"] == 300

            # Scoped X-API-Key missing scans:read/reports:read -> 403 Forbidden
            res_key_denied = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/scans/{org_a['scan_id']}/report-link",
                headers={"X-API-Key": weak_key_plain},
                json={"ttl_seconds": 300},
            )
            assert res_key_denied.status_code == 403
    finally:
        await _cleanup_org(session_factory, org_a["org_id"])
        await _cleanup_org(session_factory, org_b["org_id"])
        await _cleanup_org(session_factory, running_org["org_id"])


# ---------------------------------------------------------------------------
# 4. Storage Containment & Zero-Dependency SigV4 S3/R2 Unit Tests
# ---------------------------------------------------------------------------


async def test_local_report_storage_blocks_path_traversal_and_supports_inv11_purge(
    tmp_path: Path,
) -> None:
    storage = LocalReportStorage(tmp_path)
    org_id = uuid.uuid4()
    scan_id = uuid.uuid4()

    for unsafe_key in (
        "../secret.pdf",
        "/etc/passwd",
        f"{org_id}/../../etc/passwd",
        f"{org_id}\\{scan_id}.pdf",
        f"{org_id}/{scan_id}.pdf\x00.txt",
        "not-a-uuid/file.pdf",
    ):
        with pytest.raises(ValueError):
            validate_report_storage_key(unsafe_key)
        with pytest.raises(ValueError):
            await storage.read_report(unsafe_key)

    key = await storage.save_report(org_id, scan_id, _SAMPLE_PDF_BYTES)
    assert key == f"{org_id}/{scan_id}.pdf"
    assert await storage.read_report(key) == _SAMPLE_PDF_BYTES

    deleted = await storage.delete_org_reports(org_id)
    assert deleted == 1
    assert await storage.read_report(key) is None


async def test_s3_compatible_storage_sigv4_put_get_and_inv11_delete_org_reports() -> None:
    org_id = uuid.uuid4()
    scan_1 = uuid.uuid4()
    scan_2 = uuid.uuid4()
    key_1 = f"{org_id}/{scan_1}.pdf"
    key_2 = f"{org_id}/{scan_2}.pdf"
    foreign_key = f"{uuid.uuid4()}/{uuid.uuid4()}.pdf"

    stored: dict[str, bytes] = {}
    recorded: list[tuple[str, str, dict[str, str]]] = []

    def _s3_handler(request: httpx.Request) -> httpx.Response:
        headers_lower = {k.lower(): v for k, v in request.headers.items()}
        recorded.append((request.method, str(request.url), headers_lower))

        # Every S3/R2 request MUST carry valid AWS SigV4 headers.
        assert headers_lower["authorization"].startswith("AWS4-HMAC-SHA256 Credential=")
        assert (
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date"
            in headers_lower["authorization"]
        )
        assert len(headers_lower["x-amz-date"]) == 16
        expected_body_sha = hashlib.sha256(request.content).hexdigest()
        assert headers_lower["x-amz-content-sha256"] == expected_body_sha

        path = request.url.path
        if request.method == "PUT":
            assert headers_lower["content-type"] == "application/pdf"
            obj_key = path.removeprefix("/secscan-reports/")
            stored[obj_key] = request.content
            return httpx.Response(200)

        if request.method == "GET" and "list-type=2" in str(request.url):
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                "<IsTruncated>false</IsTruncated>"
                f"<Contents><Key>{key_1}</Key></Contents>"
                f"<Contents><Key>{key_2}</Key></Contents>"
                f"<Contents><Key>{foreign_key}</Key></Contents>"
                "</ListBucketResult>"
            ).encode()
            return httpx.Response(
                200,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
            )

        if request.method == "GET":
            obj_key = path.removeprefix("/secscan-reports/")
            if obj_key not in stored:
                return httpx.Response(404)
            return httpx.Response(200, content=stored[obj_key])

        if request.method == "DELETE":
            obj_key = path.removeprefix("/secscan-reports/")
            stored.pop(obj_key, None)
            return httpx.Response(204)

        return httpx.Response(405)

    s3 = S3CompatibleReportStorage(
        endpoint_url="https://account123.r2.cloudflarestorage.com",
        bucket="secscan-reports",
        access_key_id="R2TEST" + "ACCESSKEY12345",
        secret_access_key="R2TEST" + "SECRETKEY67890ABCDEF",
        region="auto",
        transport=httpx.MockTransport(_s3_handler),
    )

    saved_1 = await s3.save_report(org_id, scan_1, _SAMPLE_PDF_BYTES)
    saved_2 = await s3.save_report(org_id, scan_2, _SAMPLE_PDF_BYTES)
    assert saved_1 == key_1
    assert saved_2 == key_2

    assert await s3.read_report(key_1) == _SAMPLE_PDF_BYTES
    assert await s3.read_report(f"{org_id}/{uuid.uuid4()}.pdf") is None

    # INV-11 purge deletes ONLY objects under {org_id}/ (never foreign_key)
    deleted_count = await s3.delete_org_reports(org_id)
    assert deleted_count == 2
    assert key_1 not in stored
    assert key_2 not in stored
    assert all(foreign_key not in url for method, url, _ in recorded if method == "DELETE")
