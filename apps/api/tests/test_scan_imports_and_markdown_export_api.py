"""Build #30 API tests: Authorized Scan Imports (SARIF / Nuclei JSONL) & Markdown Exporters."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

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

from app.core.auth import AuthContext, get_current_user_id
from app.core.config import Settings, get_settings
from app.core.queue import get_scan_queue
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import (
    AuditLog,
    Domain,
    Finding,
    Organization,
    OrganizationMember,
    ScanJob,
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
        app_name="SecScan-Import-Test",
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


async def _seed_org(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    prefix: str,
) -> dict[str, uuid.UUID]:
    owner_id = uuid.uuid4()
    member_id = uuid.uuid4()
    viewer_id = uuid.uuid4()
    slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)

    async with session_factory() as session:
        org = Organization(
            name=f"Import Org {slug}",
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
            (member_id, "member"),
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
        await session.commit()
        return {
            "org_id": org.id,
            "owner_id": owner_id,
            "member_id": member_id,
            "viewer_id": viewer_id,
            "domain_id": domain.id,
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


def _sample_sarif_payload(hostname: str) -> str:
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep-Pentest",
                        "rules": [
                            {
                                "id": "cors-reflected-creds",
                                "shortDescription": {
                                    "text": (
                                        "CORS Reflects Origin With Credentials "
                                        "<script>alert(1)</script>"
                                    )
                                },
                                "defaultConfiguration": {"level": "error"},
                                "properties": {
                                    "security-severity": "7.8",
                                    "tags": ["security", "CWE-942"],
                                },
                                "help": {
                                    "text": (
                                        "Use an explicit CORS allowlist instead "
                                        "of echoing Origin."
                                    )
                                },
                                "helpUri": "https://cwe.mitre.org/data/definitions/942.html",
                            },
                            {
                                "id": "missing-hsts",
                                "shortDescription": {"text": "Missing HSTS Header"},
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {"tags": ["CWE-319"]},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "cors-reflected-creds",
                        "level": "error",
                        "message": {"text": "Reflected Origin with credentials at /api/me"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"https://{hostname}/api/me"},
                                    "region": {
                                        "snippet": {
                                            "text": "Access-Control-Allow-Credentials: true"
                                        }
                                    },
                                }
                            }
                        ],
                    },
                    # Intentional duplicate to verify within-import deduplication
                    {
                        "ruleId": "cors-reflected-creds",
                        "level": "error",
                        "message": {"text": "Duplicate occurrence at /api/me/"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"https://{hostname}/api/me/"}
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "missing-hsts",
                        "level": "warning",
                        "message": {"text": "Strict-Transport-Security absent"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"https://{hostname}/"}
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    return json.dumps(doc)


# ---------------------------------------------------------------------------
# 1. Valid SARIF 2.1.0 Import + Markdown Exports (Scan & Single Finding)
# ---------------------------------------------------------------------------


async def test_sarif_import_dedup_audit_and_markdown_exports(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_a = await _seed_org(session_factory, prefix="imp-a")
    org_b = await _seed_org(session_factory, prefix="imp-b")

    try:
        app_member = _build_app(db_engine, session_factory, actor_user_id=org_a["member_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_member),
            base_url="http://test",
        ) as client:
            r_imp = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json={
                    "domain_id": str(org_a["domain_id"]),
                    "format": "sarif",
                    "payload": _sample_sarif_payload("imp.example.org"),
                    "engagement_ref": "H1-2027-ACME-001",
                    "authorization_attestation": True,
                },
            )
            assert r_imp.status_code == 201
            data = r_imp.json()
            assert data["source"] == "import_sarif"
            assert data["engagement_ref"] == "H1-2027-ACME-001"
            assert data["imported_count"] == 2
            assert data["deduplicated_count"] == 1
            # 1 high (-12) + 1 medium (-5) = 83 (Grade B)
            assert data["security_score"] == 83
            assert data["security_grade"] == "B"
            scan_id = data["scan_id"]

            # Scan-level Markdown export
            r_md = await client.get(
                f"/api/v1/orgs/{org_a['org_id']}/scans/{scan_id}/export",
                params={"format": "markdown"},
            )
            assert r_md.status_code == 200
            assert r_md.headers["content-type"].startswith("text/markdown")
            assert r_md.headers["cache-control"] == "no-store"
            assert f"secscan-report-{scan_id[:8]}.md" in r_md.headers["content-disposition"]
            md_body = r_md.text
            assert "## Executive Summary" in md_body
            assert "H1-2027-ACME-001" in md_body
            assert "83/100 (Grade B)" in md_body
            assert "| Critical | 0 |" in md_body
            assert "| High | 1 |" in md_body
            assert "| Medium | 1 |" in md_body
            # HTML script tag in title MUST be escaped
            assert "<script>" not in md_body
            assert "&lt;script&gt;" in md_body

            # Scan-level CSV / JSON / SARIF formats also succeed cleanly
            for fmt, expected_ct in (
                ("csv", "text/csv"),
                ("json", "application/json"),
                ("sarif", "application/sarif+json"),
            ):
                r_alt = await client.get(
                    f"/api/v1/orgs/{org_a['org_id']}/scans/{scan_id}/export",
                    params={"format": fmt},
                )
                assert r_alt.status_code == 200
                assert r_alt.headers["content-type"].startswith(expected_ct)

            # Single-finding HackerOne / Bugcrowd Markdown export
            r_findings = await client.get(
                f"/api/v1/orgs/{org_a['org_id']}/scans/{scan_id}/findings",
            )
            assert r_findings.status_code == 200
            finding_id = r_findings.json()["items"][0]["id"]

            r_fmd = await client.get(
                f"/api/v1/orgs/{org_a['org_id']}/findings/{finding_id}/export/markdown",
            )
            assert r_fmd.status_code == 200
            assert r_fmd.headers["content-type"].startswith("text/markdown")
            assert r_fmd.headers["cache-control"] == "no-store"
            fmd_body = r_fmd.text
            for section in (
                "## Summary",
                "## Affected Asset",
                "## Severity & Classification",
                "## Technical Evidence",
                "## Impact",
                "## Recommended Remediation",
                "## Supporting References",
            ):
                assert section in fmd_body
            assert "<script>" not in fmd_body

        # Verify persisted ScanJob provenance and audit_logs record
        async with session_factory() as session:
            scan_row = await session.get(ScanJob, uuid.UUID(scan_id))
            assert scan_row is not None
            assert scan_row.source == "import_sarif"
            assert scan_row.engagement_ref == "H1-2027-ACME-001"
            assert scan_row.status == "completed"

            logs = list(
                (
                    await session.execute(
                        select(AuditLog).where(
                            AuditLog.organization_id == org_a["org_id"],
                            AuditLog.action == "scan.external_imported",
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 1
            assert logs[0].event_metadata["format"] == "sarif"
            assert logs[0].event_metadata["imported_count"] == 2
            assert logs[0].event_metadata["engagement_ref"] == "H1-2027-ACME-001"

        # Cross-org isolation on scan & finding Markdown exports -> 404
        app_b = _build_app(db_engine, session_factory, actor_user_id=org_b["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_b),
            base_url="http://test",
        ) as client:
            r_cross_scan = await client.get(
                f"/api/v1/orgs/{org_b['org_id']}/scans/{scan_id}/export",
                params={"format": "markdown"},
            )
            assert r_cross_scan.status_code == 404

            r_cross_finding = await client.get(
                f"/api/v1/orgs/{org_b['org_id']}/findings/{finding_id}/export/markdown",
            )
            assert r_cross_finding.status_code == 404
    finally:
        await _cleanup_orgs(session_factory, [org_a["org_id"], org_b["org_id"]])


# ---------------------------------------------------------------------------
# 2. Nuclei JSONL Import with INV-06 Secret Redaction & Re-Import Idempotency
# ---------------------------------------------------------------------------


async def test_nuclei_jsonl_import_redacts_secrets_and_is_idempotent(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    seed = await _seed_org(session_factory, prefix="nuc")
    # Synthetic secret via concatenation (Push Protection clean)
    synthetic_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"

    nuclei_line = json.dumps(
        {
            "template-id": "exposed-env-aws",
            "info": {
                "name": "Exposed Environment Credentials",
                "severity": "critical",
                "description": f"Found AWS key {synthetic_aws} inside /.env response",
                "reference": ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
                "classification": {"cwe-id": ["CWE-200"]},
            },
            "host": "https://nuc.example.org",
            "matched-at": "https://nuc.example.org/.env",
            "extracted-results": [f"AWS_ACCESS_KEY_ID={synthetic_aws}"],
            "curl-command": f"curl -H 'Authorization: Bearer superSecretBearerToken1234' https://nuc.example.org/.env?k={synthetic_aws}",
        }
    )

    try:
        app = _build_app(db_engine, session_factory, actor_user_id=seed["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            payload = {
                "domain_id": str(seed["domain_id"]),
                "format": "nuclei_jsonl",
                "payload": nuclei_line,
                "engagement_ref": "Client Q1 Pentest RoE",
                "authorization_attestation": True,
            }
            r1 = await client.post(f"/api/v1/orgs/{seed['org_id']}/imports/scan", json=payload)
            assert r1.status_code == 201
            assert r1.json()["source"] == "import_nuclei"
            assert r1.json()["security_score"] == 75
            assert r1.json()["security_grade"] == "C"

            # Re-importing the exact same report succeeds idempotently (no 500 UniqueViolation)
            r2 = await client.post(f"/api/v1/orgs/{seed['org_id']}/imports/scan", json=payload)
            assert r2.status_code == 201

            # Verify INV-06 secret redaction in DB & in Markdown export
            async with session_factory() as session:
                rows = list(
                    (
                        await session.execute(
                            select(Finding).where(Finding.organization_id == seed["org_id"])
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(rows) == 1
                f_row = rows[0]
                serialized = json.dumps(f_row.evidence) + (f_row.remediation_summary or "")
                assert synthetic_aws not in serialized
                assert "superSecretBearerToken1234" not in serialized
                assert "[REDACTED_AWS_KEY]" in serialized
                assert "[REDACTED_AUTH_HEADER]" in serialized

            r_md = await client.get(
                f"/api/v1/orgs/{seed['org_id']}/findings/{f_row.id}/export/markdown",
            )
            assert r_md.status_code == 200
            assert synthetic_aws not in r_md.text
            assert "[REDACTED_AWS_KEY]" in r_md.text
    finally:
        await _cleanup_orgs(session_factory, [seed["org_id"]])


# ---------------------------------------------------------------------------
# 3. Negative Validation, Payload Limits, RLS & RBAC Enforcement
# ---------------------------------------------------------------------------


async def test_import_validation_size_limits_rls_and_rbac(
    db_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    org_a = await _seed_org(session_factory, prefix="neg-a")
    org_b = await _seed_org(session_factory, prefix="neg-b")

    try:
        read_only_key = await _create_api_key(
            session_factory,
            org_id=org_a["org_id"],
            owner_id=org_a["owner_id"],
            scopes=["scans:read", "findings:read"],
            name="Read Only Key",
        )
        write_key = await _create_api_key(
            session_factory,
            org_id=org_a["org_id"],
            owner_id=org_a["owner_id"],
            scopes=["scans:write"],
            name="Import Writer Key",
        )

        app_owner = _build_app(db_engine, session_factory, actor_user_id=org_a["owner_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_owner),
            base_url="http://test",
        ) as client:
            # 1. authorization_attestation=False -> 422
            r_no_att = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json={
                    "domain_id": str(org_a["domain_id"]),
                    "format": "sarif",
                    "payload": _sample_sarif_payload("a.example.org"),
                    "authorization_attestation": False,
                },
            )
            assert r_no_att.status_code == 422

            # 2. Payload > 2 MiB -> 422
            oversized = "x" * (2 * 1024 * 1024 + 10)
            r_big = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json={
                    "domain_id": str(org_a["domain_id"]),
                    "format": "nuclei_jsonl",
                    "payload": oversized,
                    "authorization_attestation": True,
                },
            )
            assert r_big.status_code == 422

            # 3. > 500 findings -> 422
            many_lines = "\n".join(
                json.dumps(
                    {
                        "template-id": f"rule-{i}",
                        "info": {"name": f"Rule {i}", "severity": "info"},
                        "matched-at": f"https://a.example.org/{i}",
                    }
                )
                for i in range(501)
            )
            r_501 = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json={
                    "domain_id": str(org_a["domain_id"]),
                    "format": "nuclei_jsonl",
                    "payload": many_lines,
                    "authorization_attestation": True,
                },
            )
            assert r_501.status_code == 422

            # 4. Malformed JSON / invalid SARIF -> 422
            for bad_fmt, bad_payload in (
                ("sarif", "{not valid json"),
                ("sarif", json.dumps({"version": "2.1.0", "runs": []})),
                ("nuclei_jsonl", '{"missing_template_id": true}'),
            ):
                r_bad = await client.post(
                    f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                    json={
                        "domain_id": str(org_a["domain_id"]),
                        "format": bad_fmt,
                        "payload": bad_payload,
                        "authorization_attestation": True,
                    },
                )
                assert r_bad.status_code == 422

            # 5. Cross-org domain_id (RLS isolation) -> 404
            r_cross_dom = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json={
                    "domain_id": str(org_b["domain_id"]),
                    "format": "sarif",
                    "payload": _sample_sarif_payload("b.example.org"),
                    "authorization_attestation": True,
                },
            )
            assert r_cross_dom.status_code == 404

        # 6. Viewer role -> 403 Forbidden
        app_viewer = _build_app(db_engine, session_factory, actor_user_id=org_a["viewer_id"])
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_viewer),
            base_url="http://test",
        ) as client:
            r_viewer = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json={
                    "domain_id": str(org_a["domain_id"]),
                    "format": "sarif",
                    "payload": _sample_sarif_payload("a.example.org"),
                    "authorization_attestation": True,
                },
            )
            assert r_viewer.status_code == 403

        # 7. X-API-Key: read-only -> 403; scans:write -> 201
        app_key = _build_app(db_engine, session_factory, actor_user_id=None)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_key),
            base_url="http://test",
        ) as client:
            body = {
                "domain_id": str(org_a["domain_id"]),
                "format": "sarif",
                "payload": _sample_sarif_payload("a.example.org"),
                "authorization_attestation": True,
            }
            r_ro = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json=body,
                headers={"X-API-Key": read_only_key},
            )
            assert r_ro.status_code == 403

            r_rw = await client.post(
                f"/api/v1/orgs/{org_a['org_id']}/imports/scan",
                json=body,
                headers={"X-API-Key": write_key},
            )
            assert r_rw.status_code == 201
    finally:
        await _cleanup_orgs(session_factory, [org_a["org_id"], org_b["org_id"]])
