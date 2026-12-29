"""Unit and integration tests for Supabase JWKS JWT verification and auth fail-closed config."""

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from pydantic import PostgresDsn, RedisDsn, ValidationError
from pydantic_settings import SettingsConfigDict
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.auth import (
    AsyncJWKSClient,
    AuthenticationError,
    get_jwks_client,
    verify_bearer_token,
)
from app.core.config import Settings, get_settings
from app.core.redis import get_redis
from app.db.session import SqlAlchemyDbPinger, get_db, get_db_pinger
from app.main import create_app
from app.models import Organization, OrganizationMember

_TEST_ISSUER = "https://project.supabase.co/auth/v1"
_TEST_AUDIENCE = "authenticated"
_TEST_JWKS_URL = "https://project.supabase.co/auth/v1/.well-known/jwks.json"


class _HealthyRedisStub:
    async def ping(self) -> bool:
        return True

    async def aclose(self) -> None:
        return None


def _generate_rsa_keypair() -> RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _public_jwk_dict(private_key: RSAPrivateKey, kid: str) -> dict[str, Any]:
    raw = RSAAlgorithm.to_jwk(private_key.public_key())
    parsed: dict[str, Any] = json.loads(raw) if isinstance(raw, str) else dict(raw)
    parsed["kid"] = kid
    parsed["use"] = "sig"
    parsed["alg"] = "RS256"
    return parsed


def _make_settings(*, env: str = "production", jwt_dev_bypass: bool = False) -> Settings:
    live_settings = get_settings()
    return Settings(
        env=env,  # type: ignore[arg-type]
        app_name="SecScan",
        redis_url=RedisDsn("redis://localhost:6379/0"),
        database_url=PostgresDsn(str(live_settings.database_url)),
        log_level="WARNING",
        supabase_jwks_url=_TEST_JWKS_URL,
        supabase_jwt_audience=_TEST_AUDIENCE,
        supabase_jwt_issuer=_TEST_ISSUER,
        jwks_cache_ttl_seconds=3600,
        jwt_dev_bypass=jwt_dev_bypass,
        ip_hash_salt="test-suite-unique-salt-value-0123456789",
        channel_encryption_key="dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )


def _sign_rs256_jwt(
    private_key: RSAPrivateKey,
    *,
    kid: str,
    sub: str,
    aud: str = _TEST_AUDIENCE,
    iss: str = _TEST_ISSUER,
    exp_delta: timedelta = timedelta(minutes=15),
) -> str:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": sub,
        "aud": aud,
        "iss": iss,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + exp_delta).timestamp()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture(scope="module")
def rsa_primary_key() -> RSAPrivateKey:
    return _generate_rsa_keypair()


@pytest.fixture(scope="module")
def rsa_rotated_key() -> RSAPrivateKey:
    return _generate_rsa_keypair()


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_settings()
    engine = create_async_engine(str(settings.database_url), poolclass=NullPool)
    try:
        yield engine
    finally:
        await engine.dispose()


def _make_mock_jwks_client(
    jwks_responses: list[dict[str, Any]],
    *,
    clock_box: list[float] | None = None,
) -> tuple[AsyncJWKSClient, list[int]]:
    call_count = [0]

    def _handler(request: httpx.Request) -> httpx.Response:
        idx = min(call_count[0], len(jwks_responses) - 1)
        call_count[0] += 1
        return httpx.Response(200, json=jwks_responses[idx])

    transport = httpx.MockTransport(_handler)
    http_client = httpx.AsyncClient(transport=transport)
    clock_val = clock_box if clock_box is not None else [1000.0]
    jwks_client = AsyncJWKSClient(
        _TEST_JWKS_URL,
        cache_ttl_seconds=3600,
        refresh_cooldown_seconds=30.0,
        http_client=http_client,
        clock=lambda: clock_val[0],
    )
    return (jwks_client, call_count)


async def test_verify_bearer_token_accepts_valid_rs256_jwt(
    rsa_primary_key: RSAPrivateKey,
) -> None:
    user_id = uuid.uuid4()
    jwks_client, calls = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    token = _sign_rs256_jwt(rsa_primary_key, kid="kid-primary", sub=str(user_id))

    resolved = await verify_bearer_token(token, _make_settings(), jwks_client)
    resolved_cached = await verify_bearer_token(token, _make_settings(), jwks_client)

    assert resolved == user_id
    assert resolved_cached == user_id
    assert calls[0] == 1  # Second verification served from TTL cache.


async def test_verify_bearer_token_rejects_expired_jwt(rsa_primary_key: RSAPrivateKey) -> None:
    jwks_client, _ = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    token = _sign_rs256_jwt(
        rsa_primary_key,
        kid="kid-primary",
        sub=str(uuid.uuid4()),
        exp_delta=timedelta(minutes=-5),
    )

    with pytest.raises(AuthenticationError):
        await verify_bearer_token(token, _make_settings(), jwks_client)


async def test_verify_bearer_token_rejects_wrong_audience_and_issuer(
    rsa_primary_key: RSAPrivateKey,
) -> None:
    jwks_client, _ = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    wrong_aud = _sign_rs256_jwt(
        rsa_primary_key,
        kid="kid-primary",
        sub=str(uuid.uuid4()),
        aud="wrong-audience",
    )
    wrong_iss = _sign_rs256_jwt(
        rsa_primary_key,
        kid="kid-primary",
        sub=str(uuid.uuid4()),
        iss="https://evil.example.com/auth/v1",
    )

    with pytest.raises(AuthenticationError):
        await verify_bearer_token(wrong_aud, _make_settings(), jwks_client)
    with pytest.raises(AuthenticationError):
        await verify_bearer_token(wrong_iss, _make_settings(), jwks_client)


async def test_verify_bearer_token_rejects_tampered_payload_and_bad_signature(
    rsa_primary_key: RSAPrivateKey,
    rsa_rotated_key: RSAPrivateKey,
) -> None:
    jwks_client, _ = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    # Signed with a different private key while claiming kid-primary.
    forged = _sign_rs256_jwt(rsa_rotated_key, kid="kid-primary", sub=str(uuid.uuid4()))
    with pytest.raises(AuthenticationError):
        await verify_bearer_token(forged, _make_settings(), jwks_client)

    # Tampered signature segment.
    valid = _sign_rs256_jwt(rsa_primary_key, kid="kid-primary", sub=str(uuid.uuid4()))
    parts = valid.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    with pytest.raises(AuthenticationError):
        await verify_bearer_token(tampered, _make_settings(), jwks_client)


async def test_verify_bearer_token_blocks_alg_none_and_hs256_confusion(
    rsa_primary_key: RSAPrivateKey,
) -> None:
    jwks_client, calls = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    now = int(datetime.now(UTC).timestamp())
    claims = {
        "sub": str(uuid.uuid4()),
        "aud": _TEST_AUDIENCE,
        "iss": _TEST_ISSUER,
        "iat": now,
        "exp": now + 600,
    }

    none_jwt = jwt.encode(claims, key="", algorithm="none", headers={"kid": "kid-primary"})
    hs256_jwt = jwt.encode(
        claims,
        key="symmetric-confusion-key-0123456789",
        algorithm="HS256",
        headers={"kid": "kid-primary"},
    )

    with pytest.raises(AuthenticationError):
        await verify_bearer_token(none_jwt, _make_settings(), jwks_client)
    with pytest.raises(AuthenticationError):
        await verify_bearer_token(hs256_jwt, _make_settings(), jwks_client)

    # Algorithm allowlist rejected both tokens before ever touching JWKS.
    assert calls[0] == 0


async def test_unknown_kid_triggers_single_refresh_on_key_rotation(
    rsa_primary_key: RSAPrivateKey,
    rsa_rotated_key: RSAPrivateKey,
) -> None:
    user_id = uuid.uuid4()
    clock_box = [1000.0]
    jwks_client, calls = _make_mock_jwks_client(
        [
            {"keys": [_public_jwk_dict(rsa_primary_key, "kid-v1")]},
            {
                "keys": [
                    _public_jwk_dict(rsa_primary_key, "kid-v1"),
                    _public_jwk_dict(rsa_rotated_key, "kid-v2"),
                ]
            },
        ],
        clock_box=clock_box,
    )
    settings = _make_settings()

    # Warm cache with kid-v1.
    tok_v1 = _sign_rs256_jwt(rsa_primary_key, kid="kid-v1", sub=str(user_id))
    assert await verify_bearer_token(tok_v1, settings, jwks_client) == user_id
    assert calls[0] == 1

    # Arrive with rotated kid-v2 -> triggers exactly 1 forced refresh and succeeds.
    tok_v2 = _sign_rs256_jwt(rsa_rotated_key, kid="kid-v2", sub=str(user_id))
    assert await verify_bearer_token(tok_v2, settings, jwks_client) == user_id
    assert calls[0] == 2

    # Arrive with nonexistent kid-v3 within 30s cooldown -> rejects WITHOUT fetching again.
    clock_box[0] += 5.0
    tok_v3 = _sign_rs256_jwt(rsa_rotated_key, kid="kid-v3", sub=str(user_id))
    with pytest.raises(AuthenticationError):
        await verify_bearer_token(tok_v3, settings, jwks_client)
    assert calls[0] == 2


async def test_unknown_kid_absent_after_refresh_fails_with_401(
    rsa_primary_key: RSAPrivateKey,
) -> None:
    clock_box = [1000.0]
    jwks_client, calls = _make_mock_jwks_client(
        [
            {"keys": [_public_jwk_dict(rsa_primary_key, "kid-v1")]},
            {"keys": [_public_jwk_dict(rsa_primary_key, "kid-v1")]},
        ],
        clock_box=clock_box,
    )
    settings = _make_settings()
    valid_tok = _sign_rs256_jwt(rsa_primary_key, kid="kid-v1", sub=str(uuid.uuid4()))
    await verify_bearer_token(valid_tok, settings, jwks_client)
    assert calls[0] == 1

    missing_kid_tok = _sign_rs256_jwt(rsa_primary_key, kid="kid-unknown", sub=str(uuid.uuid4()))
    with pytest.raises(AuthenticationError):
        await verify_bearer_token(missing_kid_tok, settings, jwks_client)
    assert calls[0] == 2


async def test_verify_bearer_token_rejects_non_uuid_sub(rsa_primary_key: RSAPrivateKey) -> None:
    jwks_client, _ = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    token = _sign_rs256_jwt(rsa_primary_key, kid="kid-primary", sub="not-a-valid-uuid")

    with pytest.raises(AuthenticationError):
        await verify_bearer_token(token, _make_settings(), jwks_client)


def test_settings_fail_fast_in_production_for_missing_jwks_issuer_salt_or_dev_bypass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class IsolatedSettings(Settings):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secscan:pw@postgres:5432/secscan")
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("SUPABASE_JWKS_URL", raising=False)
    monkeypatch.delenv("SUPABASE_JWT_ISSUER", raising=False)
    monkeypatch.setenv("IP_HASH_SALT", "prod-unique-random-salt-0123456789")
    monkeypatch.setenv(
        "CHANNEL_ENCRYPTION_KEY",
        "dGVzdC1zdWl0ZS0zMi1ieXRlLWFlczI1Ni1rZXktMDE=",
    )
    monkeypatch.setenv("JWT_DEV_BYPASS", "false")

    # Missing SUPABASE_JWKS_URL -> ValidationError.
    with pytest.raises(ValidationError):
        IsolatedSettings()

    # Missing SUPABASE_JWT_ISSUER -> ValidationError.
    monkeypatch.setenv("SUPABASE_JWKS_URL", _TEST_JWKS_URL)
    with pytest.raises(ValidationError):
        IsolatedSettings()

    # JWT_DEV_BYPASS=True outside development -> ValidationError.
    monkeypatch.setenv("SUPABASE_JWT_ISSUER", _TEST_ISSUER)
    monkeypatch.setenv("JWT_DEV_BYPASS", "true")
    with pytest.raises(ValidationError):
        IsolatedSettings()

    # Default dev IP_HASH_SALT in production -> ValidationError.
    monkeypatch.setenv("JWT_DEV_BYPASS", "false")
    monkeypatch.setenv("IP_HASH_SALT", "dev-only-change-me-ip-hash-salt-32chars")
    with pytest.raises(ValidationError):
        IsolatedSettings()

    # Default dev CHANNEL_ENCRYPTION_KEY in production -> ValidationError.
    monkeypatch.setenv("IP_HASH_SALT", "prod-unique-random-salt-0123456789")
    monkeypatch.setenv(
        "CHANNEL_ENCRYPTION_KEY",
        "ZGV2LW9ubHktMzItYnl0ZS1hZXMyNTYtZ2NtLWtleSE=",
    )
    with pytest.raises(ValidationError):
        IsolatedSettings()


async def test_bearer_jwt_end_to_end_on_domains_endpoint_and_dev_bypass_disabled(
    db_engine: AsyncEngine,
    rsa_primary_key: RSAPrivateKey,
) -> None:
    session_factory = async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    user_id = uuid.uuid4()
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org = Organization(name="JWKS Org", slug=f"jwks-{uuid.uuid4().hex[:8]}")
            session.add(org)
            await session.flush()
            org_id = org.id
            session.add(OrganizationMember(organization_id=org.id, user_id=user_id, role="viewer"))
            await session.commit()

        jwks_client, _ = _make_mock_jwks_client(
            [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-live")]}]
        )
        app = create_app(settings=_make_settings(env="production", jwt_dev_bypass=False))

        async def _override_get_db() -> AsyncIterator[AsyncSession]:
            async with session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = _override_get_db
        app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
        app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
        app.dependency_overrides[get_jwks_client] = lambda: jwks_client

        valid_jwt = _sign_rs256_jwt(rsa_primary_key, kid="kid-live", sub=str(user_id))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            ok_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains",
                headers={"Authorization": f"Bearer {valid_jwt}"},
            )
            assert ok_resp.status_code == 200

            bypass_resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains",
                headers={"X-User-ID": str(user_id)},
            )
            assert bypass_resp.status_code == 401
            assert bypass_resp.headers["content-type"].startswith("application/problem+json")
            assert bypass_resp.headers.get("WWW-Authenticate") == "Bearer"
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()


async def test_verify_bearer_token_accepts_es256_ecdsa_jwt() -> None:
    ec_private_key = ec.generate_private_key(ec.SECP256R1())
    raw_jwk = ECAlgorithm.to_jwk(ec_private_key.public_key())
    ec_jwk: dict[str, Any] = json.loads(raw_jwk) if isinstance(raw_jwk, str) else dict(raw_jwk)
    ec_jwk["kid"] = "kid-es256"
    ec_jwk["use"] = "sig"
    ec_jwk["alg"] = "ES256"

    user_id = uuid.uuid4()
    now = datetime.now(UTC)
    es256_token = jwt.encode(
        {
            "sub": str(user_id),
            "aud": _TEST_AUDIENCE,
            "iss": _TEST_ISSUER,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        ec_private_key,
        algorithm="ES256",
        headers={"kid": "kid-es256"},
    )
    jwks_client, _ = _make_mock_jwks_client([{"keys": [ec_jwk]}])
    assert await verify_bearer_token(es256_token, _make_settings(), jwks_client) == user_id


async def test_verify_bearer_token_rejects_missing_kid_and_malformed_tokens(
    rsa_primary_key: RSAPrivateKey,
) -> None:
    jwks_client, _ = _make_mock_jwks_client(
        [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-primary")]}]
    )
    settings = _make_settings()
    now = int(datetime.now(UTC).timestamp())
    no_kid_jwt = jwt.encode(
        {"sub": str(uuid.uuid4()), "aud": _TEST_AUDIENCE, "iss": _TEST_ISSUER, "exp": now + 600},
        rsa_primary_key,
        algorithm="RS256",
    )

    for bad in ("", "   ", "not.a.jwt", no_kid_jwt):
        with pytest.raises(AuthenticationError):
            await verify_bearer_token(bad, settings, jwks_client)


async def test_invalid_bearer_header_never_falls_back_to_dev_bypass(
    db_engine: AsyncEngine,
    rsa_primary_key: RSAPrivateKey,
) -> None:
    session_factory = async_sessionmaker(
        bind=db_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    user_id = uuid.uuid4()
    org_id: uuid.UUID | None = None

    try:
        async with session_factory() as session:
            org = Organization(name="No Fallback Org", slug=f"nofb-{uuid.uuid4().hex[:8]}")
            session.add(org)
            await session.flush()
            org_id = org.id
            session.add(OrganizationMember(organization_id=org.id, user_id=user_id, role="admin"))
            await session.commit()

        jwks_client, _ = _make_mock_jwks_client(
            [{"keys": [_public_jwk_dict(rsa_primary_key, "kid-live")]}]
        )
        app = create_app(settings=_make_settings(env="development", jwt_dev_bypass=True))

        async def _override_get_db() -> AsyncIterator[AsyncSession]:
            async with session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = _override_get_db
        app.dependency_overrides[get_redis] = lambda: _HealthyRedisStub()
        app.dependency_overrides[get_db_pinger] = lambda: SqlAlchemyDbPinger(db_engine)
        app.dependency_overrides[get_jwks_client] = lambda: jwks_client

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get(
                f"/api/v1/orgs/{org_id}/domains",
                headers={
                    "Authorization": "Bearer invalid-token",
                    "X-User-ID": str(user_id),
                },
            )
            assert resp.status_code == 401
    finally:
        if org_id is not None:
            async with session_factory() as cleanup:
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
