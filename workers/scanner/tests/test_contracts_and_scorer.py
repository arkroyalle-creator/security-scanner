"""Unit tests for UnifiedFinding contracts, deterministic scorer, config, and guardrails."""

import pytest
from pydantic import ValidationError
from pydantic_settings import SettingsConfigDict

from scanner_worker.config import WorkerSettingsConfig
from scanner_worker.contracts import UnifiedFinding
from scanner_worker.guardrails import (
    InvalidHostnameError,
    SSRFBlockedError,
    normalize_and_validate_hostname,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
    validate_ip,
)
from scanner_worker.scorer import compute_score_and_summary


class _StubHostResolver:
    def __init__(self, ips: list[str]) -> None:
        self._ips = ips

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips)


def _sample_finding(
    *,
    severity: str = "medium",
    check_id: str = "missing_csp",
    asset_value: str = "https://Example.COM",
    location: str = "https://Example.COM/",
) -> UnifiedFinding:
    return UnifiedFinding(
        plugin_id="passive_http_hygiene",
        check_id=check_id,
        asset_value=asset_value,
        location=location,
        title="Sample Finding",
        severity=severity,  # type: ignore[arg-type]
        remediation_summary="Fix header.",
    )


def test_unified_finding_fingerprint_is_deterministic_and_case_insensitive() -> None:
    f1 = _sample_finding(asset_value="https://APP.Example.COM", location="https://APP.Example.COM/")
    f2 = _sample_finding(asset_value="https://app.example.com", location="https://app.example.com/")
    f3 = _sample_finding(check_id="missing_hsts")

    assert len(f1.fingerprint()) == 64
    assert f1.fingerprint() == f2.fingerprint()
    assert f1.fingerprint() != f3.fingerprint()


def test_scorer_deductions_deduplication_and_zero_floor() -> None:
    empty_score, empty_summary = compute_score_and_summary([])
    assert empty_score == 100
    assert empty_summary["total"] == 0

    f_crit = _sample_finding(severity="critical", check_id="c1")
    f_crit_dup = _sample_finding(severity="critical", check_id="c1")
    f_high = _sample_finding(severity="high", check_id="h1")
    f_med = _sample_finding(severity="medium", check_id="m1")
    f_low = _sample_finding(severity="low", check_id="l1")
    f_info = _sample_finding(severity="info", check_id="i1")

    score, summary = compute_score_and_summary([f_crit, f_crit_dup, f_high, f_med, f_low, f_info])
    assert score == 100 - (25 + 12 + 5 + 2 + 0)  # 56
    assert summary == {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1, "total": 5}

    clamped, _ = compute_score_and_summary(["critical", "critical", "critical", "critical", "high"])
    assert clamped == 0


def test_worker_config_rejects_sync_db_and_prod_mock_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class IsolatedConfig(WorkerSettingsConfig):
        model_config = SettingsConfigDict(env_file=None, case_sensitive=False, extra="ignore")

    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secscan:pw@postgres:5432/secscan")
    monkeypatch.setenv("ENV", "development")
    with pytest.raises(ValidationError):
        IsolatedConfig()

    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://secscan:pw@postgres:5432/secscan")
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("ALLOW_MOCK_TARGET_HOSTS", "mock-target")
    with pytest.raises(ValidationError):
        IsolatedConfig()


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "fd00:ec2::254",
    ],
)
def test_worker_ssrf_blocks_private_reserved_and_mapped_ips(blocked_ip: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_ip(blocked_ip)


def test_worker_ssrf_allows_public_ip_and_dev_only_mock_hostname() -> None:
    assert validate_ip("93.184.216.34") == "93.184.216.34"
    assert (
        normalize_and_validate_hostname(
            "mock-target",
            allow_mock_hosts=frozenset({"mock-target"}),
            env="development",
        )
        == "mock-target"
    )
    with pytest.raises(InvalidHostnameError):
        normalize_and_validate_hostname(
            "mock-target",
            allow_mock_hosts=frozenset({"mock-target"}),
            env="production",
        )


async def test_resolve_and_validate_host_fails_closed_on_mixed_ips() -> None:
    with pytest.raises(SSRFBlockedError):
        await resolve_and_validate_host(
            "rebind.example.com",
            resolver=_StubHostResolver(["93.184.216.34", "10.0.0.5"]),
        )


def test_worker_redactor_scrubs_synthetic_secrets_and_controls() -> None:
    # Constructed via concatenation so GitHub Push Protection never flags synthetic fixtures.
    syn_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    syn_stripe = "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
    syn_gh = "gh" + "p_" + "1234567890abcdefghijKLMNOPQRST"
    syn_db = "postgresql+asyncpg://admin:MySecretPw@" + "db.internal:5432/prod"
    syn_high = "aB9kL2mP8qR4sT6vW1xY3zC5dE7fG0hJ"

    payload = {
        "raw": f"\x00{syn_aws} {syn_stripe} {syn_gh} {syn_db} {syn_high}\x07",
    }
    redacted = redact_dict(payload)
    out = str(redacted["raw"])

    assert "[REDACTED_AWS_KEY]" in out
    assert "[REDACTED_STRIPE_KEY]" in out
    assert "[REDACTED_GITHUB_TOKEN]" in out
    assert "[REDACTED_DB_URL]" in out
    assert "[REDACTED_HIGH_ENTROPY]" in out
    assert "\x00" not in out
    assert "\x07" not in out
    for raw_val in (syn_aws, syn_stripe, syn_gh, "MySecretPw", syn_high):
        assert raw_val not in out

    trunc = redact_text("x" * 100, max_length=30)
    assert len(trunc) == 30
    assert trunc.endswith("... [TRUNCATED]")
