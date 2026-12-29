"""Comprehensive unit tests for Tier-1 security guardrails."""

import re

import dns.exception
import dns.resolver
import pytest

from app.core.guardrails.dns_verify import (
    TxtRecordInput,
    generate_verification_token,
    verify_dns_txt,
)
from app.core.guardrails.domain_validator import (
    InvalidHostnameError,
    normalize_and_validate_hostname,
)
from app.core.guardrails.redactor import redact_dict, redact_text, shannon_entropy
from app.core.guardrails.ssrf import (
    SSRFBlockedError,
    resolve_and_validate_host,
    validate_ip,
)


class _StubHostResolver:
    def __init__(self, ips: list[str]) -> None:
        self._ips = ips

    async def resolve_ips(self, hostname: str) -> list[str]:
        return list(self._ips)


class _StubDNSResolver:
    def __init__(
        self,
        records: list[TxtRecordInput] | None = None,
        *,
        error: Exception | None = None,
    ) -> None:
        self._records = records or []
        self._error = error

    async def resolve_txt(self, hostname: str) -> list[TxtRecordInput]:
        if self._error is not None:
            raise self._error
        return list(self._records)


# ---------------------------------------------------------------------------
# A. Domain Validator Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_input", "expected"),
    [
        ("example.com", "example.com"),
        ("  API.Example.COM.  ", "api.example.com"),
        ("sub-1.prod.example.org", "sub-1.prod.example.org"),
        ("a.b.co.uk.", "a.b.co.uk"),
    ],
)
def test_normalize_and_validate_hostname_accepts_valid_domains(
    raw_input: str,
    expected: str,
) -> None:
    assert normalize_and_validate_hostname(raw_input) == expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "a" * 250 + ".com",
        "http://example.com",
        "https://example.com",
        "example.com/admin",
        "example.com?foo=bar",
        "example.com:8080",
        "user@example.com",
        "example.com;id",
        "example.com|ls",
        "example.com&&whoami",
        "example.com`id`",
        "$(whoami).example.com",
        "example.com\\test",
        "example.com' OR 1=1",
        'example.com"test',
        "bad host.com",
        "127.0.0.1",
        "8.8.8.8",
        "::1",
        "[::1]",
        "localhost",
        "evil.localhost",
        "printer.local",
        "db.internal",
        "1.0.0.127.in-addr.arpa",
        "router.lan",
        "nas.home",
        "intranet.corp",
        "service.example",
        "site.invalid",
        "staging.test",
        "example.com..",
        "-leading-hyphen.com",
        "trailing-hyphen-.com",
        "singlelabel",
    ],
)
def test_normalize_and_validate_hostname_rejects_unsafe_and_reserved_inputs(
    bad_input: str,
) -> None:
    with pytest.raises(InvalidHostnameError):
        normalize_and_validate_hostname(bad_input)


# ---------------------------------------------------------------------------
# B. SSRF & Anti-Rebinding IP Validation Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:100.64.0.5",
        "not-an-ip",
    ],
)
def test_validate_ip_blocks_internal_reserved_and_mapped_ips(blocked_ip: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_ip(blocked_ip)


def test_validate_ip_accepts_public_ipv4_ipv6_and_unwraps_mapped_public() -> None:
    assert validate_ip("93.184.216.34") == "93.184.216.34"
    assert validate_ip("::ffff:93.184.216.34") == "93.184.216.34"
    assert (
        validate_ip("2606:2800:220:1:248:1893:25c8:1946")
        == "2606:2800:220:1:248:1893:25c8:1946"
    )


def test_validate_ip_blocks_self_egress_ip_including_ipv6_mapped_form() -> None:
    egress = frozenset({"93.184.216.34"})
    with pytest.raises(SSRFBlockedError):
        validate_ip("93.184.216.34", self_egress_ips=egress)
    with pytest.raises(SSRFBlockedError):
        validate_ip("::ffff:93.184.216.34", self_egress_ips=egress)


async def test_resolve_and_validate_host_returns_sorted_deduplicated_public_ips() -> None:
    resolver = _StubHostResolver(["93.184.216.34", "1.1.1.1", "93.184.216.34"])
    ips = await resolve_and_validate_host("example.com", resolver=resolver)
    assert ips == ["1.1.1.1", "93.184.216.34"]


async def test_resolve_and_validate_host_fails_closed_if_any_ip_is_private() -> None:
    resolver = _StubHostResolver(["93.184.216.34", "10.0.0.5"])
    with pytest.raises(SSRFBlockedError):
        await resolve_and_validate_host("rebind.example.com", resolver=resolver)


async def test_resolve_and_validate_host_fails_closed_when_no_ips_resolved() -> None:
    resolver = _StubHostResolver([])
    with pytest.raises(SSRFBlockedError):
        await resolve_and_validate_host("empty.example.com", resolver=resolver)


# ---------------------------------------------------------------------------
# C. DNS TXT Verification Tests
# ---------------------------------------------------------------------------


def test_generate_verification_token_format_and_uniqueness() -> None:
    token_a = generate_verification_token()
    token_b = generate_verification_token()
    assert re.fullmatch(r"secscan-verify=[0-9a-f]{64}", token_a)
    assert re.fullmatch(r"secscan-verify=[0-9a-f]{64}", token_b)
    assert token_a != token_b


async def test_verify_dns_txt_exact_match() -> None:
    token = generate_verification_token()
    resolver = _StubDNSResolver([f'"{token}"', '"v=spf1 include:_spf.google.com ~all"'])
    result = await verify_dns_txt("example.com", token, resolver=resolver)

    assert result.verified is True
    assert result.method == "dns_txt"
    assert result.matched_record == token
    assert result.error is None


async def test_verify_dns_txt_joins_multi_chunk_txt_records() -> None:
    token = generate_verification_token()
    midpoint = len(token) // 2
    chunked_bytes: tuple[bytes, ...] = (
        token[:midpoint].encode("utf-8"),
        token[midpoint:].encode("utf-8"),
    )
    result_bytes = await verify_dns_txt(
        "example.com",
        token,
        resolver=_StubDNSResolver([chunked_bytes]),
    )
    assert result_bytes.verified is True
    assert result_bytes.matched_record == token

    quoted_chunks = f'"{token[:midpoint]}" "{token[midpoint:]}"'
    result_str = await verify_dns_txt(
        "example.com",
        token,
        resolver=_StubDNSResolver([quoted_chunks]),
    )
    assert result_str.verified is True
    assert result_str.matched_record == token


async def test_verify_dns_txt_wrong_token_returns_mismatch() -> None:
    expected = generate_verification_token()
    wrong = generate_verification_token()
    result = await verify_dns_txt("example.com", expected, resolver=_StubDNSResolver([wrong]))

    assert result.verified is False
    assert result.matched_record is None
    assert result.error == "TOKEN_MISMATCH"


@pytest.mark.parametrize(
    ("exc_cls", "expected_error"),
    [
        (dns.resolver.NXDOMAIN, "DNS_NXDOMAIN"),
        (dns.resolver.NoAnswer, "DNS_NO_TXT_RECORDS"),
        (dns.resolver.LifetimeTimeout, "DNS_TIMEOUT"),
        (dns.exception.Timeout, "DNS_TIMEOUT"),
        (dns.resolver.NoNameservers, "DNS_NO_NAMESERVERS"),
    ],
)
async def test_verify_dns_txt_handles_dns_errors_cleanly(
    exc_cls: type[Exception],
    expected_error: str,
) -> None:
    token = generate_verification_token()
    exc = exc_cls.__new__(exc_cls)
    result = await verify_dns_txt("example.com", token, resolver=_StubDNSResolver(error=exc))

    assert result.verified is False
    assert result.matched_record is None
    assert result.error == expected_error


# ---------------------------------------------------------------------------
# D. Secret, PII, and Control-Character Redactor Tests
# ---------------------------------------------------------------------------


def test_redact_text_masks_known_secret_patterns() -> None:
    aws_key = "AK" + "IA" + "IOSFODNN7EXAMPLE"
    stripe_key = "sk_" + "live_51AbCdEfGhIjKlMnOpQrStUvWx"
    github_pat = "gh" + "p_1234567890abcdefghijKLMNOPQRST"
    sample_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    db_url = "postgresql+asyncpg://admin:SuperSecretPass@db.internal:5432/prod"
    pem_block = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeymaterial1234567890\n"
        "-----END RSA PRIVATE KEY-----"
    )
    auth_header = "Authorization: Bearer super_secret_api_token_value"

    raw = (
        f"aws={aws_key}\n"
        f"stripe={stripe_key}\n"
        f"gh={github_pat}\n"
        f"jwt={sample_jwt}\n"
        f"db={db_url}\n"
        f"{pem_block}\n"
        f"{auth_header}"
    )

    redacted = redact_text(raw)

    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_STRIPE_KEY]" in redacted
    assert "[REDACTED_GITHUB_TOKEN]" in redacted
    assert "[REDACTED_JWT]" in redacted
    assert "[REDACTED_DB_URL]" in redacted
    assert "[REDACTED_PRIVATE_KEY]" in redacted
    assert "[REDACTED_AUTH_HEADER]" in redacted

    for leaked in (aws_key, stripe_key, github_pat, sample_jwt, "SuperSecretPass", "MIIEowIBAAK"):
        assert leaked not in redacted


def test_redact_text_masks_high_entropy_tokens_and_preserves_normal_text() -> None:
    sample_high_entropy = "aB9kL2mP8qR4sT6vW1xY3zC5dE7fG0hJ"
    assert shannon_entropy(sample_high_entropy) > 4.5

    raw = f"Exposed configuration value {sample_high_entropy} detected in server response."
    redacted = redact_text(raw)

    assert sample_high_entropy not in redacted
    assert "[REDACTED_HIGH_ENTROPY]" in redacted
    assert "Exposed configuration value" in redacted
    assert "detected in server response." in redacted


def test_redact_text_strips_control_chars_and_truncates() -> None:
    raw_with_controls = "Line1\x00\x07\x1b[31m\r\n\tLine2\x7f"
    cleaned = redact_text(raw_with_controls)
    assert "\x00" not in cleaned
    assert "\x07" not in cleaned
    assert "\x1b" not in cleaned
    assert "\r" not in cleaned
    assert "\x7f" not in cleaned
    assert "\n\tLine2" in cleaned

    long_text = "a" * 200
    truncated = redact_text(long_text, max_length=50)
    assert len(truncated) == 50
    assert truncated.endswith("... [TRUNCATED]")


def test_redact_dict_recursively_redacts_without_mutating_input() -> None:
    original: dict[str, object] = {
        "headers": {"authorization": "Bearer secret_token_123456"},
        "evidence": ["AK" + "IA" + "IOSFODNN7EXAMPLE", {"db": "redis://:pass@redis:6379/0"}],
        "count": 3,
    }
    redacted = redact_dict(original)

    assert redacted["headers"] == {"authorization": "[REDACTED_AUTH_HEADER]"}
    assert redacted["evidence"] == ["[REDACTED_AWS_KEY]", {"db": "[REDACTED_DB_URL]"}]
    assert redacted["count"] == 3
    # Ensure input was not mutated in place.
    assert original["headers"] == {"authorization": "Bearer secret_token_123456"}
