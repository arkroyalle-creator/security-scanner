"""Cryptographic DNS TXT ownership token generation and verification (INV-01)."""

import hmac
import re
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable

import dns.asyncresolver
import dns.exception
import dns.resolver
from pydantic import BaseModel, ConfigDict

TxtRecordInput = str | Sequence[bytes | str]

_QUOTED_CHUNKS_FULL_RE = re.compile(r'^(?:"(?:[^"\\]|\\.)*"\s*)+$')
_QUOTED_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def generate_verification_token() -> str:
    """Generate a 256-bit cryptographic domain ownership verification token."""
    return f"secscan-verify={secrets.token_hex(32)}"


class DNSVerificationResult(BaseModel):
    """Structured result of an authoritative DNS TXT ownership check."""

    model_config = ConfigDict(frozen=True)

    verified: bool
    method: Literal["dns_txt"] = "dns_txt"
    matched_record: str | None = None
    checked_at: datetime
    error: str | None = None


@runtime_checkable
class DNSResolverProtocol(Protocol):
    """Injectable async DNS TXT resolver protocol."""

    async def resolve_txt(self, hostname: str) -> list[TxtRecordInput]:
        """Return TXT records for hostname as strings or chunk sequences."""


class AsyncDNSResolver:
    """Default non-blocking dnspython TXT resolver."""

    def __init__(self, *, timeout: float = 3.0, lifetime: float = 5.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    async def resolve_txt(self, hostname: str) -> list[TxtRecordInput]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        answer = await resolver.resolve(hostname, "TXT")
        records: list[TxtRecordInput] = []
        for rdata in answer:
            raw_strings = getattr(rdata, "strings", None)
            if isinstance(raw_strings, tuple):
                records.append(raw_strings)
            else:
                records.append(rdata.to_text())
        return records


def _unescape_txt_chunk(chunk: str) -> str:
    return chunk.replace('\\"', '"').replace("\\\\", "\\")


def _normalize_txt_record(record: TxtRecordInput) -> str:
    """Join multi-chunk TXT strings cleanly and strip surrounding quotes."""
    if isinstance(record, str):
        stripped = record.strip()
        if _QUOTED_CHUNKS_FULL_RE.fullmatch(stripped):
            chunks = [_unescape_txt_chunk(match) for match in _QUOTED_CHUNK_RE.findall(stripped)]
            return "".join(chunks).strip()
        if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
            return stripped[1:-1].strip()
        return stripped

    decoded_chunks: list[str] = []
    for part in record:
        text_part = part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part
        if len(text_part) >= 2 and text_part[0] == text_part[-1] and text_part[0] in {'"', "'"}:
            text_part = text_part[1:-1]
        decoded_chunks.append(text_part)
    return "".join(decoded_chunks).strip()


async def verify_dns_txt(
    hostname: str,
    expected_token: str,
    resolver: DNSResolverProtocol | None = None,
) -> DNSVerificationResult:
    """Verify domain ownership by matching expected_token against live TXT records."""
    checked_at = datetime.now(UTC)
    active_resolver = resolver if resolver is not None else AsyncDNSResolver()

    try:
        raw_records = await active_resolver.resolve_txt(hostname)
    except dns.resolver.NXDOMAIN:
        return DNSVerificationResult(
            verified=False,
            checked_at=checked_at,
            error="DNS_NXDOMAIN",
        )
    except dns.resolver.NoAnswer:
        return DNSVerificationResult(
            verified=False,
            checked_at=checked_at,
            error="DNS_NO_TXT_RECORDS",
        )
    except (dns.resolver.LifetimeTimeout, dns.exception.Timeout, TimeoutError):
        return DNSVerificationResult(
            verified=False,
            checked_at=checked_at,
            error="DNS_TIMEOUT",
        )
    except dns.resolver.NoNameservers:
        return DNSVerificationResult(
            verified=False,
            checked_at=checked_at,
            error="DNS_NO_NAMESERVERS",
        )
    except (dns.exception.DNSException, OSError):
        return DNSVerificationResult(
            verified=False,
            checked_at=checked_at,
            error="DNS_LOOKUP_ERROR",
        )

    matched_record: str | None = None
    for raw_record in raw_records:
        candidate = _normalize_txt_record(raw_record)
        if hmac.compare_digest(candidate, expected_token):
            matched_record = candidate

    if matched_record is not None:
        return DNSVerificationResult(
            verified=True,
            matched_record=matched_record,
            checked_at=checked_at,
            error=None,
        )

    return DNSVerificationResult(
        verified=False,
        matched_record=None,
        checked_at=checked_at,
        error="TOKEN_MISMATCH",
    )
