"""Cryptographic HTTP /.well-known/secscan-verify.txt ownership verification (INV-01, ADR-007)."""

import hmac
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict

from app.core.guardrails.domain_validator import normalize_and_validate_hostname
from app.core.guardrails.ssrf import (
    HostAddressResolverProtocol,
    resolve_and_validate_host,
    validate_ip,
)

WELL_KNOWN_PATH = "/.well-known/secscan-verify.txt"
WELL_KNOWN_MAX_BYTES = 4_096
WELL_KNOWN_TIMEOUT_SECONDS = 6.0
WELL_KNOWN_USER_AGENT = "SecScanBot/1.0"
_REDIRECT_STATUS_CODES = frozenset({301, 302, 307, 308})


class WellKnownVerifyResult(BaseModel):
    """Structured outcome of a pinned-IP HTTP /.well-known token verification."""

    model_config = ConfigDict(frozen=True)

    verified: bool
    method: Literal["http_well_known"] = "http_well_known"
    checked_url: str
    checked_at: datetime
    reason: str | None = None
    resolved_ips: tuple[str, ...] = ()


@runtime_checkable
class AsyncWellKnownVerifier(Protocol):
    """Injectable async protocol for /.well-known/secscan-verify.txt ownership verification."""

    async def verify_token(
        self,
        hostname: str,
        expected_token: str,
        *,
        resolved_ips: list[str] | None = None,
    ) -> WellKnownVerifyResult:
        """Verify expected_token over pinned-IP HTTP(S) without following cross-host redirects."""


def _is_same_host_https_upgrade(location: str, expected_ascii_host: str) -> bool:
    """Permit ONLY an exact same-host http -> https upgrade to WELL_KNOWN_PATH."""
    parsed = urlsplit(location.strip())
    if parsed.scheme.lower() != "https":
        return False
    target_host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not target_host:
        return False
    try:
        target_ascii = target_host.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    if target_ascii != expected_ascii_host:
        return False
    if parsed.port not in (None, 443):
        return False
    if parsed.path != WELL_KNOWN_PATH:
        return False
    return not parsed.query


async def _read_capped_bytes(
    response: httpx.Response,
    *,
    max_bytes: int = WELL_KNOWN_MAX_BYTES,
) -> tuple[bytes, bool]:
    """Stream-read at most max_bytes from an untrusted target response (INV-10)."""
    buf = bytearray()
    truncated = False
    async for chunk in response.aiter_bytes(chunk_size=1024):
        if not chunk:
            continue
        remaining = max_bytes - len(buf)
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            buf.extend(chunk[:remaining])
            truncated = True
            break
        buf.extend(chunk)
    return (bytes(buf), truncated)


class HttpxWellKnownVerifier:
    """Pinned-IP, redirect-hardened, body-capped /.well-known/secscan-verify.txt verifier."""

    def __init__(
        self,
        *,
        host_resolver: HostAddressResolverProtocol | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = WELL_KNOWN_TIMEOUT_SECONDS,
        self_egress_ips: frozenset[str] = frozenset(),
        max_bytes: int = WELL_KNOWN_MAX_BYTES,
    ) -> None:
        self._host_resolver = host_resolver
        self._transport = transport
        self._timeout_seconds = timeout_seconds
        self._self_egress_ips = self_egress_ips
        self._max_bytes = max_bytes

    async def _fetch_once(
        self,
        client: httpx.AsyncClient,
        *,
        scheme: Literal["https", "http"],
        pinned_ip: str,
        ascii_host: str,
    ) -> tuple[int, str, str | None, bytes, bool]:
        ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
        pinned_url = f"{scheme}://{ip_host}{WELL_KNOWN_PATH}"
        # httpcore/anyio TLSStream.wrap requires sni_hostname as ASCII str (NEVER bytes).
        extensions: dict[str, object] = (
            {"sni_hostname": ascii_host} if scheme == "https" else {}
        )
        async with client.stream(
            "GET",
            pinned_url,
            headers={
                "Host": ascii_host,
                "User-Agent": WELL_KNOWN_USER_AGENT,
                "Accept": "text/plain",
            },
            extensions=extensions,
        ) as response:
            status_code = response.status_code
            content_type = response.headers.get("content-type", "")
            location = response.headers.get("location")
            body_bytes = b""
            truncated = False
            if status_code == 200:
                body_bytes, truncated = await _read_capped_bytes(
                    response,
                    max_bytes=self._max_bytes,
                )
            return (status_code, content_type, location, body_bytes, truncated)

    async def verify_token(
        self,
        hostname: str,
        expected_token: str,
        *,
        resolved_ips: list[str] | None = None,
    ) -> WellKnownVerifyResult:
        """Fetch /.well-known/secscan-verify.txt from pinned public IP and match token."""
        checked_at = datetime.now(UTC)
        clean_host = normalize_and_validate_hostname(hostname)
        ascii_host = clean_host.encode("idna").decode("ascii")

        if resolved_ips is not None:
            ips = sorted({validate_ip(ip, self._self_egress_ips) for ip in resolved_ips})
        else:
            ips = await resolve_and_validate_host(
                clean_host,
                self_egress_ips=self._self_egress_ips,
                resolver=self._host_resolver,
            )

        pinned_ip = ips[0]
        timeout = httpx.Timeout(self._timeout_seconds, connect=min(self._timeout_seconds, 3.0))

        final_scheme: Literal["https", "http"] = "https"
        checked_url = f"https://{ascii_host}{WELL_KNOWN_PATH}"

        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=True,
            transport=self._transport,
        ) as client:
            try:
                status_code, content_type, location, body_bytes, truncated = await self._fetch_once(
                    client,
                    scheme="https",
                    pinned_ip=pinned_ip,
                    ascii_host=ascii_host,
                )
            except (httpx.HTTPError, OSError, TimeoutError):
                # HTTPS connection/TLS failed — attempt single plain HTTP probe on same pinned IP.
                final_scheme = "http"
                checked_url = f"http://{ascii_host}{WELL_KNOWN_PATH}"
                try:
                    status_code, content_type, location, body_bytes, truncated = (
                        await self._fetch_once(
                            client,
                            scheme="http",
                            pinned_ip=pinned_ip,
                            ascii_host=ascii_host,
                        )
                    )
                except (httpx.HTTPError, OSError, TimeoutError):
                    return WellKnownVerifyResult(
                        verified=False,
                        checked_url=checked_url,
                        checked_at=checked_at,
                        reason="connection_failed",
                        resolved_ips=tuple(ips),
                    )

                if status_code in _REDIRECT_STATUS_CODES:
                    if location and _is_same_host_https_upgrade(location, ascii_host):
                        # Re-validate pinned IP before following the single same-host HTTPS upgrade.
                        validated_upgrade_ip = validate_ip(pinned_ip, self._self_egress_ips)
                        final_scheme = "https"
                        checked_url = f"https://{ascii_host}{WELL_KNOWN_PATH}"
                        try:
                            status_code, content_type, location, body_bytes, truncated = (
                                await self._fetch_once(
                                    client,
                                    scheme="https",
                                    pinned_ip=validated_upgrade_ip,
                                    ascii_host=ascii_host,
                                )
                            )
                        except (httpx.HTTPError, OSError, TimeoutError):
                            return WellKnownVerifyResult(
                                verified=False,
                                checked_url=checked_url,
                                checked_at=checked_at,
                                reason="connection_failed",
                                resolved_ips=tuple(ips),
                            )
                    else:
                        return WellKnownVerifyResult(
                            verified=False,
                            checked_url=checked_url,
                            checked_at=checked_at,
                            reason="redirect_not_allowed",
                            resolved_ips=tuple(ips),
                        )

        if status_code in _REDIRECT_STATUS_CODES:
            return WellKnownVerifyResult(
                verified=False,
                checked_url=f"{final_scheme}://{ascii_host}{WELL_KNOWN_PATH}",
                checked_at=checked_at,
                reason="redirect_not_allowed",
                resolved_ips=tuple(ips),
            )

        if status_code != 200:
            return WellKnownVerifyResult(
                verified=False,
                checked_url=f"{final_scheme}://{ascii_host}{WELL_KNOWN_PATH}",
                checked_at=checked_at,
                reason=f"unexpected_status_{status_code}",
                resolved_ips=tuple(ips),
            )

        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type.startswith("text/html") or media_type == "application/xhtml+xml":
            return WellKnownVerifyResult(
                verified=False,
                checked_url=f"{final_scheme}://{ascii_host}{WELL_KNOWN_PATH}",
                checked_at=checked_at,
                reason="html_content_type_rejected",
                resolved_ips=tuple(ips),
            )

        if truncated:
            return WellKnownVerifyResult(
                verified=False,
                checked_url=f"{final_scheme}://{ascii_host}{WELL_KNOWN_PATH}",
                checked_at=checked_at,
                reason="response_too_large",
                resolved_ips=tuple(ips),
            )

        body_text = body_bytes.decode("utf-8", errors="replace")
        matched = any(
            hmac.compare_digest(line.strip(), expected_token)
            for line in body_text.splitlines()
        )
        return WellKnownVerifyResult(
            verified=matched,
            checked_url=f"{final_scheme}://{ascii_host}{WELL_KNOWN_PATH}",
            checked_at=checked_at,
            reason=None if matched else "token_mismatch",
            resolved_ips=tuple(ips),
        )
