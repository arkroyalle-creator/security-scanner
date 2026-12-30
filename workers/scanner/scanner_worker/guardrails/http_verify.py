"""Worker Phase 0 /.well-known/secscan-verify.txt live ownership re-verifier (INV-01, ADR-007)."""

import hmac
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx

from scanner_worker.guardrails.body_cap import read_capped_stream
from scanner_worker.guardrails.core import (
    HostResolverProtocol,
    is_dev_mock_host,
    normalize_and_validate_hostname,
    resolve_and_validate_host,
    validate_ip,
)

WELL_KNOWN_PATH = "/.well-known/secscan-verify.txt"
WELL_KNOWN_MAX_BYTES = 4_096
WELL_KNOWN_TIMEOUT_SECONDS = 6.0
WELL_KNOWN_USER_AGENT = "SecScanBot/1.0"
_REDIRECT_STATUS_CODES = frozenset({301, 302, 307, 308})


@dataclass(frozen=True)
class WellKnownVerifyResult:
    """Structured outcome of a worker Phase 0 /.well-known ownership re-verification."""

    verified: bool
    checked_url: str
    checked_at: datetime
    reason: str | None = None
    resolved_ips: tuple[str, ...] = ()


@runtime_checkable
class AsyncWellKnownReverifier(Protocol):
    """Injectable protocol for worker Phase 0 /.well-known ownership re-verification."""

    async def verify_token(
        self,
        hostname: str,
        expected_token: str,
        *,
        resolved_ips: list[str] | None = None,
    ) -> WellKnownVerifyResult:
        """Re-verify expected_token live over pinned-IP HTTP(S) before scanning."""


def _is_same_host_https_upgrade(location: str, expected_ascii_host: str) -> bool:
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


class HttpxWellKnownReverifier:
    """Pinned-IP, redirect-hardened, 4 KiB stream-capped /.well-known re-verifier (INV-01)."""

    def __init__(
        self,
        *,
        host_resolver: HostResolverProtocol | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = WELL_KNOWN_TIMEOUT_SECONDS,
        self_egress_ips: frozenset[str] = frozenset(),
        allow_mock_hosts: frozenset[str] = frozenset(),
        env: str = "production",
        max_bytes: int = WELL_KNOWN_MAX_BYTES,
    ) -> None:
        self._host_resolver = host_resolver
        self._transport = transport
        self._timeout_seconds = timeout_seconds
        self._self_egress_ips = self_egress_ips
        self._allow_mock_hosts = allow_mock_hosts
        self._env = env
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
                body_bytes, truncated = await read_capped_stream(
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
        """Validate target IPs via SSRF guardrails, fetch /.well-known token, compare in CT."""
        checked_at = datetime.now(UTC)
        clean_host = normalize_and_validate_hostname(
            hostname,
            allow_mock_hosts=self._allow_mock_hosts,
            env=self._env,
        )
        ascii_host = clean_host.encode("idna").decode("ascii")
        is_mock = is_dev_mock_host(
            clean_host,
            allow_mock_hosts=self._allow_mock_hosts,
            env=self._env,
        )

        if resolved_ips is not None:
            if is_mock:
                ips = sorted(set(resolved_ips))
            else:
                ips = sorted({validate_ip(ip, self._self_egress_ips) for ip in resolved_ips})
        else:
            ips = await resolve_and_validate_host(
                clean_host,
                self_egress_ips=self._self_egress_ips,
                resolver=self._host_resolver,
                allow_mock_hosts=self._allow_mock_hosts,
                env=self._env,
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
                        upgrade_ip = (
                            pinned_ip
                            if is_mock
                            else validate_ip(pinned_ip, self._self_egress_ips)
                        )
                        final_scheme = "https"
                        checked_url = f"https://{ascii_host}{WELL_KNOWN_PATH}"
                        try:
                            status_code, content_type, location, body_bytes, truncated = (
                                await self._fetch_once(
                                    client,
                                    scheme="https",
                                    pinned_ip=upgrade_ip,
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
