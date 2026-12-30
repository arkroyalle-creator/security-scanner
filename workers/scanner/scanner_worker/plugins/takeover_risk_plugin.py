"""Passive dangling CNAME / subdomain takeover risk detection plugin (Phase 3 scan, CWE-350).

Security Guarantees:
- INV-01 / ADR-005: Strictly passive DNS CNAME lookup + at most ONE read-only HTTP GET per
  matching CNAME host. Never registers, claims, or modifies any external resource.
- ADR-007 / INV-10: Every HTTP confirmation uses SSRF-validated pinned IPs, ASCII str
  `sni_hostname` (never bytes), `read_capped_stream(..., max_bytes=65_536)`, and
  `ctx.rate_limiter` pacing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    HostResolverProtocol,
    SSRFBlockedError,
    read_capped_stream,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
)

USER_AGENT = "SecScan-ScannerWorker/1.0 (+https://secscan.io/responsible-scanning)"
MAX_FINGERPRINT_BODY_BYTES = 65_536
_MAX_TAKEOVER_HOSTS = 50


@dataclass(frozen=True)
class TakeoverSignature:
    """Curated passive fingerprint for an unclaimed third-party cloud/SaaS CNAME."""

    provider: str
    cname_suffixes: tuple[str, ...]
    body_fingerprints: tuple[str, ...]
    nxdomain_vulnerable: bool


TAKEOVER_SIGNATURES: tuple[TakeoverSignature, ...] = (
    TakeoverSignature(
        provider="github_pages",
        cname_suffixes=(".github.io",),
        body_fingerprints=("There isn't a GitHub Pages site here.",),
        nxdomain_vulnerable=False,
    ),
    TakeoverSignature(
        provider="heroku",
        cname_suffixes=(".herokudns.com", ".herokuapp.com"),
        body_fingerprints=("No such app", "There's nothing here, yet."),
        nxdomain_vulnerable=True,
    ),
    TakeoverSignature(
        provider="aws_s3",
        cname_suffixes=(".s3.amazonaws.com", ".s3-website-", ".amazonaws.com"),
        body_fingerprints=("NoSuchBucket", "The specified bucket does not exist"),
        nxdomain_vulnerable=True,
    ),
    TakeoverSignature(
        provider="azure_app_service",
        cname_suffixes=(".azurewebsites.net", ".cloudapp.net", ".azureedge.net"),
        body_fingerprints=("404 Web Site not found", "Error 404 - Web app not found"),
        nxdomain_vulnerable=True,
    ),
    TakeoverSignature(
        provider="shopify",
        cname_suffixes=("shops.myshopify.com", ".myshopify.com"),
        body_fingerprints=("Sorry, this shop is currently unavailable.",),
        nxdomain_vulnerable=False,
    ),
    TakeoverSignature(
        provider="netlify",
        cname_suffixes=(".netlify.app", ".netlify.com"),
        body_fingerprints=("Not Found - Request ID:",),
        nxdomain_vulnerable=False,
    ),
    TakeoverSignature(
        provider="vercel",
        cname_suffixes=("cname.vercel-dns.com", ".vercel.app"),
        body_fingerprints=("DEPLOYMENT_NOT_FOUND", "The deployment could not be found"),
        nxdomain_vulnerable=False,
    ),
    TakeoverSignature(
        provider="fastly",
        cname_suffixes=(".fastly.net", ".fastlylb.net"),
        body_fingerprints=("Fastly error: unknown domain:",),
        nxdomain_vulnerable=False,
    ),
)


def match_takeover_provider(cname_target: str) -> TakeoverSignature | None:
    """Match a normalized CNAME target against TAKEOVER_SIGNATURES."""
    normalized = cname_target.strip().lower().rstrip(".")
    if not normalized or "." not in normalized:
        return None

    for sig in TAKEOVER_SIGNATURES:
        for suffix in sig.cname_suffixes:
            clean_suffix = suffix.lower()
            if clean_suffix == ".s3-website-":
                if ".s3-website-" in normalized and normalized.endswith(".amazonaws.com"):
                    return sig
            elif clean_suffix.startswith("."):
                if normalized.endswith(clean_suffix) and len(normalized) > len(clean_suffix):
                    return sig
            else:
                if normalized == clean_suffix or normalized.endswith(f".{clean_suffix}"):
                    return sig
    return None


@runtime_checkable
class AsyncCnameResolver(Protocol):
    """Injectable read-only async DNS resolver for CNAME and NXDOMAIN checks."""

    async def query_cname(self, hostname: str) -> str | None:
        """Return lowercased CNAME target without trailing dot, or None if no CNAME exists."""

    async def target_is_nxdomain(self, cname_target: str) -> bool:
        """Return True ONLY when resolving cname_target raises explicit NXDOMAIN."""


class DnspythonCnameResolver:
    """Default non-blocking dnspython CNAME/NXDOMAIN resolver with bounded timeouts."""

    def __init__(self, *, timeout: float = 5.0, lifetime: float = 8.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    def _new_resolver(self) -> dns.asyncresolver.Resolver:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        return resolver

    async def query_cname(self, hostname: str) -> str | None:
        resolver = self._new_resolver()
        try:
            answer = await resolver.resolve(hostname, "CNAME")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            return None

        for rdata in answer:
            target = str(rdata.to_text()).strip().rstrip(".").lower()
            if target:
                return target
        return None

    async def target_is_nxdomain(self, cname_target: str) -> bool:
        """Fail-safe NXDOMAIN check: returns True ONLY on explicit dns.resolver.NXDOMAIN."""
        resolver = self._new_resolver()
        try:
            await resolver.resolve(cname_target, "A")
            return False
        except dns.resolver.NXDOMAIN:
            return True
        except dns.resolver.NoAnswer:
            try:
                await resolver.resolve(cname_target, "AAAA")
                return False
            except dns.resolver.NXDOMAIN:
                return True
            except dns.exception.DNSException:
                return False
        except dns.exception.DNSException:
            return False


@dataclass(frozen=True)
class TakeoverProbeResponse:
    """Bounded read-only HTTP response returned by TakeoverHttpClientProtocol."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body_text: str
    url: str


@runtime_checkable
class TakeoverHttpClientProtocol(Protocol):
    """Injectable single-hop read-only GET client capped at 64 KiB."""

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = MAX_FINGERPRINT_BODY_BYTES,
        timeout_seconds: float = 8.0,
    ) -> TakeoverProbeResponse:
        """Issue one pinned-IP GET request capped at max_bytes (no auto-redirects)."""


class HttpxTakeoverClient:
    """Pinned-IP httpx GET client with ASCII str SNI and 64 KiB body cap."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = MAX_FINGERPRINT_BODY_BYTES,
        timeout_seconds: float = 8.0,
    ) -> TakeoverProbeResponse:
        parsed = urlsplit(url)
        scheme: Literal["https", "http"] = "https" if parsed.scheme == "https" else "http"
        ip_host = f"[{ip_address}]" if ":" in ip_address else ip_address
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path or "/"
        pinned_url = f"{scheme}://{ip_host}{port_suffix}{path}"
        host_header = f"{hostname}{port_suffix}"

        # httpcore/anyio TLSStream.wrap requires ASCII str for sni_hostname (never bytes).
        sni_host = hostname.encode("idna").decode("ascii")
        extensions: dict[str, object] = {"sni_hostname": sni_host} if scheme == "https" else {}

        timeout = httpx.Timeout(min(timeout_seconds, 8.0), connect=min(timeout_seconds, 4.0))
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=False,  # noqa: S501 - unclaimed cloud hosts frequently mismatch cert CN
            transport=self._transport,
        ) as client:
            async with client.stream(
                "GET",
                pinned_url,
                headers={
                    "Host": host_header,
                    "User-Agent": USER_AGENT,
                    "Accept": "text/html,application/xml,text/plain;q=0.5,*/*;q=0.1",
                },
                extensions=extensions,
            ) as response:
                body_bytes, _truncated = await read_capped_stream(response, max_bytes=max_bytes)
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return TakeoverProbeResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body_text=body_bytes.decode("utf-8", errors="replace"),
                    url=url,
                )


def _header_retry_after(headers: tuple[tuple[str, str], ...]) -> str | None:
    for key, val in headers:
        if key.lower() == "retry-after":
            return val
    return None


class SubdomainTakeoverRiskPlugin(BaseScannerPlugin):
    """Phase 3 passive dangling CNAME & unclaimed SaaS fingerprint analyzer (CWE-350)."""

    plugin_id = "subdomain_takeover_risk"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "scan"
    timeout_seconds = 25.0

    def __init__(
        self,
        *,
        dns_resolver: AsyncCnameResolver | None = None,
        http_client: TakeoverHttpClientProtocol | None = None,
        host_resolver: HostResolverProtocol | None = None,
    ) -> None:
        self._dns: AsyncCnameResolver = (
            dns_resolver if dns_resolver is not None else DnspythonCnameResolver()
        )
        self._http: TakeoverHttpClientProtocol = (
            http_client if http_client is not None else HttpxTakeoverClient()
        )
        self._host_resolver = host_resolver

    async def _resolve_ip(self, hostname: str, ctx: PluginContext) -> str | None:
        clean = hostname.strip().lower().rstrip(".")
        if clean == ctx.hostname.strip().lower().rstrip("."):
            return ctx.resolved_ips[0]
        try:
            ips = await resolve_and_validate_host(
                clean,
                resolver=self._host_resolver,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            )
        except SSRFBlockedError:
            return None
        return ips[0] if ips else None

    def _collect_candidate_hosts(self, ctx: PluginContext) -> list[str]:
        candidates: list[str] = []
        seen: set[str] = set()
        for raw in (*ctx.discovered_hosts, ctx.hostname):
            host = raw.strip().lower().rstrip(".")
            if not host or "." not in host or host in seen:
                continue
            seen.add(host)
            candidates.append(host)
            if len(candidates) >= min(max(ctx.max_hosts, 1), _MAX_TAKEOVER_HOSTS):
                break
        return candidates

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        findings: list[UnifiedFinding] = []

        for host in self._collect_candidate_hosts(ctx):
            cname_target = await self._dns.query_cname(host)
            if not cname_target:
                continue

            signature = match_takeover_provider(cname_target)
            if signature is None:
                continue

            # Stage 1: Explicit NXDOMAIN on nxdomain-vulnerable cloud providers
            if signature.nxdomain_vulnerable and await self._dns.target_is_nxdomain(cname_target):
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="dns_dangling_cname_takeover_risk",
                        asset_value=host,
                        location=f"dns:CNAME:{host}",
                        title=(
                            f"Dangling CNAME Subdomain Takeover Risk "
                            f"({signature.provider} — NXDOMAIN)"
                        ),
                        severity="high",
                        cvss_score=Decimal("8.2"),
                        cwe_id="CWE-350",
                        owasp_category="A05:2021",
                        evidence=redact_dict(
                            {
                                "hostname": host,
                                "cname_target": redact_text(cname_target, max_length=255),
                                "provider": signature.provider,
                                "detection_mode": "nxdomain",
                            }
                        ),
                        remediation_summary=(
                            f"Remove the stale DNS CNAME record pointing '{host}' to "
                            f"'{cname_target}' or reclaim the target {signature.provider} resource."
                        ),
                    )
                )
                continue

            # Stage 2: Single bounded read-only HTTP fingerprint confirmation (64 KiB cap)
            ip_address = await self._resolve_ip(host, ctx)
            if ip_address is None:
                continue

            if ctx.rate_limiter is not None:
                await ctx.rate_limiter.acquire()

            probe_scheme: Literal["https", "http"] = (
                ctx.scheme if host == ctx.hostname.strip().lower().rstrip(".") else "https"
            )
            probe_url = f"{probe_scheme}://{host}/"
            try:
                resp = await self._http.get(
                    url=probe_url,
                    hostname=host,
                    ip_address=ip_address,
                    max_bytes=MAX_FINGERPRINT_BODY_BYTES,
                    timeout_seconds=min(ctx.timeout_seconds, 8.0),
                )
            except (httpx.HTTPError, OSError, TimeoutError):
                continue

            if ctx.rate_limiter is not None:
                ctx.rate_limiter.record_response(
                    resp.status_code,
                    _header_retry_after(resp.headers),
                )

            matched_fp = next(
                (fp for fp in signature.body_fingerprints if fp in resp.body_text),
                None,
            )
            if matched_fp is not None:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="dns_dangling_cname_takeover_risk",
                        asset_value=host,
                        location=probe_url,
                        title=(
                            f"Dangling CNAME Subdomain Takeover Risk "
                            f"({signature.provider} — Unclaimed Resource)"
                        ),
                        severity="high",
                        cvss_score=Decimal("8.2"),
                        cwe_id="CWE-350",
                        owasp_category="A05:2021",
                        evidence=redact_dict(
                            {
                                "hostname": host,
                                "cname_target": redact_text(cname_target, max_length=255),
                                "provider": signature.provider,
                                "detection_mode": "http_fingerprint",
                                "matched_fingerprint": matched_fp,
                                "http_status": resp.status_code,
                            }
                        ),
                        remediation_summary=(
                            f"Delete the dangling DNS CNAME record for '{host}' targeting "
                            f"'{cname_target}' immediately, or re-provision the unclaimed "
                            f"{signature.provider} resource."
                        ),
                    )
                )

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(),
            findings=tuple(findings),
            duration_ms=duration_ms,
            error=None,
            status="ok",
        )
