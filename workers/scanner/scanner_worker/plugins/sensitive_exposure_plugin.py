"""Soft-404-immune passive sensitive file and debug endpoint exposure plugin (Phase 3 scan).

Security & Architectural Guarantees:
- INV-01: Requires verified domain ownership (`requires_verified_domain = True`) and strict
          in-scope host containment. Strictly passive GET requests only.
- ADR-007: Pinned-IP HTTP connections with ASCII `str` SNI (`follow_redirects=False`).
- INV-06: Redaction-at-edge in worker RAM. For `/.env`, ONLY variable key names (max 15) are
          recorded in `evidence` — raw `.env` values and raw body dumps are NEVER stored.
- INV-10: Streamed body cap strictly bounded at 64 KiB (`MAX_EXPOSURE_BODY_BYTES = 65_536`).
- §7.3: Respects `AdaptiveWafRateLimiter` pacing and aborts cleanly on sustained HTTP 429s.
"""

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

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
    WafThrottlingAbortError,
    read_capped_stream,
    redact_dict,
    redact_text,
    resolve_and_validate_host,
)
from scanner_worker.plugins.subfinder_plugin import is_in_scope_subdomain

USER_AGENT = "SecScanBot/1.0 (+https://secscan.ai/responsible-scanning)"
MAX_EXPOSURE_BODY_BYTES = 65_536
MAX_PROMETHEUS_BODY_BYTES = 524_288  # 512 KiB (INV-10)
MAX_EXPOSURE_HOSTS = 25
MAX_ENV_KEY_NAMES = 15
MAX_PROMETHEUS_SAMPLE_NAMES = 5

_DS_STORE_MAGIC = b"\x00\x00\x00\x01Bud1"
_PROM_HELP_RE = re.compile(r"^#\s+HELP\s+([a-zA-Z_:][a-zA-Z0-9_:]*)\s+", re.MULTILINE)
_PROM_TYPE_RE = re.compile(
    r"^#\s+TYPE\s+([a-zA-Z_:][a-zA-Z0-9_:]*)\s+"
    r"(?:counter|gauge|histogram|summary|untyped|info|stateset)\b",
    re.MULTILINE,
)
_GIT_REF_RE = re.compile(r"^ref:\s+refs/heads/[A-Za-z0-9._/-]+$")
_GIT_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_DOTENV_LINE_RE = re.compile(r"^(?:export\s+)?([A-Z][A-Z0-9_]{2,})=(.+)$")
_PHP_VERSION_RE = re.compile(
    r"PHP\s+Version\s+([0-9]+\.[0-9]+(?:\.[0-9A-Za-z_-]+)?)",
    re.IGNORECASE,
)
_HTML_SNIFF_PREFIXES = (
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<body",
)
_GO_PPROF_TOKENS = (
    "goroutine",
    "heap",
    "allocs",
    "threadcreate",
    "types of profiles available",
)


@dataclass(frozen=True)
class ExposureFetchResponse:
    """Bounded passive HTTP response returned by an exposure probe."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool
    url: str


@dataclass(frozen=True)
class Soft404Baseline:
    """Captured baseline signature for a nonexistent path on a single host."""

    status_code: int
    content_type: str
    body_len: int
    body_sha256: str
    is_catchall_200: bool
    is_html: bool


@runtime_checkable
class ExposureFetcherProtocol(Protocol):
    """Injectable passive HTTP GET client for sensitive exposure checks."""

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = MAX_EXPOSURE_BODY_BYTES,
        timeout_seconds: float = 8.0,
    ) -> ExposureFetchResponse:
        """Issue a single non-redirecting pinned-IP GET request capped at max_bytes."""


class HttpxExposureFetcher:
    """Pinned-IP, no-redirect, ASCII-SNI, 64 KiB body-capped httpx GET client."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        max_bytes: int = MAX_EXPOSURE_BODY_BYTES,
        timeout_seconds: float = 8.0,
    ) -> ExposureFetchResponse:
        parsed = urlsplit(url)
        scheme = parsed.scheme or "https"
        ip_host = f"[{ip_address}]" if ":" in ip_address else ip_address
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path or "/"
        query_suffix = f"?{parsed.query}" if parsed.query else ""
        pinned_url = f"{scheme}://{ip_host}{port_suffix}{path}{query_suffix}"
        host_header = f"{hostname}{port_suffix}"

        # httpcore/anyio TLSStream.wrap requires ASCII str for sni_hostname (never bytes).
        sni_host = hostname.encode("idna").decode("ascii")
        extensions: dict[str, object] = {"sni_hostname": sni_host} if scheme == "https" else {}

        timeout = httpx.Timeout(min(timeout_seconds, 8.0), connect=min(timeout_seconds, 4.0))
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=timeout,
            verify=True,
            transport=self._transport,
        ) as client:
            async with client.stream(
                "GET",
                pinned_url,
                headers={
                    "Host": host_header,
                    "User-Agent": USER_AGENT,
                    "Accept": "*/*",
                },
                extensions=extensions,
            ) as response:
                body, truncated = await read_capped_stream(response, max_bytes=max_bytes)
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return ExposureFetchResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body=body,
                    truncated=truncated,
                    url=url,
                )


def _header_map(headers: tuple[tuple[str, str], ...]) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for key, val in headers:
        lower = key.lower()
        if lower not in mapped:
            mapped[lower] = val
    return mapped


def _content_type_mime(headers: tuple[tuple[str, str], ...]) -> str:
    raw = _header_map(headers).get("content-type", "")
    return raw.split(";", 1)[0].strip().lower()


def is_html_response(resp: ExposureFetchResponse) -> bool:
    """Return True if the response declares or begins with HTML markup."""
    mime = _content_type_mime(resp.headers)
    if mime in {"text/html", "application/xhtml+xml"}:
        return True
    head = resp.body[:256].lstrip().lower()
    if any(head.startswith(prefix) for prefix in _HTML_SNIFF_PREFIXES):
        return True
    return head.startswith(b"<!--") and b"<html" in head


def build_soft404_baseline(resp: ExposureFetchResponse) -> Soft404Baseline:
    """Build a soft-404 fingerprint from a probe to a random nonexistent path."""
    mime = _content_type_mime(resp.headers)
    return Soft404Baseline(
        status_code=resp.status_code,
        content_type=mime,
        body_len=len(resp.body),
        body_sha256=hashlib.sha256(resp.body).hexdigest(),
        is_catchall_200=(resp.status_code == 200),
        is_html=is_html_response(resp),
    )


def is_soft_404_match(resp: ExposureFetchResponse, baseline: Soft404Baseline | None) -> bool:
    """Return True if a 200 OK response matches the host's catch-all soft-404 fallback."""
    if baseline is None or not baseline.is_catchall_200:
        return False
    if hashlib.sha256(resp.body).hexdigest() == baseline.body_sha256:
        return True
    if baseline.is_html and is_html_response(resp):
        tolerance = max(128, int(baseline.body_len * 0.20))
        if abs(len(resp.body) - baseline.body_len) <= tolerance:
            return True
    return False


def extract_dotenv_key_names(
    text: str,
    *,
    max_keys: int = MAX_ENV_KEY_NAMES,
) -> tuple[list[str], int]:
    """Extract ONLY environment variable key names from .env text (INV-06: zero values).

    Returns (capped_unique_key_names, total_valid_key_count).
    """
    seen: set[str] = set()
    ordered_keys: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _DOTENV_LINE_RE.match(line)
        if match is None:
            continue
        key_name = match.group(1)
        rhs = match.group(2).strip()
        if not rhs or "<html" in rhs.lower() or "</html>" in rhs.lower():
            continue
        if key_name not in seen:
            seen.add(key_name)
            ordered_keys.append(key_name)

    return ordered_keys[:max_keys], len(ordered_keys)


def _format_base_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


def _normalize_host(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().rstrip(".")
    if not cleaned:
        return None
    try:
        return cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


class SensitiveExposurePlugin(BaseScannerPlugin):
    """Phase 3 soft-404-immune passive sensitive file & debug endpoint detector."""

    plugin_id = "sensitive_exposure"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "scan"
    requires_verified_domain = True
    timeout_seconds = 30.0

    def __init__(
        self,
        *,
        fetcher: ExposureFetcherProtocol | None = None,
        host_resolver: HostResolverProtocol | None = None,
        max_hosts: int = MAX_EXPOSURE_HOSTS,
    ) -> None:
        self._fetcher: ExposureFetcherProtocol = (
            fetcher if fetcher is not None else HttpxExposureFetcher()
        )
        self._host_resolver = host_resolver
        self._max_hosts = max(1, min(max_hosts, MAX_EXPOSURE_HOSTS))

    def _collect_hosts(self, ctx: PluginContext) -> list[str]:
        """Return deduplicated, in-scope target hosts capped at min(ctx.max_hosts, 25)."""
        limit = min(max(ctx.max_hosts, 1), self._max_hosts)
        primary = _normalize_host(ctx.hostname)
        hosts: list[str] = []
        seen: set[str] = set()

        if primary is not None:
            hosts.append(primary)
            seen.add(primary)

        for raw in ctx.discovered_hosts:
            if len(hosts) >= limit:
                break
            candidate = _normalize_host(raw)
            if candidate is None or candidate in seen:
                continue
            if primary is not None and (
                candidate == primary or is_in_scope_subdomain(candidate, primary) is not None
            ):
                seen.add(candidate)
                hosts.append(candidate)

        return hosts

    async def _resolve_ip_for_host(self, host: str, ctx: PluginContext) -> str | None:
        primary = _normalize_host(ctx.hostname)
        if primary is not None and host == primary:
            return ctx.resolved_ips[0] if ctx.resolved_ips else None
        try:
            ips = await resolve_and_validate_host(
                host,
                resolver=self._host_resolver,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            )
        except SSRFBlockedError:
            return None
        return ips[0] if ips else None

    async def _probe(
        self,
        *,
        url: str,
        host: str,
        ip_address: str,
        ctx: PluginContext,
        max_bytes: int = MAX_EXPOSURE_BODY_BYTES,
    ) -> ExposureFetchResponse | None:
        if ctx.rate_limiter is not None:
            await ctx.rate_limiter.acquire()
        try:
            resp = await self._fetcher.get(
                url=url,
                hostname=host,
                ip_address=ip_address,
                max_bytes=max_bytes,
                timeout_seconds=min(ctx.timeout_seconds, 8.0),
            )
        except (httpx.HTTPError, OSError, TimeoutError):
            return None

        if ctx.rate_limiter is not None:
            retry_after = _header_map(resp.headers).get("retry-after")
            ctx.rate_limiter.record_response(resp.status_code, retry_after)
        return resp

    def _check_git_head(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline) or is_html_response(resp):
            return None
        text = resp.body.decode("utf-8", errors="replace").strip()
        if not text:
            return None
        first_line = text.splitlines()[0].strip()
        if _GIT_REF_RE.match(first_line):
            ref_type = "symbolic_ref"
        elif _GIT_SHA1_RE.match(text):
            ref_type = "detached_head"
        else:
            return None

        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_git_metadata",
            asset_value=asset_url,
            location=location,
            title="Publicly Accessible Git Repository Metadata (/.git/HEAD)",
            severity="critical",
            cvss_score=Decimal("9.1"),
            cwe_id="CWE-538",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": "/.git/HEAD",
                "status_code": resp.status_code,
                "content_type": _content_type_mime(resp.headers) or "unknown",
                "git_ref_type": ref_type,
                "matched_preview": redact_text(first_line, max_length=80),
            }),
            remediation_summary=(
                "Block public HTTP access to /.git and all hidden dotfiles at the web server or "
                "CDN, remove .git directories from deployment artifacts, and rotate any secrets "
                "committed to repository history."
            ),
        )

    def _check_dotenv(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline) or is_html_response(resp):
            return None
        text = resp.body.decode("utf-8", errors="replace")
        key_names, total_keys = extract_dotenv_key_names(text, max_keys=MAX_ENV_KEY_NAMES)
        if total_keys < 2:
            return None

        # CRITICAL INV-06: Record ONLY variable key names; NEVER store values or raw body text.
        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_dotenv_file",
            asset_value=asset_url,
            location=location,
            title="Publicly Exposed Environment Configuration File (/.env)",
            severity="critical",
            cvss_score=Decimal("9.8"),
            cwe_id="CWE-538",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": "/.env",
                "status_code": resp.status_code,
                "content_type": _content_type_mime(resp.headers) or "unknown",
                "detected_key_count": total_keys,
                "exposed_key_names": key_names,
            }),
            remediation_summary=(
                "Immediately remove /.env from the web root, deny access to hidden dotfiles in "
                "Nginx/Apache/CDN rules, move runtime secrets into a dedicated secret manager, "
                "and rotate every credential referenced in the exposed environment file."
            ),
        )

    def _check_actuator_env(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline) or is_html_response(resp):
            return None
        try:
            parsed = json.loads(resp.body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None
        if "propertySources" not in parsed and "activeProfiles" not in parsed:
            return None

        # INV-06: Never copy raw propertySources contents into evidence.
        evidence: dict[str, Any] = {
            "path": "/actuator/env",
            "endpoint_type": "spring_boot_actuator_env",
            "status_code": resp.status_code,
            "top_level_keys": sorted(str(k) for k in parsed)[:10],
        }
        raw_sources = parsed.get("propertySources")
        if isinstance(raw_sources, list):
            evidence["property_source_count"] = len(raw_sources)
        raw_profiles = parsed.get("activeProfiles")
        if isinstance(raw_profiles, list):
            evidence["active_profiles"] = [
                redact_text(str(item), max_length=60) for item in raw_profiles[:10]
            ]

        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_spring_actuator_or_debug",
            asset_value=asset_url,
            location=location,
            title="Publicly Exposed Spring Boot Actuator Environment (/actuator/env)",
            severity="high",
            cvss_score=Decimal("7.5"),
            cwe_id="CWE-215",
            owasp_category="A05:2021",
            evidence=redact_dict(evidence),
            remediation_summary=(
                "Restrict Spring Boot Actuator endpoints to an internal management port or "
                "authenticated admin network, expose only /actuator/health publicly, and audit "
                "environment properties for leaked credentials."
            ),
        )

    def _check_go_pprof(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline):
            return None
        text_lower = resp.body.decode("utf-8", errors="replace").lower()
        if "<title>/debug/pprof/</title>" not in text_lower:
            return None
        if not any(token in text_lower for token in _GO_PPROF_TOKENS):
            return None

        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_spring_actuator_or_debug",
            asset_value=asset_url,
            location=location,
            title="Publicly Exposed Go Runtime Profiler (/debug/pprof/)",
            severity="high",
            cvss_score=Decimal("7.5"),
            cwe_id="CWE-215",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": "/debug/pprof/",
                "endpoint_type": "go_net_http_pprof",
                "status_code": resp.status_code,
                "signature": "<title>/debug/pprof/</title>",
            }),
            remediation_summary=(
                "Bind net/http/pprof exclusively to localhost or an internal observability port "
                "on a separate http.ServeMux rather than DefaultServeMux, and block /debug/pprof/ "
                "at the edge reverse proxy."
            ),
        )

    def _check_phpinfo(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline):
            return None
        text = resp.body.decode("utf-8", errors="replace")
        if "PHP Version" not in text:
            return None
        if "phpinfo()" not in text and "Zend Engine" not in text:
            return None

        ver_match = _PHP_VERSION_RE.search(text)
        php_version = redact_text(ver_match.group(1), max_length=40) if ver_match else "detected"
        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_phpinfo_page",
            asset_value=asset_url,
            location=location,
            title="Publicly Exposed PHP Diagnostics Page (/phpinfo.php)",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-200",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": "/phpinfo.php",
                "status_code": resp.status_code,
                "php_version": php_version,
            }),
            remediation_summary=(
                "Delete phpinfo.php and any diagnostic scripts from production web roots and "
                "block diagnostic PHP filenames at the reverse proxy or CI deployment stage."
            ),
        )

    def _check_apache_server_status(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline):
            return None
        text = resp.body.decode("utf-8", errors="replace")
        if "Apache Server Status" not in text:
            return None
        if "Server uptime:" not in text and "Total accesses:" not in text:
            return None

        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_apache_server_status",
            asset_value=asset_url,
            location=location,
            title="Publicly Exposed Apache mod_status Dashboard (/server-status)",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-200",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": "/server-status",
                "status_code": resp.status_code,
                "signature": "Apache Server Status",
            }),
            remediation_summary=(
                "Restrict <Location /server-status> in Apache HTTP Server with 'Require local' "
                "or an internal management CIDR, or disable mod_status if unused."
            ),
        )

    def _check_ds_store(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        if resp.status_code != 200 or is_soft_404_match(resp, baseline) or is_html_response(resp):
            return None
        if not resp.body.startswith(_DS_STORE_MAGIC):
            return None

        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="exposed_ds_store_file",
            asset_value=asset_url,
            location=location,
            title="Publicly Accessible macOS Directory Metadata (/.DS_Store)",
            severity="low",
            cvss_score=Decimal("3.7"),
            cwe_id="CWE-538",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": "/.DS_Store",
                "status_code": resp.status_code,
                "magic_header": _DS_STORE_MAGIC.hex(),
                "byte_length": len(resp.body),
            }),
            remediation_summary=(
                "Remove .DS_Store files from the web root, add .DS_Store to .gitignore and "
                "deployment ignore lists, and deny public access to dotfiles in web server config."
            ),
        )

    def _check_prometheus_metrics(
        self,
        resp: ExposureFetchResponse,
        baseline: Soft404Baseline | None,
        *,
        path: str,
        asset_url: str,
        location: str,
    ) -> UnifiedFinding | None:
        """Detect unauthenticated Prometheus / OpenMetrics exposition (INV-06: names only)."""
        if resp.status_code != 200 or is_soft_404_match(resp, baseline) or is_html_response(resp):
            return None
        mime = _content_type_mime(resp.headers)
        if mime in {"text/html", "application/xhtml+xml", "application/json"}:
            return None

        text = resp.body.decode("utf-8", errors="replace")
        help_names: list[str] = []
        seen_help: set[str] = set()
        for match in _PROM_HELP_RE.finditer(text):
            name = match.group(1)
            if name not in seen_help:
                seen_help.add(name)
                help_names.append(name)

        type_names = {match.group(1) for match in _PROM_TYPE_RE.finditer(text)}
        metric_families = [name for name in help_names if name in type_names]
        if len(metric_families) < 2:
            return None

        return UnifiedFinding(
            plugin_id=self.plugin_id,
            check_id="PROMETHEUS_METRICS_EXPOSED",
            asset_value=asset_url,
            location=location,
            title=f"Unauthenticated Prometheus Metrics Endpoint Exposed ({path})",
            severity="medium",
            cvss_score=Decimal("5.3"),
            cwe_id="CWE-200",
            owasp_category="A05:2021",
            evidence=redact_dict({
                "path": path,
                "url": location,
                "status_code": resp.status_code,
                "metric_family_count": len(metric_families),
                "sample_metric_names": metric_families[:MAX_PROMETHEUS_SAMPLE_NAMES],
            }),
            remediation_summary=(
                "Restrict Prometheus /metrics and /actuator/prometheus endpoints to internal "
                "monitoring networks or require strong authentication at the reverse proxy."
            ),
        )

    async def _scan_single_host(
        self,
        *,
        host: str,
        scheme: Literal["https", "http"],
        port: int,
        ip_address: str,
        ctx: PluginContext,
    ) -> list[UnifiedFinding]:
        base_url = _format_base_url(scheme, host, port)
        findings: list[UnifiedFinding] = []

        # Step 1: Capture per-host soft-404 baseline before probing sensitive paths.
        soft404_path = f"/__secscan_soft404_{uuid.uuid4().hex[:12]}.txt"
        baseline_resp = await self._probe(
            url=f"{base_url}{soft404_path}",
            host=host,
            ip_address=ip_address,
            ctx=ctx,
        )
        baseline = build_soft404_baseline(baseline_resp) if baseline_resp is not None else None

        # Step 2: Passive, signature-verified exposure probes.
        probe_plan: tuple[
            tuple[
                str,
                Literal[
                    "git",
                    "dotenv",
                    "actuator",
                    "pprof",
                    "phpinfo",
                    "apache",
                    "ds_store",
                    "prometheus",
                ],
            ],
            ...,
        ] = (
            ("/.git/HEAD", "git"),
            ("/.env", "dotenv"),
            ("/actuator/env", "actuator"),
            ("/debug/pprof/", "pprof"),
            ("/phpinfo.php", "phpinfo"),
            ("/server-status", "apache"),
            ("/.DS_Store", "ds_store"),
            ("/metrics", "prometheus"),
            ("/actuator/prometheus", "prometheus"),
        )

        for path, kind in probe_plan:
            probe_url = f"{base_url}{path}"
            probe_cap = (
                MAX_PROMETHEUS_BODY_BYTES if kind == "prometheus" else MAX_EXPOSURE_BODY_BYTES
            )
            resp = await self._probe(
                url=probe_url,
                host=host,
                ip_address=ip_address,
                ctx=ctx,
                max_bytes=probe_cap,
            )
            if resp is None or resp.status_code != 200:
                continue

            finding: UnifiedFinding | None = None
            if kind == "git":
                finding = self._check_git_head(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "dotenv":
                finding = self._check_dotenv(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "actuator":
                finding = self._check_actuator_env(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "pprof":
                finding = self._check_go_pprof(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "phpinfo":
                finding = self._check_phpinfo(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "apache":
                finding = self._check_apache_server_status(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "ds_store":
                finding = self._check_ds_store(
                    resp, baseline, asset_url=base_url, location=probe_url
                )
            elif kind == "prometheus":
                finding = self._check_prometheus_metrics(
                    resp, baseline, path=path, asset_url=base_url, location=probe_url
                )

            if finding is not None:
                findings.append(finding)

        return findings

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        findings: list[UnifiedFinding] = []
        primary = _normalize_host(ctx.hostname)

        try:
            for host in self._collect_hosts(ctx):
                ip_address = await self._resolve_ip_for_host(host, ctx)
                if ip_address is None:
                    continue
                is_primary = primary is not None and host == primary
                scheme: Literal["https", "http"] = ctx.scheme if is_primary else "https"
                port = ctx.port if is_primary else 443
                host_findings = await self._scan_single_host(
                    host=host,
                    scheme=scheme,
                    port=port,
                    ip_address=ip_address,
                    ctx=ctx,
                )
                findings.extend(host_findings)
        except WafThrottlingAbortError as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=tuple(findings),
                duration_ms=duration_ms,
                error=redact_text(str(exc), max_length=300),
                status="throttled_aborted",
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
