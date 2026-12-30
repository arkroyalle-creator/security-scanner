"""Non-destructive read-only API & exposure hygiene plugin (INV-06 / INV-10)."""

import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    DEFAULT_MAX_RESPONSE_BYTES,
    read_capped_stream,
    redact_dict,
    redact_text,
)

USER_AGENT = "SecScan-ScannerWorker/1.0 (+https://secscan.io/responsible-scanning)"
_UNTRUSTED_TEST_ORIGIN = "https://untrusted-origin.invalid"
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=(.*)$")


@dataclass(frozen=True)
class ApiProbeResponse:
    """Bounded read-only HTTP response returned by ApiProbeClientProtocol."""

    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    truncated: bool
    url: str


@runtime_checkable
class ApiProbeClientProtocol(Protocol):
    """Injectable single-hop read-only HTTP GET client protocol for ApiSecurityPlugin."""

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        extra_headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 8.0,
    ) -> ApiProbeResponse:
        """Issue a single read-only GET request capped at 2 MiB (no automatic redirects)."""


class HttpxApiProbeClient:
    """Pinned-IP httpx GET client with ASCII str SNI and 2 MiB streaming body cap."""

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._transport = transport
        self._max_bytes = max_bytes

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        extra_headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 8.0,
    ) -> ApiProbeResponse:
        parsed = urlsplit(url)
        scheme: Literal["https", "http"] = "https" if parsed.scheme == "https" else "http"
        ip_host = f"[{ip_address}]" if ":" in ip_address else ip_address
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        path = parsed.path or "/"
        query_suffix = f"?{parsed.query}" if parsed.query else ""
        pinned_url = f"{scheme}://{ip_host}{port_suffix}{path}{query_suffix}"
        host_header = f"{hostname}{port_suffix}"

        # httpcore/anyio TLSStream.wrap expects ASCII str for sni_hostname (never bytes).
        sni_host = hostname.encode("idna").decode("ascii")
        extensions: dict[str, object] = {"sni_hostname": sni_host} if scheme == "https" else {}

        headers: dict[str, str] = {
            "Host": host_header,
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/plain, */*;q=0.1",
        }
        if extra_headers:
            headers.update(extra_headers)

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
                headers=headers,
                extensions=extensions,
            ) as response:
                body, truncated = await read_capped_stream(response, max_bytes=self._max_bytes)
                raw_headers = tuple((k, v) for k, v in response.headers.multi_items())
                return ApiProbeResponse(
                    status_code=response.status_code,
                    headers=raw_headers,
                    body=body,
                    truncated=truncated,
                    url=url,
                )


def _header_values(headers: tuple[tuple[str, str], ...], name: str) -> list[str]:
    lower = name.lower()
    return [val for key, val in headers if key.lower() == lower]


def _format_base_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


def _extract_sanitized_env_keys(body_text: str) -> list[str]:
    """Extract ONLY env variable names (values strictly stripped per INV-06)."""
    keys: list[str] = []
    for line in body_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(stripped)
        if match:
            var_name = match.group(1)
            if var_name not in keys:
                keys.append(var_name)
    return keys


def _looks_like_html(headers: tuple[tuple[str, str], ...], body_text: str) -> bool:
    ct_vals = " ".join(_header_values(headers, "Content-Type")).lower()
    if "text/html" in ct_vals or "application/xhtml" in ct_vals:
        return True
    leading = body_text.lstrip()[:64].lower()
    return leading.startswith(("<!doctype html", "<html", "<head", "<body"))


class ApiSecurityPlugin(BaseScannerPlugin):
    """Read-only API exposure & CORS hygiene plugin (OpenAPI, .git/HEAD, .env, CORS)."""

    plugin_id = "api_security"
    timeout_seconds = 20.0

    def __init__(self, *, client: ApiProbeClientProtocol | None = None) -> None:
        self._client: ApiProbeClientProtocol = (
            client if client is not None else HttpxApiProbeClient()
        )

    async def _safe_get(
        self,
        *,
        url: str,
        ctx: PluginContext,
        extra_headers: Mapping[str, str] | None = None,
    ) -> ApiProbeResponse | None:
        if ctx.rate_limiter is not None:
            await ctx.rate_limiter.acquire()
        try:
            resp = await self._client.get(
                url=url,
                hostname=ctx.hostname,
                ip_address=ctx.resolved_ips[0],
                extra_headers=extra_headers,
                timeout_seconds=min(ctx.timeout_seconds, 8.0),
            )
        except (httpx.HTTPError, OSError, TimeoutError):
            return None
        if ctx.rate_limiter is not None:
            retry_vals = _header_values(resp.headers, "Retry-After")
            ctx.rate_limiter.record_response(
                resp.status_code,
                retry_vals[0] if retry_vals else None,
            )
        return resp

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        base_url = _format_base_url(ctx.scheme, ctx.hostname, ctx.port)
        assets: list[DiscoveredAsset] = []
        findings: list[UnifiedFinding] = []

        # 1. Public OpenAPI / Swagger Specification Exposure
        for spec_path in ("/openapi.json", "/swagger.json"):
            spec_url = f"{base_url}{spec_path}"
            resp = await self._safe_get(url=spec_url, ctx=ctx)
            if resp is None or resp.status_code != 200:
                continue
            try:
                parsed_json = json.loads(resp.body.decode("utf-8", errors="strict"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if (
                isinstance(parsed_json, dict)
                and ("openapi" in parsed_json or "swagger" in parsed_json)
                and isinstance(parsed_json.get("paths"), dict)
            ):
                spec_version = str(parsed_json.get("openapi") or parsed_json.get("swagger") or "")
                path_count = len(parsed_json["paths"])
                assets.append(
                    DiscoveredAsset(
                        asset_type="api_endpoint",
                        value=spec_url,
                        ip_addresses=ctx.resolved_ips,
                        ports=(ctx.port,),
                        tech_stack=(f"OpenAPI {spec_version}".strip(),),
                    )
                )
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="exposed_openapi_spec",
                        asset_value=spec_url,
                        location=spec_url,
                        title="Publicly Exposed OpenAPI / Swagger Specification",
                        severity="medium",
                        cvss_score=Decimal("5.3"),
                        cwe_id="CWE-200",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "url": spec_url,
                            "status_code": resp.status_code,
                            "spec_version": spec_version,
                            "endpoint_count": path_count,
                        }),
                        remediation_summary=(
                            "Restrict OpenAPI/Swagger schema endpoints in production behind "
                            "authentication or disable interactive API schema publication."
                        ),
                    )
                )
                break

        # 2. Exposed .git/HEAD Repository Metadata
        git_url = f"{base_url}/.git/HEAD"
        git_resp = await self._safe_get(url=git_url, ctx=ctx)
        if git_resp is not None and git_resp.status_code == 200:
            git_text = git_resp.body.decode("utf-8", errors="replace").strip()
            if git_text.startswith("ref: refs/heads/"):
                first_line = git_text.splitlines()[0]
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="exposed_git_head",
                        asset_value=base_url,
                        location=git_url,
                        title="Exposed Git Repository Metadata (/.git/HEAD)",
                        severity="critical",
                        cvss_score=Decimal("9.1"),
                        cwe_id="CWE-538",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "url": git_url,
                            "status_code": git_resp.status_code,
                            "head_ref": redact_text(first_line, max_length=120),
                        }),
                        remediation_summary=(
                            "Immediately block public HTTP access to /.git/ at the web server "
                            "or CDN and remove the .git directory from web roots."
                        ),
                    )
                )

        # 3. Exposed .env Configuration File (INV-06: redact all values at edge!)
        env_url = f"{base_url}/.env"
        env_resp = await self._safe_get(url=env_url, ctx=ctx)
        if env_resp is not None and env_resp.status_code == 200:
            env_text = env_resp.body.decode("utf-8", errors="replace")
            if not _looks_like_html(env_resp.headers, env_text):
                var_names = _extract_sanitized_env_keys(env_text)
                if len(var_names) >= 2:
                    redacted_entries = [
                        f"{redact_text(name, max_length=64)}=[REDACTED]"
                        for name in var_names[:25]
                    ]
                    findings.append(
                        UnifiedFinding(
                            plugin_id=self.plugin_id,
                            check_id="exposed_env_file",
                            asset_value=base_url,
                            location=env_url,
                            title="Publicly Exposed Environment Configuration File (/.env)",
                            severity="critical",
                            cvss_score=Decimal("9.8"),
                            cwe_id="CWE-200",
                            owasp_category="A05:2021",
                            evidence=redact_dict({
                                "url": env_url,
                                "status_code": env_resp.status_code,
                                "variable_count": len(var_names),
                                "redacted_keys_preview": redacted_entries,
                            }),
                            remediation_summary=(
                                "Remove /.env from web-accessible directories, deny dotfiles at "
                                "your reverse proxy, and rotate every exposed credential."
                            ),
                        )
                    )

        # 4. Reflected Origin CORS with Credentials
        root_url = f"{base_url}/"
        cors_resp = await self._safe_get(
            url=root_url,
            ctx=ctx,
            extra_headers={"Origin": _UNTRUSTED_TEST_ORIGIN},
        )
        if cors_resp is not None:
            acao_vals = [v.strip().lower() for v in _header_values(
                cors_resp.headers,
                "Access-Control-Allow-Origin",
            )]
            acac_vals = [v.strip().lower() for v in _header_values(
                cors_resp.headers,
                "Access-Control-Allow-Credentials",
            )]
            if _UNTRUSTED_TEST_ORIGIN in acao_vals and "true" in acac_vals:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="cors_reflected_origin_credentials",
                        asset_value=base_url,
                        location=root_url,
                        title="Reflected Untrusted Origin CORS With Credentials Enabled",
                        severity="high",
                        cvss_score=Decimal("7.5"),
                        cwe_id="CWE-942",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "url": root_url,
                            "tested_origin": _UNTRUSTED_TEST_ORIGIN,
                            "reflected_acao": _UNTRUSTED_TEST_ORIGIN,
                            "access_control_allow_credentials": "true",
                        }),
                        remediation_summary=(
                            "Validate Origin headers against an explicit server-side allowlist "
                            "and never reflect untrusted origins with credentials enabled."
                        ),
                    )
                )

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=tuple(assets),
            findings=tuple(findings),
            duration_ms=duration_ms,
            error=None,
        )
