"""Passive EASM subdomain recon plugin: subfinder CLI + crt.sh CT log fallback (Phase 1)."""

import ipaddress
import json
import re
import shutil
import time
from collections.abc import Awaitable, Callable, Sequence
from decimal import Decimal
from typing import Any, Protocol, runtime_checkable
from urllib.parse import quote

import httpx

from scanner_worker.contracts import (
    BaseScannerPlugin,
    DiscoveredAsset,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    DEFAULT_MAX_RESPONSE_BYTES,
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
    is_dev_mock_host,
    read_capped_stream,
    redact_dict,
    run_bounded_subprocess,
)
from scanner_worker.logging import get_logger
from scanner_worker.plugins.wildcard_filter import WildcardFilter

logger = get_logger(__name__)

CT_USER_AGENT = "SecScanBot/1.0 (+https://secscan.io/responsible-scanning)"
_MAX_HOSTNAME_LEN = 253
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_HOST_CHARS = frozenset({
    " ",
    "\t",
    "\r",
    "\n",
    "@",
    ":",
    "/",
    "?",
    "#",
    "\\",
    "'",
    '"',
    ";",
    "|",
    "&",
    "$",
    "`",
    "(",
    ")",
    "<",
    ">",
    "\x00",
})
_INTERNAL_NON_PUBLIC_TLDS = frozenset({
    "local",
    "internal",
    "localhost",
    "lan",
    "home",
    "corp",
    "invalid",
    "test",
    "arpa",
})

SubfinderRunnerFn = Callable[[Sequence[str], float, int], Awaitable[SubprocessResult]]


def _is_raw_ip(value: str) -> bool:
    unwrapped = value[1:-1] if value.startswith("[") and value.endswith("]") else value
    try:
        ipaddress.ip_address(unwrapped)
    except ValueError:
        return False
    return True


def _normalize_dns_host(raw: str) -> str | None:
    cleaned = raw.strip()
    while cleaned.startswith("*."):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip(".")
    if not cleaned:
        return None
    if any(ch in _FORBIDDEN_HOST_CHARS or ord(ch) < 32 for ch in cleaned):
        return None
    if "*" in cleaned or _is_raw_ip(cleaned):
        return None
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not ascii_host or len(ascii_host) > _MAX_HOSTNAME_LEN:
        return None
    labels = ascii_host.split(".")
    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        return None
    return ascii_host


def is_in_scope_subdomain(candidate: str, root_domain: str) -> str | None:
    """Strictly validate candidate belongs to root_domain (exact match or '.root_domain')."""
    root = _normalize_dns_host(root_domain)
    if root is None:
        return None
    normalized = _normalize_dns_host(candidate)
    if normalized is None:
        return None
    if normalized == root or normalized.endswith(f".{root}"):
        return normalized
    return None


def _should_skip_external_ct(root_domain: str) -> bool:
    root = root_domain.strip().lower().rstrip(".")
    if not root or "." not in root or root in {"localhost", "mock-target"}:
        return True
    tld = root.rsplit(".", 1)[-1]
    return tld in _INTERNAL_NON_PUBLIC_TLDS


@runtime_checkable
class AsyncCtLogClient(Protocol):
    """Injectable passive Certificate Transparency subdomain client protocol."""

    async def fetch_subdomains(self, root_domain: str) -> set[str]:
        """Return candidate hostnames discovered in CT logs (empty set on failure)."""


class CrtShCtClient:
    """Passive crt.sh JSON CT log client with 2 MiB streaming body cap (INV-10)."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._timeout_seconds = timeout_seconds
        self._max_bytes = max_bytes
        self._transport = transport

    async def fetch_subdomains(self, root_domain: str) -> set[str]:
        if _should_skip_external_ct(root_domain):
            return set()

        encoded = quote(root_domain.strip().lower().rstrip("."), safe="")
        url = f"https://crt.sh/?q=%25.{encoded}&output=json"
        timeout = httpx.Timeout(self._timeout_seconds, connect=min(5.0, self._timeout_seconds))
        headers = {
            "User-Agent": CT_USER_AGENT,
            "Accept": "application/json",
        }
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                async with client.stream("GET", url, headers=headers) as response:
                    if response.status_code != 200:
                        logger.warning(
                            "ct_log_lookup_non_200",
                            root_domain=root_domain,
                            status_code=response.status_code,
                        )
                        return set()
                    raw_bytes, _truncated = await read_capped_stream(
                        response,
                        max_bytes=self._max_bytes,
                    )
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            logger.warning(
                "ct_log_lookup_failed",
                root_domain=root_domain,
                error_type=type(exc).__name__,
            )
            return set()

        try:
            payload: Any = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            logger.warning("ct_log_lookup_malformed_json", root_domain=root_domain)
            return set()

        if not isinstance(payload, list):
            return set()

        discovered: set[str] = set()
        for entry in payload:
            if not isinstance(entry, dict):
                continue
            name_val = entry.get("name_value")
            if not isinstance(name_val, str):
                continue
            for line in name_val.splitlines():
                stripped = line.strip()
                if stripped:
                    discovered.add(stripped)
        return discovered


def _parse_subfinder_jsonl(raw_bytes: bytes) -> set[str]:
    hosts: set[str] = set()
    for raw_line in raw_bytes.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj: Any = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("host"), str):
            hosts.add(obj["host"].strip())
    return hosts


class SubfinderPlugin(BaseScannerPlugin):
    """Phase 1 passive EASM subdomain discovery combining subfinder CLI + CT log fallback."""

    plugin_id = "subfinder"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "recon"
    timeout_seconds = 35.0

    def __init__(
        self,
        *,
        ct_client: AsyncCtLogClient | None = None,
        wildcard_filter: WildcardFilter | None = None,
        subprocess_runner: SubfinderRunnerFn | None = None,
        binary: str = "subfinder",
    ) -> None:
        self._ct_client: AsyncCtLogClient = (
            ct_client if ct_client is not None else CrtShCtClient()
        )
        self._wildcard_filter: WildcardFilter = (
            wildcard_filter if wildcard_filter is not None else WildcardFilter()
        )
        self._subprocess_runner = subprocess_runner
        self._binary = binary

    async def _run_subfinder_cli(self, root_domain: str) -> set[str]:
        if _should_skip_external_ct(root_domain):
            return set()

        resolved_binary = (
            shutil.which(self._binary) if self._subprocess_runner is None else self._binary
        )
        if not resolved_binary:
            logger.info("subfinder_binary_absent_using_ct_fallback", root_domain=root_domain)
            return set()

        argv = [
            resolved_binary,
            "-d",
            root_domain,
            "-silent",
            "-json",
            "-timeout",
            "20",
        ]
        try:
            if self._subprocess_runner is not None:
                res = await self._subprocess_runner(argv, 30.0, 10_485_760)
            else:
                res = await run_bounded_subprocess(
                    argv,
                    timeout_seconds=30.0,
                    max_output_bytes=10_485_760,
                )
        except (SubprocessTimeoutError, SubprocessOutputLimitError, OSError) as exc:
            logger.warning(
                "subfinder_cli_failed",
                root_domain=root_domain,
                error_type=type(exc).__name__,
            )
            return set()

        return _parse_subfinder_jsonl(res.stdout)

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        root_domain = ctx.hostname.strip().lower().rstrip(".")

        if is_dev_mock_host(
            root_domain,
            allow_mock_hosts=ctx.allow_mock_hosts,
            env=ctx.env,
        ) or _should_skip_external_ct(root_domain):
            ctx.discovered_hosts[:] = [root_domain]
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=None,
            )

        raw_candidates: set[str] = set()
        raw_candidates |= await self._run_subfinder_cli(root_domain)
        raw_candidates |= await self._ct_client.fetch_subdomains(root_domain)

        # Strict INV-01 scope validation: drop any out-of-scope SAN or malformed host.
        in_scope_non_root: list[str] = sorted({
            normalized
            for candidate in raw_candidates
            if (normalized := is_in_scope_subdomain(candidate, root_domain)) is not None
            and normalized != root_domain
        })

        pruned_wildcards = 0
        surviving_non_root: list[str] = []
        if in_scope_non_root:
            surviving_non_root = await self._wildcard_filter.filter_subdomains(
                root_domain,
                in_scope_non_root,
                max_subdomains=len(in_scope_non_root),
            )
            pruned_wildcards = max(0, len(in_scope_non_root) - len(surviving_non_root))

        max_hosts = max(1, ctx.max_hosts)
        sub_cap = max(0, max_hosts - 1)
        capped_subdomains = sorted(surviving_non_root)[:sub_cap]
        truncated_count = max(0, len(surviving_non_root) - len(capped_subdomains))

        ctx.discovered_hosts[:] = [root_domain, *capped_subdomains]

        assets = tuple(
            DiscoveredAsset(asset_type="subdomain", value=sub)
            for sub in capped_subdomains
        )

        findings: list[UnifiedFinding] = []
        if truncated_count > 0 or pruned_wildcards > 0:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="recon_subdomain_cap_reached",
                    asset_value=root_domain,
                    location=f"dns:recon:{root_domain}",
                    title="Passive Subdomain Discovery Capped or Wildcard-Pruned",
                    severity="info",
                    cvss_score=Decimal("0.0"),
                    cwe_id=None,
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "root_domain": root_domain,
                        "in_scope_candidates": len(in_scope_non_root),
                        "wildcard_pruned_count": pruned_wildcards,
                        "kept_subdomains": len(capped_subdomains),
                        "truncated_subdomains": truncated_count,
                        "max_hosts_limit": max_hosts,
                    }),
                    remediation_summary=(
                        "Review discovered subdomain inventory and upgrade plan subdomain limits "
                        "or remove unused wildcard DNS entries for full coverage."
                    ),
                )
            )

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=assets,
            findings=tuple(findings),
            duration_ms=duration_ms,
            error=None,
        )
