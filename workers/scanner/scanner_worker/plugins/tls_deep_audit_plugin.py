"""Multi-host deep TLS certificate & protocol audit plugin (Phase 2 probe, ADR-007).

Security Guarantees:
- ADR-007: Connects strictly to SSRF-validated pinned IP on port 443 with ASCII str
  `server_hostname` (never bytes) and a bounded 6.0s handshake timeout.
- Safely inspects expired/mismatched certificates via DER X.509 parsing without crashing,
  closes sockets cleanly in `finally`, and skips single-label internal targets (`mock-target`).
- Populates `ctx.tls_metadata_map[hostname] = (issuer_cn, not_after)` so `assets.tls_issuer`
  and `assets.tls_expires_at` stay fresh for `AssetsTab` expiry badges and KPIs.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Protocol, runtime_checkable

from cryptography import x509
from cryptography.x509.oid import NameOID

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
    redact_dict,
    redact_text,
    resolve_and_validate_host,
)

DEFAULT_TLS_TIMEOUT_SECONDS = 6.0
_MAX_TLS_HOSTS = 50
DEPRECATED_TLS_PROTOCOLS: frozenset[str] = frozenset(
    {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
)


@dataclass(frozen=True)
class TlsHandshakeSnapshot:
    """Observed TLS protocol and peer X.509 certificate metadata for a single host."""

    hostname: str
    protocol_version: str
    issuer_cn: str | None
    subject_cn: str | None
    not_after: datetime | None
    san_dns_names: tuple[str, ...]


def _normalize_dns_name(raw: str) -> str:
    cleaned = raw.strip().rstrip(".")
    if not cleaned:
        return ""
    if cleaned.startswith("*."):
        rest = cleaned[2:]
        try:
            return "*." + rest.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return cleaned.lower()
    try:
        return cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return cleaned.lower()


def _single_pattern_matches(hostname: str, pattern: str) -> bool:
    if not pattern:
        return False
    if pattern == hostname:
        return True
    # RFC 6125 / RFC 2818: leftmost single-label wildcard ONLY (*.example.com).
    if pattern.startswith("*."):
        base = pattern[2:]
        if "." not in base:
            return False
        suffix = f".{base}"
        if not hostname.endswith(suffix):
            return False
        left_label = hostname[: -len(suffix)]
        return bool(left_label) and "." not in left_label
    return False


def hostname_matches_san(
    hostname: str,
    san_dns_names: Sequence[str],
    subject_cn: str | None = None,
) -> bool:
    """Verify RFC 6125 DNS-ID match (SAN list preferred; CN fallback ONLY when SAN is empty)."""
    norm_host = _normalize_dns_name(hostname)
    if not norm_host:
        return False

    cleaned_sans = [_normalize_dns_name(entry) for entry in san_dns_names if entry.strip()]
    if cleaned_sans:
        return any(_single_pattern_matches(norm_host, pat) for pat in cleaned_sans)

    if subject_cn and subject_cn.strip():
        return _single_pattern_matches(norm_host, _normalize_dns_name(subject_cn))
    return False


def _first_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    attrs = name.get_attributes_for_oid(oid)
    if not attrs:
        return None
    val = attrs[0].value
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace").strip() or None
    return str(val).strip() or None


def _parse_der_certificate(
    hostname: str,
    protocol_version: str,
    der_bytes: bytes,
) -> TlsHandshakeSnapshot:
    cert = x509.load_der_x509_certificate(der_bytes)
    issuer_cn = _first_name_attr(cert.issuer, NameOID.COMMON_NAME) or _first_name_attr(
        cert.issuer, NameOID.ORGANIZATION_NAME
    )
    subject_cn = _first_name_attr(cert.subject, NameOID.COMMON_NAME)
    not_after = cert.not_valid_after_utc

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_dns_names = tuple(san_ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        san_dns_names = ()

    return TlsHandshakeSnapshot(
        hostname=hostname,
        protocol_version=protocol_version,
        issuer_cn=redact_text(issuer_cn, max_length=200) if issuer_cn else None,
        subject_cn=redact_text(subject_cn, max_length=200) if subject_cn else None,
        not_after=not_after,
        san_dns_names=san_dns_names,
    )


@runtime_checkable
class AsyncTlsInspector(Protocol):
    """Injectable async TLS handshake & peer certificate inspector."""

    async def inspect_host(
        self,
        hostname: str,
        pinned_ip: str,
        port: int = 443,
    ) -> TlsHandshakeSnapshot | None:
        """Perform a bounded pinned-IP TLS handshake and return certificate metadata."""


class StdlibAsyncTlsInspector:
    """Asyncio TLS inspector reading peer DER certs via cryptography without leaking sockets."""

    def __init__(self, *, timeout_seconds: float = DEFAULT_TLS_TIMEOUT_SECONDS) -> None:
        self._timeout = timeout_seconds

    async def inspect_host(
        self,
        hostname: str,
        pinned_ip: str,
        port: int = 443,
    ) -> TlsHandshakeSnapshot | None:
        ascii_host = hostname.strip().rstrip(".").encode("idna").decode("ascii").lower()
        ssl_ctx = ssl.create_default_context()
        # Disable chain/hostname verification strictly so expired/mismatched certs can be
        # inspected and reported cleanly rather than aborting the passive metadata read.
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        writer: asyncio.StreamWriter | None = None
        try:
            _reader, opened_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=pinned_ip,
                    port=port,
                    ssl=ssl_ctx,
                    server_hostname=ascii_host,
                ),
                timeout=self._timeout,
            )
            writer = opened_writer
            ssl_obj = opened_writer.get_extra_info("ssl_object")
            if ssl_obj is None:
                return None
            protocol_version = str(ssl_obj.version() or "")
            der_cert = ssl_obj.getpeercert(binary_form=True)
            if not isinstance(der_cert, (bytes, bytearray)):
                return None
            return _parse_der_certificate(ascii_host, protocol_version, bytes(der_cert))
        except (OSError, ssl.SSLError, TimeoutError, ValueError):
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
                except (OSError, TimeoutError):
                    pass


class TlsDeepAuditPlugin(BaseScannerPlugin):
    """Phase 2 multi-host TLS certificate expiry, protocol, and RFC 6125 SAN audit plugin."""

    plugin_id = "tls_deep_audit"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "probe"
    timeout_seconds = 25.0

    def __init__(
        self,
        *,
        inspector: AsyncTlsInspector | None = None,
        host_resolver: HostResolverProtocol | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._inspector: AsyncTlsInspector = (
            inspector if inspector is not None else StdlibAsyncTlsInspector()
        )
        self._host_resolver = host_resolver
        self._now_fn: Callable[[], datetime] = (
            now_fn if now_fn is not None else (lambda: datetime.now(UTC))
        )

    def _collect_hosts(self, ctx: PluginContext) -> list[str]:
        hosts: list[str] = []
        seen: set[str] = set()
        for raw in (*ctx.discovered_hosts, ctx.hostname):
            host = raw.strip().lower().rstrip(".")
            if not host or "." not in host or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
            if len(hosts) >= min(max(ctx.max_hosts, 1), _MAX_TLS_HOSTS):
                break
        return hosts

    async def _resolve_ip(self, host: str, ctx: PluginContext) -> str | None:
        if host == ctx.hostname.strip().lower().rstrip("."):
            return ctx.resolved_ips[0]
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

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        findings: list[UnifiedFinding] = []
        now_utc = self._now_fn()
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=UTC)

        for host in self._collect_hosts(ctx):
            pinned_ip = await self._resolve_ip(host, ctx)
            if pinned_ip is None:
                continue

            snapshot = await self._inspector.inspect_host(host, pinned_ip, port=443)
            if snapshot is None:
                continue

            # Persist TLS issuer & expiry into shared context for assets table upsert.
            ctx.tls_metadata_map[host] = (snapshot.issuer_cn, snapshot.not_after)

            asset_url = f"https://{host}"
            location = f"https://{host}:443"

            # 1-3. Certificate Expiry Checks (mutually exclusive buckets)
            if snapshot.not_after is not None:
                not_after_utc = (
                    snapshot.not_after.astimezone(UTC)
                    if snapshot.not_after.tzinfo is not None
                    else snapshot.not_after.replace(tzinfo=UTC)
                )
                days_remaining = (not_after_utc - now_utc).days
                base_ev = {
                    "hostname": host,
                    "issuer_cn": snapshot.issuer_cn,
                    "subject_cn": snapshot.subject_cn,
                    "not_after": not_after_utc.isoformat(),
                    "days_remaining": days_remaining,
                    "protocol_version": snapshot.protocol_version,
                }
                if days_remaining < 0:
                    findings.append(
                        UnifiedFinding(
                            plugin_id=self.plugin_id,
                            check_id="tls_cert_expired",
                            asset_value=asset_url,
                            location=location,
                            title=f"TLS Certificate Expired ({abs(days_remaining)}d ago)",
                            severity="critical",
                            cvss_score=Decimal("9.1"),
                            cwe_id="CWE-295",
                            owasp_category="A02:2021",
                            evidence=redact_dict(base_ev),
                            remediation_summary=(
                                "Renew and deploy a valid TLS certificate immediately and "
                                "configure automated ACME renewal (e.g., Certbot or managed TLS)."
                            ),
                        )
                    )
                elif days_remaining <= 7:
                    findings.append(
                        UnifiedFinding(
                            plugin_id=self.plugin_id,
                            check_id="tls_cert_expiring_critical",
                            asset_value=asset_url,
                            location=location,
                            title=(
                                f"TLS Certificate Expiring Imminently ({days_remaining}d left)"
                            ),
                            severity="high",
                            cvss_score=Decimal("7.4"),
                            cwe_id="CWE-295",
                            owasp_category="A02:2021",
                            evidence=redact_dict(base_ev),
                            remediation_summary=(
                                "Renew the TLS certificate immediately to prevent imminent HTTPS "
                                "outage and verify automated renewal jobs."
                            ),
                        )
                    )
                elif days_remaining <= 30:
                    findings.append(
                        UnifiedFinding(
                            plugin_id=self.plugin_id,
                            check_id="tls_cert_expiring_soon",
                            asset_value=asset_url,
                            location=location,
                            title=f"TLS Certificate Expiring Within 30 Days ({days_remaining}d)",
                            severity="medium",
                            cvss_score=Decimal("5.3"),
                            cwe_id="CWE-295",
                            owasp_category="A02:2021",
                            evidence=redact_dict(base_ev),
                            remediation_summary=(
                                "Rotate the expiring TLS certificate and verify automated ACME "
                                "renewal executes at least 30 days before expiry."
                            ),
                        )
                    )

            # 4. Deprecated TLS Protocol Check
            if snapshot.protocol_version in DEPRECATED_TLS_PROTOCOLS:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="tls_protocol_deprecated",
                        asset_value=asset_url,
                        location=location,
                        title=f"Deprecated TLS Protocol Negotiated ({snapshot.protocol_version})",
                        severity="high",
                        cvss_score=Decimal("7.5"),
                        cwe_id="CWE-327",
                        owasp_category="A02:2021",
                        evidence=redact_dict(
                            {
                                "hostname": host,
                                "protocol_version": snapshot.protocol_version,
                                "issuer_cn": snapshot.issuer_cn,
                            }
                        ),
                        remediation_summary=(
                            "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 on your edge proxy or "
                            "load balancer and enforce TLS 1.2 and TLS 1.3 only."
                        ),
                    )
                )

            # 5. RFC 6125 Hostname / SAN Mismatch Check
            if not hostname_matches_san(host, snapshot.san_dns_names, snapshot.subject_cn):
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="tls_san_hostname_mismatch",
                        asset_value=asset_url,
                        location=location,
                        title="TLS Certificate Hostname / SAN Mismatch",
                        severity="high",
                        cvss_score=Decimal("7.4"),
                        cwe_id="CWE-297",
                        owasp_category="A02:2021",
                        evidence=redact_dict(
                            {
                                "hostname": host,
                                "subject_cn": snapshot.subject_cn,
                                "san_dns_names": list(snapshot.san_dns_names[:20]),
                                "issuer_cn": snapshot.issuer_cn,
                            }
                        ),
                        remediation_summary=(
                            "Issue a certificate whose Subject Alternative Name (SAN) DNS entries "
                            "explicitly cover this hostname and bind it to the virtual host SNI."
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
