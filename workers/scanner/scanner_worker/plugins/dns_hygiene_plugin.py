"""Strictly read-only DNS hygiene scanner plugin (SPF, DMARC, CAA)."""

import re
import time
from decimal import Decimal
from typing import Protocol, runtime_checkable

import dns.asyncresolver
import dns.exception
import dns.resolver

from scanner_worker.contracts import (
    BaseScannerPlugin,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import is_dev_mock_host, redact_dict, redact_text

_SPF_PLUS_ALL_RE = re.compile(r"(?i)(?:^|\s)\+all(?:\s|$)")
_DMARC_P_NONE_RE = re.compile(r"(?i)(?:^|;\s*)p\s*=\s*none(?:\s*;|$)")


@runtime_checkable
class DNSLookupProtocol(Protocol):
    """Injectable read-only async DNS record lookup protocol."""

    async def resolve_records(self, qname: str, rdtype: str) -> list[str]:
        """Return normalized record strings, or [] if record does not exist (NXDOMAIN/NoAnswer)."""


class DnspythonLookup:
    """Default non-blocking dnspython DNS record resolver."""

    def __init__(self, *, timeout: float = 3.0, lifetime: float = 5.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    async def resolve_records(self, qname: str, rdtype: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        try:
            answer = await resolver.resolve(qname, rdtype)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return []

        records: list[str] = []
        for rdata in answer:
            raw_strings = getattr(rdata, "strings", None)
            if isinstance(raw_strings, tuple):
                joined = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in raw_strings
                )
                records.append(joined.strip())
            else:
                records.append(rdata.to_text().strip().strip('"'))
        return records


def _clean_txt(record: str) -> str:
    stripped = record.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return stripped[1:-1].strip()
    return stripped


class DnsHygienePlugin(BaseScannerPlugin):
    """Read-only DNS authentication & certificate authority authorization auditor."""

    plugin_id = "dns_hygiene"
    timeout_seconds = 15.0

    def __init__(self, *, lookup: DNSLookupProtocol | None = None) -> None:
        self._lookup: DNSLookupProtocol = lookup if lookup is not None else DnspythonLookup()

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        hostname = ctx.hostname
        if is_dev_mock_host(
            hostname,
            allow_mock_hosts=ctx.allow_mock_hosts,
            env=ctx.env,
        ):
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=None,
            )

        dmarc_host = f"_dmarc.{hostname}"

        try:
            mx_records = await self._lookup.resolve_records(hostname, "MX")
            raw_txt = await self._lookup.resolve_records(hostname, "TXT")
            txt_records = [_clean_txt(r) for r in raw_txt]
            dmarc_records = [
                _clean_txt(r) for r in await self._lookup.resolve_records(dmarc_host, "TXT")
            ]
            caa_records = await self._lookup.resolve_records(hostname, "CAA")
        except (dns.exception.DNSException, OSError, TimeoutError) as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"DNS lookup error: {type(exc).__name__}", max_length=250),
            )

        findings: list[UnifiedFinding] = []

        # 1. SPF checks
        spf_records = [rec for rec in txt_records if rec.lower().startswith("v=spf1")]
        if mx_records and not spf_records:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_spf",
                    asset_value=hostname,
                    location=f"dns:TXT:{hostname}",
                    title="Missing SPF Record on Mail-Enabled Domain",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"hostname": hostname, "mx_count": len(mx_records)}),
                    remediation_summary=(
                        "Publish a restrictive SPF TXT record (e.g., 'v=spf1 include:... -all')."
                    ),
                )
            )
        elif any(_SPF_PLUS_ALL_RE.search(rec) for rec in spf_records):
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="permissive_spf_all",
                    asset_value=hostname,
                    location=f"dns:TXT:{hostname}",
                    title="Overly Permissive SPF Record (+all) Allows Any Sender",
                    severity="high",
                    cvss_score=Decimal("7.5"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"hostname": hostname, "spf_records": spf_records}),
                    remediation_summary=(
                        "Replace '+all' in the SPF TXT record with '-all' (hard fail) or '~all'."
                    ),
                )
            )

        # 2. DMARC checks
        dmarc_valid = [rec for rec in dmarc_records if rec.lower().startswith("v=dmarc1")]
        if not dmarc_valid:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_dmarc",
                    asset_value=hostname,
                    location=f"dns:TXT:{dmarc_host}",
                    title="Missing DMARC Policy Record",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"qname": dmarc_host}),
                    remediation_summary=(
                        f"Publish a DMARC TXT record at '{dmarc_host}' starting with "
                        "'v=DMARC1; p=quarantine; rua=mailto:security@...'"
                    ),
                )
            )
        elif any(_DMARC_P_NONE_RE.search(rec) for rec in dmarc_valid):
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="weak_dmarc_policy",
                    asset_value=hostname,
                    location=f"dns:TXT:{dmarc_host}",
                    title="DMARC Policy Set to Monitoring-Only (p=none)",
                    severity="low",
                    cvss_score=Decimal("3.7"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"qname": dmarc_host, "dmarc_records": dmarc_valid}),
                    remediation_summary=(
                        "Upgrade DMARC enforcement from 'p=none' to 'p=quarantine' or 'p=reject'."
                    ),
                )
            )

        # 3. CAA check
        if not caa_records:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="missing_caa",
                    asset_value=hostname,
                    location=f"dns:CAA:{hostname}",
                    title="Missing DNS CAA Record Restricting Certificate Issuance",
                    severity="low",
                    cvss_score=Decimal("3.1"),
                    cwe_id="CWE-295",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"hostname": hostname}),
                    remediation_summary=(
                        "Publish DNS CAA records authorizing only your intended Certificate "
                        "Authorities (e.g., 0 issue \"letsencrypt.org\")."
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
        )
