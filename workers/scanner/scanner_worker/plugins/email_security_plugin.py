"""Deep read-only email authentication & anti-spoofing hygiene plugin (Phase 2 probe)."""

import asyncio
import re
import time
from decimal import Decimal
from typing import Protocol, runtime_checkable

import dns.asyncresolver
import dns.exception
import dns.resolver

from scanner_worker.contracts import (
    BaseScannerPlugin,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    UnifiedFinding,
)
from scanner_worker.guardrails import is_dev_mock_host, redact_dict, redact_text

COMMON_DKIM_SELECTORS: tuple[str, ...] = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "resend",
)
SPF_MAX_DNS_LOOKUPS = 10

_SPF_TOKEN_RE = re.compile(r"^[+\-~?]?([a-z0-9_-]+)(?:[:=/].*)?$", re.IGNORECASE)
_SPF_ALL_RE = re.compile(r"^([+\-~?]?)all$", re.IGNORECASE)
_DKIM_PUBKEY_RE = re.compile(r"(?i)(?:^|;\s*)p\s*=\s*([A-Za-z0-9+/=]{16,})")


@runtime_checkable
class AsyncEmailDnsResolver(Protocol):
    """Injectable read-only async DNS resolver for SPF, DMARC, DKIM, MTA-STS, and CAA."""

    async def query_txt(self, hostname: str) -> list[str]:
        """Return joined TXT record strings for hostname ([] on NXDOMAIN/NoAnswer)."""

    async def query_mx(self, hostname: str) -> list[str]:
        """Return MX record strings for hostname ([] on NXDOMAIN/NoAnswer)."""

    async def query_caa(self, hostname: str) -> list[str]:
        """Return CAA record strings for hostname ([] on NXDOMAIN/NoAnswer)."""


class DnspythonEmailResolver:
    """Default non-blocking dnspython resolver with bounded 5s/8s timeouts."""

    def __init__(self, *, timeout: float = 5.0, lifetime: float = 8.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    async def _query(self, hostname: str, rdtype: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        try:
            answer = await resolver.resolve(hostname, rdtype)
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

    async def query_txt(self, hostname: str) -> list[str]:
        return await self._query(hostname, "TXT")

    async def query_mx(self, hostname: str) -> list[str]:
        return await self._query(hostname, "MX")

    async def query_caa(self, hostname: str) -> list[str]:
        return await self._query(hostname, "CAA")


def _clean_txt(record: str) -> str:
    stripped = record.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return stripped[1:-1].strip()
    return stripped


def count_spf_dns_lookups(spf_record: str) -> int:
    """Count static RFC 7208 §4.6.4 DNS-querying mechanisms in an SPF v1 record."""
    tokens = spf_record.split()
    lookups = 0
    for token in tokens[1:]:
        lower = token.lower()
        if lower.startswith("redirect="):
            lookups += 1
            continue
        match = _SPF_TOKEN_RE.match(lower)
        if match is None:
            continue
        mechanism = match.group(1)
        if mechanism in {"include", "a", "mx", "ptr", "exists"}:
            lookups += 1
    return lookups


def _parse_dmarc_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        stripped = part.strip()
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key_clean = key.strip().lower()
        if key_clean:
            tags[key_clean] = val.strip()
    return tags


def _has_valid_dkim_txt(records: list[str]) -> bool:
    for raw in records:
        cleaned = _clean_txt(raw)
        lower = cleaned.lower()
        if "v=dkim1" in lower or _DKIM_PUBKEY_RE.search(cleaned) is not None:
            return True
    return False


class EmailSecurityPlugin(BaseScannerPlugin):
    """Deep RFC 7208 SPF, RFC 7489 DMARC, DKIM advisory, MTA-STS, and CAA auditor."""

    plugin_id = "email_security"
    version = "1.0.0"
    execution_phase: ExecutionPhase = "probe"
    timeout_seconds = 20.0

    def __init__(self, *, resolver: AsyncEmailDnsResolver | None = None) -> None:
        self._resolver: AsyncEmailDnsResolver = (
            resolver if resolver is not None else DnspythonEmailResolver()
        )

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
        root_domain = ctx.hostname.strip().lower().rstrip(".")

        if is_dev_mock_host(
            root_domain,
            allow_mock_hosts=ctx.allow_mock_hosts,
            env=ctx.env,
        ) or "." not in root_domain:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=None,
            )

        dmarc_host = f"_dmarc.{root_domain}"
        mta_sts_host = f"_mta-sts.{root_domain}"

        try:
            mx_records, raw_root_txt, raw_dmarc_txt, caa_records = await asyncio.gather(
                self._resolver.query_mx(root_domain),
                self._resolver.query_txt(root_domain),
                self._resolver.query_txt(dmarc_host),
                self._resolver.query_caa(root_domain),
            )
        except (dns.exception.DNSException, OSError, TimeoutError) as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"Email DNS lookup error: {type(exc).__name__}", max_length=250),
            )

        root_txt = [_clean_txt(rec) for rec in raw_root_txt]
        dmarc_txt = [_clean_txt(rec) for rec in raw_dmarc_txt]
        has_mx = bool(mx_records)

        findings: list[UnifiedFinding] = []

        # ------------------------------------------------------------------
        # 1. SPF Deep Validator (RFC 7208)
        # ------------------------------------------------------------------
        spf_records = [
            rec
            for rec in root_txt
            if rec.lower() == "v=spf1" or rec.lower().startswith("v=spf1 ")
        ]
        if len(spf_records) > 1:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="email_spf_multiple_records",
                    asset_value=root_domain,
                    location=f"dns:TXT:{root_domain}",
                    title="Multiple SPF Records Published (RFC 7208 PermError)",
                    severity="high",
                    cvss_score=Decimal("7.2"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "hostname": root_domain,
                        "spf_record_count": len(spf_records),
                        "spf_records": spf_records,
                    }),
                    remediation_summary=(
                        "Merge all v=spf1 TXT records into a single authoritative SPF record "
                        "per RFC 7208 §3.2."
                    ),
                )
            )
        elif len(spf_records) == 0 and has_mx:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="email_spf_missing",
                    asset_value=root_domain,
                    location=f"dns:TXT:{root_domain}",
                    title="Missing SPF Record on Mail-Enabled Domain",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "hostname": root_domain,
                        "mx_count": len(mx_records),
                    }),
                    remediation_summary=(
                        "Publish a single v=spf1 TXT record authorizing outbound mail servers "
                        "and ending with '-all' or '~all'."
                    ),
                )
            )

        has_plus_all = False
        max_lookups_seen = 0
        weak_all_records: list[str] = []

        for spf in spf_records:
            tokens = spf.split()[1:]
            lookups = count_spf_dns_lookups(spf)
            max_lookups_seen = max(max_lookups_seen, lookups)

            all_qualifiers: list[str] = []
            has_redirect = False
            for tok in tokens:
                if tok.lower().startswith("redirect="):
                    has_redirect = True
                    continue
                m = _SPF_ALL_RE.match(tok)
                if m is not None:
                    qual = m.group(1) or "+"
                    all_qualifiers.append(qual)

            if "+" in all_qualifiers:
                has_plus_all = True
            elif "?" in all_qualifiers or (not all_qualifiers and not has_redirect):
                weak_all_records.append(spf)

        if has_plus_all:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="email_spf_permissive_all",
                    asset_value=root_domain,
                    location=f"dns:TXT:{root_domain}",
                    title="Overly Permissive SPF Record (+all) Allows Any Sender",
                    severity="high",
                    cvss_score=Decimal("7.5"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "hostname": root_domain,
                        "spf_records": spf_records,
                    }),
                    remediation_summary=(
                        "Replace '+all' with '-all' (hard fail) or '~all' (soft fail) in SPF."
                    ),
                )
            )
        elif weak_all_records:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="email_spf_weak_all",
                    asset_value=root_domain,
                    location=f"dns:TXT:{root_domain}",
                    title="Weak or Missing SPF All Qualifier (?all / Omitted)",
                    severity="medium",
                    cvss_score=Decimal("5.0"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "hostname": root_domain,
                        "spf_records": weak_all_records,
                    }),
                    remediation_summary=(
                        "End the SPF TXT record with '-all' (or '~all' during rollout) instead "
                        "of '?all' or omitting an explicit terminator."
                    ),
                )
            )

        if max_lookups_seen > SPF_MAX_DNS_LOOKUPS:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="email_spf_lookup_limit_exceeded",
                    asset_value=root_domain,
                    location=f"dns:TXT:{root_domain}",
                    title="SPF DNS Lookup Limit Exceeded (>10 Mechanisms, RFC 7208 PermError)",
                    severity="medium",
                    cvss_score=Decimal("5.3"),
                    cwe_id="CWE-290",
                    owasp_category="A05:2021",
                    evidence=redact_dict({
                        "hostname": root_domain,
                        "static_dns_lookups": max_lookups_seen,
                        "rfc_limit": SPF_MAX_DNS_LOOKUPS,
                        "spf_records": spf_records,
                    }),
                    remediation_summary=(
                        "Flatten or consolidate SPF include/a/mx/ptr/exists/redirect mechanisms "
                        "so total DNS lookups stay within the RFC 7208 limit of 10."
                    ),
                )
            )

        # ------------------------------------------------------------------
        # 2. DMARC Deep Validator (_dmarc.{root_domain}, RFC 7489)
        # ------------------------------------------------------------------
        dmarc_records = [rec for rec in dmarc_txt if rec.lower().startswith("v=dmarc1")]
        if not dmarc_records:
            if has_mx:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="email_dmarc_missing",
                        asset_value=root_domain,
                        location=f"dns:TXT:{dmarc_host}",
                        title="Missing DMARC Policy Record",
                        severity="medium",
                        cvss_score=Decimal("5.3"),
                        cwe_id="CWE-290",
                        owasp_category="A05:2021",
                        evidence=redact_dict({"qname": dmarc_host, "mx_count": len(mx_records)}),
                        remediation_summary=(
                            f"Publish a v=DMARC1 TXT record at '{dmarc_host}' with rua reporting "
                            "and progress toward p=quarantine / p=reject."
                        ),
                    )
                )
        else:
            tags = _parse_dmarc_tags(dmarc_records[0])
            policy = tags.get("p", "").lower()
            rua = tags.get("rua", "").strip()
            pct_raw = tags.get("pct")

            if policy == "none" and not rua:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="email_dmarc_none_no_reporting",
                        asset_value=root_domain,
                        location=f"dns:TXT:{dmarc_host}",
                        title="DMARC Policy p=none Without Aggregate Reporting (rua=)",
                        severity="medium",
                        cvss_score=Decimal("5.0"),
                        cwe_id="CWE-290",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "qname": dmarc_host,
                            "dmarc_record": dmarc_records[0],
                            "policy": policy,
                            "rua_present": False,
                        }),
                        remediation_summary=(
                            "Add a rua=mailto:... reporting URI to DMARC and escalate policy "
                            "from p=none to p=quarantine or p=reject."
                        ),
                    )
                )
            elif policy == "none" and rua:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="email_dmarc_monitoring_only",
                        asset_value=root_domain,
                        location=f"dns:TXT:{dmarc_host}",
                        title="DMARC Policy Set to Monitoring-Only (p=none)",
                        severity="low",
                        cvss_score=Decimal("3.7"),
                        cwe_id="CWE-290",
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "qname": dmarc_host,
                            "dmarc_record": dmarc_records[0],
                            "policy": policy,
                            "rua_present": True,
                        }),
                        remediation_summary=(
                            "Audit DMARC aggregate reports and upgrade policy from p=none to "
                            "p=quarantine and then p=reject."
                        ),
                    )
                )
            elif policy in {"quarantine", "reject"} and pct_raw is not None:
                try:
                    pct_val = int(pct_raw)
                except ValueError:
                    pct_val = 100
                if 0 <= pct_val < 100:
                    findings.append(
                        UnifiedFinding(
                            plugin_id=self.plugin_id,
                            check_id="email_dmarc_partial_pct",
                            asset_value=root_domain,
                            location=f"dns:TXT:{dmarc_host}",
                            title=f"DMARC Enforcement Applied Partially (pct={pct_val})",
                            severity="low",
                            cvss_score=Decimal("3.1"),
                            cwe_id="CWE-290",
                            owasp_category="A05:2021",
                            evidence=redact_dict({
                                "qname": dmarc_host,
                                "dmarc_record": dmarc_records[0],
                                "policy": policy,
                                "pct": pct_val,
                            }),
                            remediation_summary=(
                                "Increase DMARC pct= to 100 (or omit pct) once alignment checks "
                                "pass for all legitimate senders."
                            ),
                        )
                    )

        # ------------------------------------------------------------------
        # 3 & 4. DKIM Standard Selector Advisory & MTA-STS (MX-enabled only)
        # ------------------------------------------------------------------
        if has_mx:
            try:
                dkim_tasks = [
                    self._resolver.query_txt(f"{sel}._domainkey.{root_domain}")
                    for sel in COMMON_DKIM_SELECTORS
                ]
                dkim_results, raw_mta_sts = await asyncio.gather(
                    asyncio.gather(*dkim_tasks),
                    self._resolver.query_txt(mta_sts_host),
                )
            except (dns.exception.DNSException, OSError, TimeoutError):
                dkim_results = [[] for _ in COMMON_DKIM_SELECTORS]
                raw_mta_sts = []

            if not any(_has_valid_dkim_txt(recs) for recs in dkim_results):
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="email_dkim_no_common_selector",
                        asset_value=root_domain,
                        location=f"dns:TXT:_domainkey.{root_domain}",
                        title="No Common DKIM Selector Found (Advisory)",
                        severity="info",
                        cvss_score=Decimal("0.0"),
                        cwe_id=None,
                        owasp_category="A05:2021",
                        evidence=redact_dict({
                            "hostname": root_domain,
                            "checked_selectors": list(COMMON_DKIM_SELECTORS),
                            "note": (
                                "Custom DKIM selectors may still be configured; verify DKIM "
                                "signing headers on outbound messages."
                            ),
                        }),
                        remediation_summary=(
                            "Confirm DKIM signing is active (using either standard or custom "
                            "selectors) and aligned with your DMARC policy."
                        ),
                    )
                )

            mta_sts_records = [
                _clean_txt(r)
                for r in raw_mta_sts
                if _clean_txt(r).lower().startswith("v=stsv1")
            ]
            if not mta_sts_records:
                findings.append(
                    UnifiedFinding(
                        plugin_id=self.plugin_id,
                        check_id="email_mta_sts_missing",
                        asset_value=root_domain,
                        location=f"dns:TXT:{mta_sts_host}",
                        title="Missing MTA-STS Inbound SMTP TLS Policy Record",
                        severity="info",
                        cvss_score=Decimal("0.0"),
                        cwe_id="CWE-319",
                        owasp_category="A02:2021",
                        evidence=redact_dict({"qname": mta_sts_host, "mx_count": len(mx_records)}),
                        remediation_summary=(
                            f"Publish a v=STSv1 TXT record at '{mta_sts_host}' and host "
                            "/.well-known/mta-sts.txt to protect inbound SMTP against downgrades."
                        ),
                    )
                )

        # ------------------------------------------------------------------
        # 5. CAA Certificate Issuance Restriction
        # ------------------------------------------------------------------
        if not caa_records:
            findings.append(
                UnifiedFinding(
                    plugin_id=self.plugin_id,
                    check_id="dns_caa_missing",
                    asset_value=root_domain,
                    location=f"dns:CAA:{root_domain}",
                    title="Missing DNS CAA Record Restricting Certificate Issuance",
                    severity="low",
                    cvss_score=Decimal("3.1"),
                    cwe_id="CWE-295",
                    owasp_category="A05:2021",
                    evidence=redact_dict({"hostname": root_domain}),
                    remediation_summary=(
                        "Publish DNS CAA records authorizing only your intended Certificate "
                        'Authorities (e.g., 0 issue "letsencrypt.org").'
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
