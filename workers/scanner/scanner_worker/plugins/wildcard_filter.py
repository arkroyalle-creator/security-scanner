"""Wildcard DNS detector and blast-radius subdomain filter (INV-07)."""

import asyncio
import uuid
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

import dns.asyncresolver
import dns.exception
import dns.resolver


@runtime_checkable
class AsyncDNSAddressResolver(Protocol):
    """Injectable async A/AAAA resolver returning an empty set on NXDOMAIN/NoAnswer."""

    async def resolve_ips(self, hostname: str) -> set[str]:
        """Resolve IPv4 and IPv6 addresses for hostname."""


class DnspythonAddressResolver:
    """Default non-blocking dnspython A/AAAA address resolver."""

    def __init__(self, *, timeout: float = 3.0, lifetime: float = 5.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    async def _query(self, hostname: str, rdtype: str) -> set[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        try:
            answer = await resolver.resolve(hostname, rdtype)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
            OSError,
        ):
            return set()
        return {rdata.to_text().strip() for rdata in answer}

    async def resolve_ips(self, hostname: str) -> set[str]:
        v4, v6 = await asyncio.gather(
            self._query(hostname, "A"),
            self._query(hostname, "AAAA"),
        )
        return v4 | v6


class WildcardFilter:
    """Detects DNS wildcards and prunes synthetic catch-all subdomains with a hard cap."""

    def __init__(self, resolver: AsyncDNSAddressResolver | None = None) -> None:
        self._resolver: AsyncDNSAddressResolver = (
            resolver if resolver is not None else DnspythonAddressResolver()
        )

    async def detect_wildcard_ips(
        self,
        root_domain: str,
        *,
        probe_count: int = 3,
    ) -> frozenset[str]:
        """Probe random nonexistent labels under root_domain concurrently and return union IPs."""
        root = root_domain.strip().lower().rstrip(".")
        if not root or probe_count <= 0:
            return frozenset()

        probes = [f"secscan-wc-{uuid.uuid4().hex[:12]}.{root}" for _ in range(probe_count)]
        results = await asyncio.gather(*(self._resolver.resolve_ips(host) for host in probes))
        union_ips: set[str] = set()
        for ip_set in results:
            union_ips.update(ip_set)
        return frozenset(union_ips)

    async def filter_subdomains(
        self,
        root_domain: str,
        candidates: Sequence[str],
        *,
        max_subdomains: int = 250,
    ) -> list[str]:
        """Normalize, prune wildcard-only subdomains, sort deterministically, and enforce cap."""
        root = root_domain.strip().lower().rstrip(".")
        if not root or max_subdomains <= 0:
            return []

        suffix = f".{root}"
        unique_candidates: list[str] = sorted({
            raw.strip().lower().rstrip(".")
            for raw in candidates
            if raw.strip()
            and (
                raw.strip().lower().rstrip(".") == root
                or raw.strip().lower().rstrip(".").endswith(suffix)
            )
        })
        if not unique_candidates:
            return []

        wildcard_ips = await self.detect_wildcard_ips(root)
        if not wildcard_ips:
            return unique_candidates[:max_subdomains]

        resolved_sets = await asyncio.gather(
            *(self._resolver.resolve_ips(host) for host in unique_candidates)
        )
        kept: list[str] = []
        for host, ips in zip(unique_candidates, resolved_sets, strict=True):
            # Drop candidates that resolve ONLY to wildcard catch-all IPs (or nothing).
            if not ips or ips.issubset(wildcard_ips):
                continue
            kept.append(host)

        return kept[:max_subdomains]
