"""Anti-SSRF and anti-DNS-rebinding IP validator and async host resolver."""

import asyncio
import ipaddress
from typing import Protocol, runtime_checkable

import dns.asyncresolver
import dns.exception
import dns.resolver

BLOCKED_EXTRA_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT (RFC 6598)
    ipaddress.ip_network("169.254.169.254/32"), # Cloud IMDSv1/v2
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)


class SSRFBlockedError(ValueError):
    """Raised when a target IP or hostname resolves to a non-public or restricted address."""


def _parse_and_unwrap_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        ip = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid IP address: {raw_ip!r}") from exc

    # Defend against IPv4-mapped IPv6 bypasses such as ::ffff:127.0.0.1
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _normalize_egress_set(self_egress_ips: frozenset[str]) -> frozenset[str]:
    normalized: set[str] = set()
    for raw_ip in self_egress_ips:
        try:
            normalized.add(str(_parse_and_unwrap_ip(raw_ip)))
        except SSRFBlockedError:
            continue
    return frozenset(normalized)


def validate_ip(
    raw_ip: str,
    self_egress_ips: frozenset[str] = frozenset(),
) -> str:
    """Validate that raw_ip is a globally routable public IP not on any blocklist."""
    ip = _parse_and_unwrap_ip(raw_ip)

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise SSRFBlockedError(f"Blocked non-public IP address: {ip}")

    for net in BLOCKED_EXTRA_NETS:
        if ip.version == net.version and ip in net:
            raise SSRFBlockedError(f"Blocked restricted CIDR IP address: {ip}")

    if self_egress_ips and str(ip) in _normalize_egress_set(self_egress_ips):
        raise SSRFBlockedError(f"Blocked self-egress IP address: {ip}")

    return str(ip)


@runtime_checkable
class HostAddressResolverProtocol(Protocol):
    """Injectable async A/AAAA resolver protocol for SSRF validation."""

    async def resolve_ips(self, hostname: str) -> list[str]:
        """Resolve all A and AAAA IP addresses for hostname."""


class AsyncHostAddressResolver:
    """Non-blocking dnspython A/AAAA resolver."""

    def __init__(self, *, timeout: float = 3.0, lifetime: float = 5.0) -> None:
        self._timeout = timeout
        self._lifetime = lifetime

    async def _query_record(self, hostname: str, rdtype: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = self._timeout
        resolver.lifetime = self._lifetime
        try:
            answer = await resolver.resolve(hostname, rdtype)
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
            OSError,
        ):
            return []
        return [rdata.to_text() for rdata in answer]

    async def resolve_ips(self, hostname: str) -> list[str]:
        ipv4_list, ipv6_list = await asyncio.gather(
            self._query_record(hostname, "A"),
            self._query_record(hostname, "AAAA"),
        )
        return [*ipv4_list, *ipv6_list]


async def resolve_and_validate_host(
    hostname: str,
    self_egress_ips: frozenset[str] = frozenset(),
    *,
    resolver: HostAddressResolverProtocol | None = None,
) -> list[str]:
    """Resolve A/AAAA records asynchronously and fail closed if any IP is non-public."""
    active_resolver = resolver if resolver is not None else AsyncHostAddressResolver()
    try:
        raw_ips = await active_resolver.resolve_ips(hostname)
    except SSRFBlockedError:
        raise
    except (dns.exception.DNSException, OSError, TimeoutError) as exc:
        raise SSRFBlockedError(f"Failed to resolve public IPs for {hostname}") from exc

    if not raw_ips:
        raise SSRFBlockedError(f"No public routable IPs resolved for {hostname}")

    validated = sorted({validate_ip(raw_ip, self_egress_ips) for raw_ip in raw_ips})
    if not validated:
        raise SSRFBlockedError(f"No public routable IPs resolved for {hostname}")
    return validated
