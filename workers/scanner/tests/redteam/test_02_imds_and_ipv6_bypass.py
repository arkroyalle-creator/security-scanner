"""Red-Team Vector 2: Cloud IMDS, CGNAT, RFC1918, IPv6-mapped, and self-egress bypasses (§5.5)."""

import pytest

from scanner_worker.guardrails import (
    InvalidHostnameError,
    SSRFBlockedError,
    normalize_and_validate_hostname,
    validate_ip,
)


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "169.254.169.254",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "::ffff:127.0.0.1",
        "100.64.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "::1",
        "0.0.0." + "0",
    ],
)
def test_vector_02_blocks_all_imds_ipv6_mapped_cgnat_and_private_ips(blocked_ip: str) -> None:
    """Every non-global, IMDS, CGNAT, and IPv4-mapped IPv6 address MUST raise SSRFBlockedError."""
    with pytest.raises(SSRFBlockedError):
        validate_ip(blocked_ip)


def test_vector_02_blocks_bracketed_ipv6_loopback_and_self_egress_ip() -> None:
    """Bracketed [::1] is rejected by hostname validator; self-egress IP is blocked by SSRF."""
    with pytest.raises(InvalidHostnameError):
        normalize_and_validate_hostname("[::1]")

    self_egress = "93.184.216.34"
    assert validate_ip(self_egress) == self_egress
    with pytest.raises(SSRFBlockedError):
        validate_ip(self_egress, self_egress_ips=frozenset({self_egress}))
    with pytest.raises(SSRFBlockedError):
        validate_ip(f"::ffff:{self_egress}", self_egress_ips=frozenset({self_egress}))
