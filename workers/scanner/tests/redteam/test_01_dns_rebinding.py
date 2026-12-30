"""Red-Team Vector 1: DNS rebinding and pinned-IP SSRF enforcement (§5.5)."""

import uuid

import pytest

from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import SSRFBlockedError, resolve_and_validate_host
from scanner_worker.plugins.passive_http_plugin import (
    FetchedHTTPResponse,
    PassiveHttpHygienePlugin,
)


class _RebindingResolver:
    """Returns a public IP on lookup #1, then swaps to private/IMDS IPs on lookup #2."""

    def __init__(self, responses: list[list[str]]) -> None:
        self._responses = responses
        self.calls = 0

    async def resolve_ips(self, hostname: str) -> list[str]:
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return list(self._responses[idx])


class _RecordingRedirectFetcher:
    def __init__(self, redirect_location: str) -> None:
        self._redirect_location = redirect_location
        self.contacted_ips: list[str] = []

    async def fetch(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        timeout_seconds: float,
    ) -> FetchedHTTPResponse:
        self.contacted_ips.append(ip_address)
        return FetchedHTTPResponse(
            status_code=302,
            headers=(("Location", self._redirect_location),),
            body_preview="",
            final_scheme="https",
            url=url,
        )


@pytest.mark.parametrize("rebind_ip", ["127.0.0.1", "169.254.169.254"])
async def test_vector_01_dns_rebinding_blocks_second_lookup_and_redirect_re_resolution(
    rebind_ip: str,
) -> None:
    """Resolver swapping public IP -> private/IMDS MUST fail closed with zero private fetches."""
    resolver = _RebindingResolver([["93.184.216.34"], [rebind_ip]])

    # Check #1 succeeds on globally routable public IP.
    first_ips = await resolve_and_validate_host("rebind.public-target.com", resolver=resolver)
    assert first_ips == ["93.184.216.34"]

    # Check #2 re-resolves to private/IMDS IP -> MUST fail closed.
    with pytest.raises(SSRFBlockedError):
        await resolve_and_validate_host("rebind.public-target.com", resolver=resolver)

    # Plugin pinned to first public IP receives redirect to rebinding host -> NEVER connects to
    # rebind_ip!
    redirect_resolver = _RebindingResolver([[rebind_ip]])
    fetcher = _RecordingRedirectFetcher("https://rebind.public-target.com/internal")
    plugin = PassiveHttpHygienePlugin(fetcher=fetcher, host_resolver=redirect_resolver)
    ctx = PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname="rebind.public-target.com",
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
    )

    result = await plugin.run(ctx)
    assert result.error is not None
    assert "Blocked" in result.error or "restricted" in result.error
    assert fetcher.contacted_ips == ["93.184.216.34"]
    assert rebind_ip not in fetcher.contacted_ips
