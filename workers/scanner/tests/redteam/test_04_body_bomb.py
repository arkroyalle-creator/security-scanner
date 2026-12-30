"""Red-Team Vector 4: 6 MiB and gzip-expanded HTTP body bomb containment (§5.5 / INV-10)."""

import gzip
import uuid
from collections.abc import AsyncIterator

import httpx

from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import DEFAULT_MAX_RESPONSE_BYTES, read_capped_stream
from scanner_worker.plugins.api_security_plugin import ApiSecurityPlugin, HttpxApiProbeClient


class _SixMiBByteStream(httpx.AsyncByteStream):
    def __init__(self, total_bytes: int, chunk_size: int = 65_536) -> None:
        self._total_bytes = total_bytes
        self._chunk_size = chunk_size

    async def __aiter__(self) -> AsyncIterator[bytes]:
        sent = 0
        payload = b"A" * self._chunk_size
        while sent < self._total_bytes:
            step = min(self._chunk_size, self._total_bytes - sent)
            yield payload[:step]
            sent += step

    async def aclose(self) -> None:
        return None


async def test_vector_04_read_capped_stream_truncates_6mib_and_gzip_bomb_at_2mib() -> None:
    """Streaming 6 MiB raw or gzip-expanded body caps strictly at 2,097,152 bytes."""
    six_mib = 6 * 1024 * 1024

    def _raw_bomb_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_SixMiBByteStream(six_mib))

    async with httpx.AsyncClient(transport=httpx.MockTransport(_raw_bomb_handler)) as client:
        async with client.stream("GET", "https://bomb.example.com/") as resp:
            data, truncated = await read_capped_stream(resp, max_bytes=DEFAULT_MAX_RESPONSE_BYTES)

    assert len(data) == 2_097_152
    assert truncated is True

    # Gzip-compressed 4 MiB payload expands during streaming and MUST also cap at 2 MiB.
    compressed = gzip.compress(b"B" * (4 * 1024 * 1024))

    def _gzip_bomb_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            content=compressed,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_gzip_bomb_handler)) as client:
        async with client.stream("GET", "https://bomb.example.com/gz") as resp:
            gz_data, gz_truncated = await read_capped_stream(
                resp,
                max_bytes=DEFAULT_MAX_RESPONSE_BYTES,
            )

    assert len(gz_data) == 2_097_152
    assert gz_truncated is True


async def test_vector_04_api_security_plugin_survives_6mib_response_without_oom() -> None:
    """ApiSecurityPlugin completes gracefully when a malicious server streams 6 MiB bodies."""
    six_mib = 6 * 1024 * 1024

    def _bomb_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            stream=_SixMiBByteStream(six_mib),
        )

    probe_client = HttpxApiProbeClient(transport=httpx.MockTransport(_bomb_handler))
    plugin = ApiSecurityPlugin(client=probe_client)
    ctx = PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname="bomb.public-target.com",
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
    )

    result = await plugin.run(ctx)
    assert result.error is None
    assert result.findings == ()
