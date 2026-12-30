"""Streaming HTTP response body cap preventing OOM from untrusted targets (INV-10)."""

import httpx

DEFAULT_MAX_RESPONSE_BYTES = 2_097_152  # 2 MiB
_STREAM_CHUNK_BYTES = 16_384


async def read_capped_stream(
    response: httpx.Response,
    *,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[bytes, bool]:
    """Stream response chunks up to max_bytes without ever calling response.aread().

    Returns (data, truncated) where truncated is True if the response stream
    contained more bytes than max_bytes.
    """
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative.")

    buf = bytearray()
    truncated = False
    chunk_size = (
        _STREAM_CHUNK_BYTES
        if max_bytes > _STREAM_CHUNK_BYTES
        else max(1, min(1024, max_bytes))
    )

    async for chunk in response.aiter_bytes(chunk_size=chunk_size):
        if not chunk:
            continue
        remaining = max_bytes - len(buf)
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            buf.extend(chunk[:remaining])
            truncated = True
            break
        buf.extend(chunk)

    return (bytes(buf), truncated)
