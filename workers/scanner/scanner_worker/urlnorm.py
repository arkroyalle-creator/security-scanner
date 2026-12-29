"""Fingerprint-grade URL normalizer (§5.4) eliminating false weekly finding drift."""

from urllib.parse import parse_qsl, urlencode, urlsplit


def _encode_hostname(raw_host: str) -> str:
    stripped = raw_host.strip().rstrip(".")
    if ":" in stripped:
        # IPv6 literal
        return f"[{stripped.lower()}]"
    try:
        return stripped.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return stripped.lower()


def normalize_url(url: str) -> str:
    """Normalize HTTP(S) or bare target URLs deterministically for finding fingerprints."""
    stripped = url.strip()
    if not stripped:
        return ""

    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()

    if scheme in {"http", "https"} and parsed.hostname is not None:
        host = _encode_hostname(parsed.hostname)
        port_num = parsed.port
        if (scheme == "http" and port_num == 80) or (scheme == "https" and port_num == 443):
            port_part = ""
        elif port_num is not None:
            port_part = f":{port_num}"
        else:
            port_part = ""
        path = parsed.path.rstrip("/") or "/"
        query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
        query_part = f"?{query}" if query else ""
        return f"{scheme}://{host}{port_part}{path}{query_part}"

    if not scheme:
        bare = urlsplit(f"//{stripped}")
        if bare.hostname is not None:
            host = _encode_hostname(bare.hostname)
            port_part = f":{bare.port}" if bare.port is not None else ""
            path = bare.path.rstrip("/") or "/"
            query = urlencode(sorted(parse_qsl(bare.query, keep_blank_values=True)))
            query_part = f"?{query}" if query else ""
            return f"{host}{port_part}{path}{query_part}"

    # Non-HTTP pseudo-targets such as dns:TXT:example.com
    return stripped.lower()
