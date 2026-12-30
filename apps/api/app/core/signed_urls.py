"""Stateless 15-minute HMAC-SHA256 signed PDF report download tokens (§9 / INV-11)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from app.core.config import Settings

_TOKEN_VERSION = 1
_SIGNING_DOMAIN_CONTEXT = b"secscan:report-signed-url:v1"
MIN_SIGNED_LINK_TTL_SECONDS = 60
MAX_SIGNED_LINK_TTL_SECONDS = 3600
DEFAULT_SIGNED_LINK_TTL_SECONDS = 900


class InvalidSignedTokenError(Exception):
    """Raised when a signed report download token is malformed, tampered, or expired (HTTP 401)."""


@dataclass(frozen=True)
class SignedReportTokenClaims:
    """Verified claims extracted from a valid HMAC-SHA256 signed report download token."""

    version: int
    org_id: UUID
    scan_id: UUID
    exp: int
    jti: str


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    if not encoded:
        raise InvalidSignedTokenError("Signed report token segment is empty.")
    padding = "=" * ((4 - len(encoded) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(encoded + padding)
    except (ValueError, binascii.Error) as exc:
        raise InvalidSignedTokenError("Signed report token contains invalid base64url.") from exc


def get_signing_secret(settings: Settings) -> str:
    """Resolve the master secret used for signed URL subkey derivation."""
    if settings.report_signing_secret:
        return settings.report_signing_secret
    return settings.channel_encryption_key


def derive_report_signing_key(master_secret: str) -> bytes:
    """Derive a dedicated HMAC-SHA256 subkey with strict domain separation."""
    if not master_secret:
        raise ValueError("Report signing master secret must not be empty.")
    return hmac.new(
        master_secret.encode("utf-8"),
        _SIGNING_DOMAIN_CONTEXT,
        hashlib.sha256,
    ).digest()


def mint_report_download_token(
    org_id: UUID,
    scan_id: UUID,
    ttl_seconds: int = DEFAULT_SIGNED_LINK_TTL_SECONDS,
    *,
    secret: str,
    now: datetime | None = None,
) -> tuple[str, datetime, str]:
    """Mint a stateless HMAC-SHA256 signed download token returning (token, expires_at, jti)."""
    if ttl_seconds < MIN_SIGNED_LINK_TTL_SECONDS or ttl_seconds > MAX_SIGNED_LINK_TTL_SECONDS:
        raise ValueError(
            f"ttl_seconds must be between {MIN_SIGNED_LINK_TTL_SECONDS} "
            f"and {MAX_SIGNED_LINK_TTL_SECONDS}."
        )

    now_utc = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    expires_at = now_utc + timedelta(seconds=ttl_seconds)
    jti = secrets.token_hex(8)

    payload_obj = {
        "v": _TOKEN_VERSION,
        "org_id": str(org_id),
        "scan_id": str(scan_id),
        "exp": int(expires_at.timestamp()),
        "jti": jti,
    }
    payload_bytes = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)

    subkey = derive_report_signing_key(secret)
    sig_bytes = hmac.new(subkey, payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig_bytes)

    return (f"{payload_b64}.{sig_b64}", expires_at, jti)


def verify_report_download_token(
    token: str,
    *,
    secret: str,
    now: datetime | None = None,
) -> SignedReportTokenClaims:
    """Verify HMAC signature (constant-time), schema, and expiry; raise InvalidSignedTokenError."""
    if not token or not isinstance(token, str):
        raise InvalidSignedTokenError("Missing signed report token.")

    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise InvalidSignedTokenError("Malformed signed report token format.")

    payload_b64, presented_sig_b64 = parts
    subkey = derive_report_signing_key(secret)
    expected_sig_bytes = hmac.new(subkey, payload_b64.encode("ascii"), hashlib.sha256).digest()
    expected_sig_b64 = _b64url_encode(expected_sig_bytes)

    if not hmac.compare_digest(expected_sig_b64, presented_sig_b64):
        raise InvalidSignedTokenError("Invalid signed report token signature.")

    payload_raw = _b64url_decode(payload_b64)
    try:
        parsed = json.loads(payload_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidSignedTokenError("Signed report token payload is not valid JSON.") from exc

    if not isinstance(parsed, dict):
        raise InvalidSignedTokenError("Signed report token payload must be a JSON object.")

    version = parsed.get("v")
    if isinstance(version, bool) or version != _TOKEN_VERSION:
        raise InvalidSignedTokenError("Unsupported signed report token version.")

    raw_exp = parsed.get("exp")
    if isinstance(raw_exp, bool) or not isinstance(raw_exp, int):
        raise InvalidSignedTokenError("Signed report token is missing a valid integer exp claim.")

    now_utc = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    if raw_exp <= int(now_utc.timestamp()):
        raise InvalidSignedTokenError("Signed report download link has expired.")

    raw_jti = parsed.get("jti")
    if not isinstance(raw_jti, str) or not raw_jti.strip():
        raise InvalidSignedTokenError("Signed report token is missing a valid jti claim.")

    try:
        org_id = UUID(str(parsed.get("org_id", "")))
        scan_id = UUID(str(parsed.get("scan_id", "")))
    except ValueError as exc:
        raise InvalidSignedTokenError("Signed report token contains invalid UUID claims.") from exc

    return SignedReportTokenClaims(
        version=_TOKEN_VERSION,
        org_id=org_id,
        scan_id=scan_id,
        exp=raw_exp,
        jti=raw_jti.strip(),
    )
