"""AES-256-GCM envelope encryption for notification channel secrets (INV-08)."""

import base64
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ENVELOPE_VERSION = 0x01
_NONCE_BYTES = 12
_TAG_BYTES = 16
_KEY_BYTES = 32


class EnvelopeCryptoError(ValueError):
    """Raised when encryption key or ciphertext envelope is malformed or tampered."""


def decode_aes256_key(key_b64: str) -> bytes:
    """Decode and strictly validate a base64url-encoded 32-byte AES-256 key."""
    stripped = key_b64.strip()
    if not stripped:
        raise EnvelopeCryptoError("Encryption key must not be empty.")
    try:
        # Accept standard or urlsafe base64 with or without trailing padding.
        padded = stripped + "=" * (-len(stripped) % 4)
        key_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise EnvelopeCryptoError("Encryption key is not valid base64url.") from exc

    if len(key_bytes) != _KEY_BYTES:
        raise EnvelopeCryptoError(
            f"AES-256 key must decode to exactly {_KEY_BYTES} bytes, got {len(key_bytes)}.",
        )
    return key_bytes


def encrypt_config(payload: dict[str, Any], key_b64: str) -> bytes:
    """Encrypt a JSON-serializable dict with AES-256-GCM (v1 + 12B nonce + ciphertext+tag)."""
    key = decode_aes256_key(key_b64)
    nonce = os.urandom(_NONCE_BYTES)
    plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return bytes([_ENVELOPE_VERSION]) + nonce + ciphertext


def decrypt_config(blob: bytes, key_b64: str) -> dict[str, Any]:
    """Decrypt an AES-256-GCM envelope blob back into a config dictionary."""
    key = decode_aes256_key(key_b64)
    min_len = 1 + _NONCE_BYTES + _TAG_BYTES
    if len(blob) < min_len:
        raise EnvelopeCryptoError("Encrypted config envelope is truncated.")
    if blob[0] != _ENVELOPE_VERSION:
        raise EnvelopeCryptoError(f"Unsupported envelope version: {blob[0]}")

    nonce = blob[1 : 1 + _NONCE_BYTES]
    ciphertext = blob[1 + _NONCE_BYTES :]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise

    try:
        parsed: Any = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnvelopeCryptoError("Decrypted config payload is not valid JSON.") from exc

    if not isinstance(parsed, dict):
        raise EnvelopeCryptoError("Decrypted config payload must be a JSON object.")
    return parsed
