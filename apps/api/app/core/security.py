"""Shared cryptographic helpers for scoped API keys (zero service-layer coupling)."""

import hashlib


def hash_api_key(plaintext: str, *, salt: str) -> str:
    """Compute salted SHA-256 hex digest for API key storage and verification."""
    return hashlib.sha256(f"{salt}:{plaintext}".encode()).hexdigest()
