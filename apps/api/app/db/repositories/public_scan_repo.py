"""Repository for public 5-second passive security checker funnel records."""

import hashlib
from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.guardrails.redactor import redact_text
from app.models.public_instant_scan import PublicInstantScan


def hash_requester_ip(client_ip: str, salt: str) -> str:
    """Compute a salted SHA-256 hash of requester IP (raw IPs are never stored)."""
    material = f"{salt}:{client_ip.strip()}".encode()
    return hashlib.sha256(material).hexdigest()


def _redact_checks(checks_json: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sanitized: list[dict[str, Any]] = []
    for item in checks_json:
        sanitized.append(
            {
                key: redact_text(val) if isinstance(val, str) else val
                for key, val in item.items()
            }
        )
    return sanitized


async def save_public_instant_scan(
    session: AsyncSession,
    *,
    normalized_hostname: str,
    requester_ip_hash: str,
    score: int,
    grade: str,
    checks_json: list[dict[str, Any]],
    duration_ms: int,
    expires_at: datetime,
) -> PublicInstantScan:
    """Persist a public instant scan summary record with hashed requester IP."""
    record = PublicInstantScan(
        normalized_hostname=normalized_hostname,
        requester_ip_hash=requester_ip_hash,
        score=score,
        grade=grade,
        checks_json=_redact_checks(checks_json),
        duration_ms=duration_ms,
        expires_at=expires_at,
    )
    session.add(record)
    await session.flush()
    await session.refresh(record)
    return record
