"""HMAC-signed SSRF-checked webhook and Resend email notification dispatcher."""

import hashlib
import hmac
import ipaddress
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from scanner_worker.guardrails import (
    HostResolverProtocol,
    InvalidHostnameError,
    SSRFBlockedError,
    normalize_and_validate_hostname,
    redact_text,
    resolve_and_validate_host,
    validate_ip,
)
from scanner_worker.logging import get_logger
from scanner_worker.reporting.crypto import decrypt_config

logger = get_logger(__name__)

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_RESEND_EMAILS_URL = "https://api.resend.com/emails"


def compute_hmac_signature(secret: str, timestamp: str, body_bytes: bytes) -> str:
    """Compute 'sha256=<hex>' HMAC-SHA256 signature over '<timestamp>.<body>'."""
    signed_payload = f"{timestamp}.".encode() + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _highest_severity_rank(summary: dict[str, int]) -> int:
    for sev in ("critical", "high", "medium", "low", "info"):
        if int(summary.get(sev, 0)) > 0:
            return _SEVERITY_RANK[sev]
    return -1


async def validate_webhook_destination_url(
    raw_url: str,
    *,
    env: str,
    host_resolver: HostResolverProtocol | None = None,
) -> tuple[str, list[str]]:
    """Validate webhook URL scheme and enforce SSRF protection before dispatch."""
    parsed = urlsplit(raw_url.strip())
    allowed_schemes = {"https", "http"} if env == "development" else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise SSRFBlockedError(f"Unsupported webhook URL scheme: {parsed.scheme!r}")

    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFBlockedError("Webhook URL is missing a hostname.")

    # Check raw IP literal first so private/IMDS/loopback IPs fail closed as SSRFBlockedError.
    try:
        ipaddress.ip_address(raw_host)
    except ValueError:
        pass
    else:
        validated_ip = validate_ip(raw_host)
        return (raw_url.strip(), [validated_ip])

    try:
        normalized_host = normalize_and_validate_hostname(raw_host)
    except InvalidHostnameError as exc:
        raise SSRFBlockedError(f"Webhook host rejected: {exc}") from exc

    resolved_ips = await resolve_and_validate_host(normalized_host, resolver=host_resolver)
    return (raw_url.strip(), resolved_ips)


class NotificationDispatcher:
    """Dispatches scan completion alerts to tenant channels with SSRF + HMAC defenses."""

    def __init__(
        self,
        *,
        channel_encryption_key: str,
        env: str = "production",
        resend_api_key: str | None = None,
        resend_from_email: str = "alerts@secscan.io",
        http_client: httpx.AsyncClient | None = None,
        host_resolver: HostResolverProtocol | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._encryption_key = channel_encryption_key
        self._env = env
        self._resend_api_key = resend_api_key
        self._resend_from_email = resend_from_email
        self._http_client = http_client
        self._host_resolver = host_resolver
        self._timeout_seconds = timeout_seconds

    async def _post_json(
        self,
        url: str,
        *,
        content: bytes,
        headers: dict[str, str],
    ) -> httpx.Response:
        if self._http_client is not None:
            return await self._http_client.post(
                url,
                content=content,
                headers=headers,
                timeout=self._timeout_seconds,
            )
        async with httpx.AsyncClient(follow_redirects=False, timeout=self._timeout_seconds) as cli:
            return await cli.post(url, content=content, headers=headers)

    async def _record_delivery(
        self,
        session: AsyncSession,
        *,
        organization_id: UUID,
        channel_id: UUID,
        scan_job_id: UUID,
        status: str,
        http_status: int | None = None,
        error_detail: str | None = None,
    ) -> None:
        from scanner_worker.db import webhook_deliveries_table

        await session.execute(
            webhook_deliveries_table.insert().values(
                id=uuid.uuid4(),
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                attempt_number=1,
                http_status=http_status,
                status=status,
                error_detail=redact_text(error_detail, max_length=500) if error_detail else None,
                created_at=datetime.now(UTC),
            )
        )
        await session.flush()

    async def _dispatch_webhook_channel(
        self,
        session: AsyncSession,
        *,
        organization_id: UUID,
        channel_id: UUID,
        scan_job_id: UUID,
        channel_type: str,
        config: dict[str, Any],
        event_payload: dict[str, Any],
    ) -> str:
        raw_url = str(config.get("url") or "").strip()
        if not raw_url:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail="Missing webhook URL in channel configuration.",
            )
            return "failed"

        try:
            validated_url, _ips = await validate_webhook_destination_url(
                raw_url,
                env=self._env,
                host_resolver=self._host_resolver,
            )
        except SSRFBlockedError as exc:
            logger.warning(
                "notification_webhook_ssrf_blocked",
                channel_id=str(channel_id),
                error=str(exc),
            )
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail=f"SSRF blocked: {exc}",
            )
            return "failed"

        if channel_type == "slack":
            wire_body: dict[str, Any] = {
                "text": (
                    f"[SecScan] Scan completed for {event_payload['domain']} "
                    f"(Score: {event_payload['score']}/100, "
                    f"Findings: {event_payload['findings_summary'].get('total', 0)})"
                ),
                "secscan_event": event_payload,
            }
        elif channel_type == "discord":
            wire_body = {
                "content": (
                    f"**SecScan** completed scan for `{event_payload['domain']}` "
                    f"— Score: **{event_payload['score']}/100**"
                ),
            }
        else:
            wire_body = event_payload

        body_bytes = json.dumps(wire_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        timestamp = str(int(time.time()))
        signing_secret = str(config.get("secret") or "")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "SecScan-Notifier/1.0",
            "X-SecScan-Timestamp": timestamp,
        }
        if signing_secret:
            headers["X-SecScan-Signature"] = compute_hmac_signature(
                signing_secret,
                timestamp,
                body_bytes,
            )

        try:
            resp = await self._post_json(validated_url, content=body_bytes, headers=headers)
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail=f"Transport error: {type(exc).__name__}",
            )
            return "failed"

        if 200 <= resp.status_code < 300:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="delivered",
                http_status=resp.status_code,
            )
            return "delivered"

        await self._record_delivery(
            session,
            organization_id=organization_id,
            channel_id=channel_id,
            scan_job_id=scan_job_id,
            status="failed",
            http_status=resp.status_code,
            error_detail=f"Endpoint returned HTTP {resp.status_code}",
        )
        return "failed"

    async def _dispatch_email_channel(
        self,
        session: AsyncSession,
        *,
        organization_id: UUID,
        channel_id: UUID,
        scan_job_id: UUID,
        config: dict[str, Any],
        event_payload: dict[str, Any],
    ) -> str:
        if not self._resend_api_key:
            logger.info("notification_email_skipped_no_api_key", channel_id=str(channel_id))
            return "skipped"

        recipient = str(config.get("email") or "").strip()
        if not recipient or "@" not in recipient:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail="Invalid recipient email address.",
            )
            return "failed"

        email_body = json.dumps({
            "from": self._resend_from_email,
            "to": [recipient],
            "subject": (
                f"SecScan Report: {event_payload['domain']} "
                f"(Score {event_payload['score']}/100)"
            ),
            "text": (
                f"Security scan {event_payload['scan_job_id']} completed for "
                f"{event_payload['domain']} with score {event_payload['score']}/100."
            ),
        }).encode("utf-8")

        try:
            resp = await self._post_json(
                _RESEND_EMAILS_URL,
                content=email_body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self._resend_api_key}",
                },
            )
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail=f"Resend transport error: {type(exc).__name__}",
            )
            return "failed"

        if 200 <= resp.status_code < 300:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="delivered",
                http_status=resp.status_code,
            )
            return "delivered"

        await self._record_delivery(
            session,
            organization_id=organization_id,
            channel_id=channel_id,
            scan_job_id=scan_job_id,
            status="failed",
            http_status=resp.status_code,
            error_detail=f"Resend returned HTTP {resp.status_code}",
        )
        return "failed"

    async def dispatch_scan_completed(
        self,
        session: AsyncSession,
        *,
        organization_id: UUID,
        scan_job_id: UUID,
        domain_hostname: str,
        score: int,
        findings_summary: dict[str, int],
    ) -> dict[str, int]:
        """Dispatch alerts to all matching enabled channels (errors never fail the scan)."""
        from scanner_worker.db import notification_channels_table

        highest_rank = _highest_severity_rank(findings_summary)
        rows = (
            await session.execute(
                select(
                    notification_channels_table.c.id,
                    notification_channels_table.c.channel_type,
                    notification_channels_table.c.encrypted_config,
                    notification_channels_table.c.min_severity,
                ).where(
                    notification_channels_table.c.organization_id == organization_id,
                    notification_channels_table.c.is_enabled.is_(True),
                )
            )
        ).all()

        event_payload: dict[str, Any] = {
            "event": "scan.completed",
            "organization_id": str(organization_id),
            "scan_job_id": str(scan_job_id),
            "domain": domain_hostname,
            "score": score,
            "findings_summary": findings_summary,
            "timestamp": datetime.now(UTC).isoformat(),
        }

        stats = {"delivered": 0, "failed": 0, "skipped": 0}
        for row in rows:
            min_rank = _SEVERITY_RANK.get(str(row.min_severity), 3)
            if highest_rank < min_rank:
                stats["skipped"] += 1
                continue

            channel_id: UUID = row.id
            channel_type = str(row.channel_type)
            try:
                config = decrypt_config(bytes(row.encrypted_config), self._encryption_key)
            except Exception as exc:
                logger.warning(
                    "notification_channel_decrypt_failed",
                    channel_id=str(channel_id),
                    error_type=type(exc).__name__,
                )
                await self._record_delivery(
                    session,
                    organization_id=organization_id,
                    channel_id=channel_id,
                    scan_job_id=scan_job_id,
                    status="failed",
                    error_detail="Channel configuration decryption failed.",
                )
                stats["failed"] += 1
                continue

            if channel_type in {"webhook", "slack", "discord"}:
                outcome = await self._dispatch_webhook_channel(
                    session,
                    organization_id=organization_id,
                    channel_id=channel_id,
                    scan_job_id=scan_job_id,
                    channel_type=channel_type,
                    config=config,
                    event_payload=event_payload,
                )
            elif channel_type == "email":
                outcome = await self._dispatch_email_channel(
                    session,
                    organization_id=organization_id,
                    channel_id=channel_id,
                    scan_job_id=scan_job_id,
                    config=config,
                    event_payload=event_payload,
                )
            else:
                outcome = "skipped"
            stats[outcome] = stats.get(outcome, 0) + 1

        return stats
