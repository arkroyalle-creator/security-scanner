"""HMAC-signed SSRF-checked webhook, Slack, Discord, Telegram, and Resend email dispatcher."""

import hashlib
import hmac
import ipaddress
import json
import re
import time
import uuid
from collections.abc import Sequence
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
from scanner_worker.reporting.channel_formatters import (
    AlertEvent,
    AlertFindingSummary,
    format_discord_payload,
    format_generic_webhook_payload,
    format_slack_payload,
    format_telegram_payload,
)
from scanner_worker.reporting.crypto import decrypt_config
from scanner_worker.reporting.email_templates import (
    EmailDigestFinding,
    EmailLanguage,
    ScanEmailDigestInput,
    render_scan_digest_email,
)

logger = get_logger(__name__)

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_RESEND_EMAILS_URL = "https://api.resend.com/emails"
_TELEGRAM_API_BASE = "https://api.telegram.org"
_BOT_TOKEN_PATH_RE = re.compile(r"/bot[^/\s\"']+/")
_QUERY_STRING_RE = re.compile(r"\?[^\s\"']+")


def sanitize_delivery_error(detail: str) -> str:
    """Scrub Telegram bot tokens, query strings, and secret patterns before DB persistence."""
    cleaned = _BOT_TOKEN_PATH_RE.sub("/bot[REDACTED]/", detail)
    cleaned = _QUERY_STRING_RE.sub("?[REDACTED]", cleaned)
    return redact_text(cleaned, max_length=500)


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
        dashboard_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        host_resolver: HostResolverProtocol | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._encryption_key = channel_encryption_key
        self._env = env
        self._resend_api_key = resend_api_key
        self._resend_from_email = resend_from_email
        self._dashboard_url = dashboard_url
        self._http_client = http_client
        self._host_resolver = host_resolver
        self._timeout_seconds = timeout_seconds

    async def _post_json(
        self,
        url: str,
        *,
        content: bytes,
        headers: dict[str, str],
        pinned_ip: str | None = None,
    ) -> httpx.Response:
        parsed = urlsplit(url)
        raw_host = parsed.hostname or ""
        ascii_sni = raw_host.encode("idna").decode("ascii") if raw_host else ""
        is_https = parsed.scheme.lower() == "https"
        extensions: dict[str, object] = (
            {"sni_hostname": ascii_sni} if (is_https and ascii_sni) else {}
        )

        if self._http_client is not None:
            return await self._http_client.post(
                url,
                content=content,
                headers=headers,
                extensions=extensions,
                timeout=self._timeout_seconds,
            )

        target_url = url
        req_headers = dict(headers)
        if pinned_ip:
            ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
            port_suffix = f":{parsed.port}" if parsed.port is not None else ""
            path = parsed.path or "/"
            query_suffix = f"?{parsed.query}" if parsed.query else ""
            target_url = f"{parsed.scheme.lower()}://{ip_host}{port_suffix}{path}{query_suffix}"
            req_headers["Host"] = f"{raw_host}{port_suffix}"

        async with httpx.AsyncClient(follow_redirects=False, timeout=self._timeout_seconds) as cli:
            return await cli.post(
                target_url,
                content=content,
                headers=req_headers,
                extensions=extensions,
            )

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
                error_detail=sanitize_delivery_error(error_detail) if error_detail else None,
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
        alert_event: AlertEvent,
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
            validated_url, ips = await validate_webhook_destination_url(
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
            wire_body: dict[str, Any] = format_slack_payload(alert_event)
        elif channel_type == "discord":
            wire_body = format_discord_payload(alert_event)
        else:
            wire_body = format_generic_webhook_payload(alert_event)

        body_bytes = json.dumps(wire_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        timestamp = str(int(time.time()))
        signing_secret = str(config.get("secret") or "")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "SecScan-Notifier/1.0",
            "X-SecScan-Timestamp": timestamp,
        }
        if signing_secret:
            sig = compute_hmac_signature(signing_secret, timestamp, body_bytes)
            headers["X-SecScan-Signature"] = sig
            headers["X-SecScan-Signature-256"] = sig

        try:
            resp = await self._post_json(
                validated_url,
                content=body_bytes,
                headers=headers,
                pinned_ip=ips[0] if ips else None,
            )
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail=f"Transport error ({type(exc).__name__}): {exc}",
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

    async def _dispatch_telegram_channel(
        self,
        session: AsyncSession,
        *,
        organization_id: UUID,
        channel_id: UUID,
        scan_job_id: UUID,
        config: dict[str, Any],
        alert_event: AlertEvent,
    ) -> str:
        bot_token = str(config.get("bot_token") or "").strip()
        chat_id = str(config.get("chat_id") or "").strip()
        custom_url = str(config.get("url") or "").strip()
        if not chat_id or (not bot_token and not custom_url):
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail="Missing Telegram bot_token or chat_id in channel configuration.",
            )
            return "failed"

        raw_url = custom_url if custom_url else f"{_TELEGRAM_API_BASE}/bot{bot_token}/sendMessage"
        try:
            validated_url, ips = await validate_webhook_destination_url(
                raw_url,
                env=self._env,
                host_resolver=self._host_resolver,
            )
        except SSRFBlockedError as exc:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail=f"SSRF blocked: {exc}",
            )
            return "failed"

        wire_body = format_telegram_payload(alert_event, chat_id)
        body_bytes = json.dumps(wire_body, separators=(",", ":"), sort_keys=True).encode("utf-8")

        try:
            resp = await self._post_json(
                validated_url,
                content=body_bytes,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "SecScan-Notifier/1.0",
                },
                pinned_ip=ips[0] if ips else None,
            )
        except (httpx.HTTPError, OSError, TimeoutError) as exc:
            await self._record_delivery(
                session,
                organization_id=organization_id,
                channel_id=channel_id,
                scan_job_id=scan_job_id,
                status="failed",
                error_detail=f"Telegram transport error ({type(exc).__name__}): {exc}",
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
            error_detail=(
                f"Telegram API returned HTTP {resp.status_code} "
                f"({urlsplit(validated_url).path})"
            ),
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
        alert_event: AlertEvent,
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

        lang: EmailLanguage = (
            "ckb"
            if alert_event.report_language == "ckb"
            else "ar"
            if alert_event.report_language == "ar"
            else "en"
        )
        total_open = int(
            alert_event.severity_counts.get(
                "total",
                sum(
                    int(alert_event.severity_counts.get(k, 0))
                    for k in ("critical", "high", "medium", "low", "info")
                ),
            )
        )
        digest = render_scan_digest_email(
            ScanEmailDigestInput(
                domain_hostname=alert_event.domain_hostname,
                scan_job_id=str(alert_event.scan_job_id),
                security_score=alert_event.security_score,
                score_delta=alert_event.score_delta,
                new_count=alert_event.new_findings_count,
                reopened_count=alert_event.reopened_findings_count,
                resolved_count=alert_event.resolved_findings_count,
                total_open=total_open,
                top_findings=tuple(
                    EmailDigestFinding(
                        title=item.title,
                        severity=item.severity,
                        cwe_id=item.cwe_id,
                        target_url=item.affected_url,
                    )
                    for item in alert_event.top_findings[:5]
                ),
                report_language=lang,
                brand_display_name=alert_event.brand_display_name,
                brand_primary_color=alert_event.brand_primary_color,
                dashboard_url=alert_event.dashboard_url or self._dashboard_url,
            )
        )

        email_body = json.dumps(
            {
                "from": self._resend_from_email,
                "to": [recipient],
                "subject": digest.subject,
                "html": digest.html,
                "text": digest.text,
            }
        ).encode("utf-8")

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
        score_delta: int | None = None,
        new_findings_count: int = 0,
        reopened_findings_count: int = 0,
        resolved_findings_count: int = 0,
        top_findings: Sequence[AlertFindingSummary] = (),
        report_language: str = "en",
        brand_display_name: str | None = None,
        brand_primary_color: str | None = None,
        dashboard_url: str | None = None,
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

        alert_event = AlertEvent(
            organization_id=organization_id,
            domain_hostname=domain_hostname,
            scan_job_id=scan_job_id,
            security_score=score,
            score_delta=score_delta,
            new_findings_count=new_findings_count,
            reopened_findings_count=reopened_findings_count,
            resolved_findings_count=resolved_findings_count,
            severity_counts=dict(findings_summary),
            top_findings=tuple(top_findings[:5]),
            report_language=report_language,
            brand_display_name=brand_display_name,
            brand_primary_color=brand_primary_color,
            dashboard_url=dashboard_url or self._dashboard_url,
        )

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
                    alert_event=alert_event,
                )
            elif channel_type == "telegram":
                outcome = await self._dispatch_telegram_channel(
                    session,
                    organization_id=organization_id,
                    channel_id=channel_id,
                    scan_job_id=scan_job_id,
                    config=config,
                    alert_event=alert_event,
                )
            elif channel_type == "email":
                outcome = await self._dispatch_email_channel(
                    session,
                    organization_id=organization_id,
                    channel_id=channel_id,
                    scan_job_id=scan_job_id,
                    config=config,
                    alert_event=alert_event,
                )
            else:
                outcome = "skipped"
            stats[outcome] = stats.get(outcome, 0) + 1

        return stats
