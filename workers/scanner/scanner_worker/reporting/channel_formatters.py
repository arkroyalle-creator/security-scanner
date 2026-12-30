"""Pure typed alert formatters for Slack Block Kit, Discord Embeds, Telegram HTML, and Webhooks."""

from __future__ import annotations

import html
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

DISCORD_COLOR_RED = 0xDC2626
DISCORD_COLOR_AMBER = 0xD97706
DISCORD_COLOR_GREEN = 0x16A34A

_MAX_TOP_FINDINGS = 5


@dataclass(frozen=True)
class AlertFindingSummary:
    """Concise finding line item rendered in alert digests (no raw secrets)."""

    title: str
    severity: str
    affected_url: str
    cwe_id: str | None = None


@dataclass(frozen=True)
class AlertEvent:
    """Canonical scan-completed alert payload shared across all notification channels."""

    organization_id: UUID
    domain_hostname: str
    scan_job_id: UUID
    security_score: int
    score_delta: int | None
    new_findings_count: int
    severity_counts: dict[str, int]
    top_findings: tuple[AlertFindingSummary, ...] = field(default_factory=tuple)
    report_language: str = "en"
    reopened_findings_count: int = 0
    resolved_findings_count: int = 0
    brand_display_name: str | None = None
    brand_primary_color: str | None = None
    dashboard_url: str | None = None


def _escape_slack(text: str) -> str:
    """Escape Slack mrkdwn control characters (&, <, >)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _format_delta(delta: int | None) -> str:
    if delta is None:
        return "Baseline"
    if delta > 0:
        return f"+{delta}"
    return str(delta)


def _sev_count(counts: dict[str, int], key: str) -> int:
    return max(0, int(counts.get(key, 0)))


def format_slack_payload(event: AlertEvent) -> dict[str, Any]:
    """Build a valid Slack Block Kit alert payload with escaped dynamic content."""
    crit = _sev_count(event.severity_counts, "critical")
    high = _sev_count(event.severity_counts, "high")
    med = _sev_count(event.severity_counts, "medium")
    delta_str = _format_delta(event.score_delta)
    safe_domain = _escape_slack(event.domain_hostname)

    fallback_text = (
        f"[SecScan AI] {event.domain_hostname} — Score {event.security_score}/100 "
        f"({delta_str}) | Critical: {crit}, High: {high}, Medium: {med}, "
        f"New: {event.new_findings_count}"
    )

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"SecScan AI Alert — {event.domain_hostname}"[:150],
            },
        },
        {
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": f"*Security Score*\n{event.security_score}/100",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Score Delta*\n{delta_str}",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*New Findings*\n{event.new_findings_count}",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Critical / High*\n{crit} Critical / {high} High",
                },
            ],
        },
    ]

    top_items = event.top_findings[:_MAX_TOP_FINDINGS]
    if top_items:
        lines = [
            f"• *[{_escape_slack(item.severity.upper())}]* "
            f"{_escape_slack(item.title)} (`{_escape_slack(item.affected_url)}`)"
            for item in top_items
        ]
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Top Findings*\n" + "\n".join(lines),
                },
            }
        )

    blocks.append(
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"Domain: `{safe_domain}` | Scan ID: `{event.scan_job_id}`",
                }
            ],
        }
    )

    return {
        "text": fallback_text,
        "blocks": blocks,
    }


def format_discord_payload(event: AlertEvent) -> dict[str, Any]:
    """Build a valid Discord Webhook rich embed payload colored by highest severity."""
    crit = _sev_count(event.severity_counts, "critical")
    high = _sev_count(event.severity_counts, "high")
    med = _sev_count(event.severity_counts, "medium")
    delta_str = _format_delta(event.score_delta)

    if crit > 0 or high > 0:
        color = DISCORD_COLOR_RED
    elif med > 0:
        color = DISCORD_COLOR_AMBER
    else:
        color = DISCORD_COLOR_GREEN

    top_items = event.top_findings[:_MAX_TOP_FINDINGS]
    if top_items:
        finding_lines = [
            f"- **[{item.severity.upper()}]** {item.title} (`{item.affected_url}`)"
            for item in top_items
        ]
        description = (
            f"External security scan completed for **{event.domain_hostname}**.\n\n"
            "**Top Findings**\n" + "\n".join(finding_lines)
        )
    else:
        description = f"External security scan completed for **{event.domain_hostname}**."

    embed: dict[str, Any] = {
        "title": f"SecScan AI Alert — {event.domain_hostname}"[:256],
        "description": description[:4096],
        "color": color,
        "fields": [
            {"name": "Score", "value": f"{event.security_score}/100", "inline": True},
            {"name": "Delta", "value": delta_str, "inline": True},
            {"name": "New Findings", "value": str(event.new_findings_count), "inline": True},
            {"name": "Critical", "value": str(crit), "inline": True},
            {"name": "High", "value": str(high), "inline": True},
            {"name": "Medium", "value": str(med), "inline": True},
        ],
        "footer": {"text": "SecScan AI — Authorized External Security Hygiene"},
        "timestamp": datetime.now(UTC).isoformat(),
    }

    return {"embeds": [embed]}


def format_telegram_payload(event: AlertEvent, chat_id: str) -> dict[str, Any]:
    """Build a Telegram Bot API sendMessage payload with strict HTML escaping."""
    crit = _sev_count(event.severity_counts, "critical")
    high = _sev_count(event.severity_counts, "high")
    med = _sev_count(event.severity_counts, "medium")
    low = _sev_count(event.severity_counts, "low")
    info = _sev_count(event.severity_counts, "info")

    safe_host = html.escape(event.domain_hostname, quote=True)
    safe_delta = html.escape(_format_delta(event.score_delta), quote=True)
    safe_scan_id = html.escape(str(event.scan_job_id), quote=True)

    lines = [
        f"<b>SecScan AI Alert — {safe_host}</b>",
        f"Score: <b>{event.security_score}/100</b> (Delta: <code>{safe_delta}</code>)",
        f"New Findings: <b>{event.new_findings_count}</b>",
        f"Breakdown: C:{crit} | H:{high} | M:{med} | L:{low} | I:{info}",
    ]

    top_items = event.top_findings[:_MAX_TOP_FINDINGS]
    if top_items:
        lines.append("")
        lines.append("<b>Top Findings:</b>")
        for item in top_items:
            safe_sev = html.escape(item.severity.upper(), quote=True)
            safe_title = html.escape(item.title, quote=True)
            safe_url = html.escape(item.affected_url, quote=True)
            lines.append(f"• <b>[{safe_sev}]</b> {safe_title} (<code>{safe_url}</code>)")

    lines.append("")
    lines.append(f"Scan ID: <code>{safe_scan_id}</code>")

    return {
        "chat_id": chat_id,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
        "text": "\n".join(lines)[:4096],
    }


def format_generic_webhook_payload(event: AlertEvent) -> dict[str, Any]:
    """Build backward-compatible structured JSON payload for HMAC-signed generic webhooks."""
    return {
        "event": "scan.completed",
        "organization_id": str(event.organization_id),
        "scan_job_id": str(event.scan_job_id),
        "domain": event.domain_hostname,
        "score": event.security_score,
        "score_delta": event.score_delta,
        "new_findings_count": event.new_findings_count,
        "findings_summary": dict(event.severity_counts),
        "top_findings": [
            {
                "title": item.title,
                "severity": item.severity,
                "affected_url": item.affected_url,
            }
            for item in event.top_findings[:_MAX_TOP_FINDINGS]
        ],
        "report_language": event.report_language,
        "timestamp": datetime.now(UTC).isoformat(),
    }
