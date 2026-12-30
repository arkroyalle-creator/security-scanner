"""Tenant-scoped notification channels service with SSRF defense and AES-256-GCM crypto."""

import ipaddress
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.config import Settings, get_app_settings
from app.core.crypto import decrypt_config, encrypt_config
from app.core.guardrails.domain_validator import (
    InvalidHostnameError,
    normalize_and_validate_hostname,
)
from app.core.guardrails.redactor import redact_text
from app.core.guardrails.ssrf import (
    HostAddressResolverProtocol,
    SSRFBlockedError,
    resolve_and_validate_host,
    validate_ip,
)
from app.db.repositories import audit_repo, notification_repo
from app.db.session import get_db
from app.models.notification_channel import NotificationChannel
from app.models.webhook_delivery import WebhookDelivery
from app.services.domain_service import get_host_resolver
from app.services.exceptions import (
    InvalidNotificationConfigError,
    NotificationChannelNotFoundError,
)


@dataclass(frozen=True)
class MaskedChannelView:
    """Safe API view of a notification channel with all secrets and credentials redacted."""

    channel: NotificationChannel
    target_hint: str
    has_signing_secret: bool


def mask_channel_config(channel_type: str, config: dict[str, Any]) -> tuple[str, bool]:
    """Produce a safe target_hint and secret indicator without ever leaking raw secrets."""
    if channel_type in {"webhook", "slack", "discord"}:
        raw_url = str(config.get("url") or "").strip()
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or "unknown").lower()
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        scheme = (parsed.scheme or "https").lower()
        path_suffix = "/..." if parsed.path and parsed.path != "/" else ""
        hint = f"{scheme}://{host}{port_part}{path_suffix}"
        has_secret = bool(str(config.get("secret") or "").strip())
        return (hint, has_secret)

    if channel_type == "email":
        raw_email = str(config.get("email") or "").strip()
        if "@" in raw_email:
            local, domain = raw_email.split("@", 1)
            prefix = local[0] if local else "*"
            return (f"{prefix}***@{domain.lower()}", False)
        return ("***", False)

    if channel_type == "telegram":
        chat_id = str(config.get("chat_id") or "").strip()
        suffix = chat_id[-4:] if len(chat_id) >= 4 else "***"
        has_token = bool(str(config.get("bot_token") or "").strip())
        return (f"telegram:***{suffix}", has_token)

    return ("configured", False)


class NotificationService:
    """Manages encrypted notification channels with registration-time SSRF validation."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        host_resolver: HostAddressResolverProtocol,
    ) -> None:
        self._session = session
        self._settings = settings
        self._host_resolver = host_resolver

    async def _validate_and_clean_config(
        self,
        channel_type: str,
        raw_config: dict[str, Any],
    ) -> dict[str, Any]:
        if channel_type in {"webhook", "slack", "discord"}:
            raw_url = raw_config.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raise InvalidNotificationConfigError(
                    f"Channel type '{channel_type}' requires a non-empty 'url' string.",
                )
            url = raw_url.strip()
            parsed = urlsplit(url)
            scheme = parsed.scheme.lower()
            allowed_schemes = (
                {"https", "http"} if self._settings.env == "development" else {"https"}
            )
            if scheme not in {"http", "https"}:
                raise SSRFBlockedError(f"Blocked unsupported webhook scheme: {scheme!r}")
            if scheme not in allowed_schemes:
                raise InvalidNotificationConfigError(
                    "Webhook URL must use https:// outside development environments.",
                )

            raw_host = parsed.hostname
            if not raw_host:
                raise InvalidNotificationConfigError("Webhook URL is missing a valid hostname.")

            # Block raw private/loopback/IMDS/CGNAT IPs as SSRF (HTTP 403).
            try:
                ipaddress.ip_address(raw_host)
            except ValueError:
                try:
                    normalized_host = normalize_and_validate_hostname(raw_host)
                except InvalidHostnameError as exc:
                    raise SSRFBlockedError(f"Blocked webhook hostname: {exc}") from exc
                await resolve_and_validate_host(normalized_host, resolver=self._host_resolver)
            else:
                validate_ip(raw_host)

            cleaned: dict[str, Any] = {"url": url}
            if "secret" in raw_config and raw_config["secret"] is not None:
                raw_secret = raw_config["secret"]
                if not isinstance(raw_secret, str) or len(raw_secret.strip()) < 8:
                    raise InvalidNotificationConfigError(
                        "Webhook signing 'secret' must be a string of at least 8 characters.",
                    )
                cleaned["secret"] = raw_secret.strip()
            return cleaned

        if channel_type == "email":
            raw_email = raw_config.get("email")
            if not isinstance(raw_email, str):
                raise InvalidNotificationConfigError(
                    "Channel type 'email' requires a valid 'email' address.",
                )
            email = raw_email.strip()
            parts = email.split("@")
            if (
                len(parts) != 2
                or not parts[0]
                or not parts[1]
                or "." not in parts[1]
                or any(ch.isspace() or ord(ch) < 32 for ch in email)
            ):
                raise InvalidNotificationConfigError("Invalid recipient email address.")
            return {"email": email}

        if channel_type == "telegram":
            bot_token = raw_config.get("bot_token")
            chat_id = raw_config.get("chat_id")
            if (
                not isinstance(bot_token, str)
                or not bot_token.strip()
                or not isinstance(chat_id, str)
                or not chat_id.strip()
            ):
                raise InvalidNotificationConfigError(
                    "Channel type 'telegram' requires non-empty 'bot_token' and 'chat_id'.",
                )
            return {"bot_token": bot_token.strip(), "chat_id": chat_id.strip()}

        raise InvalidNotificationConfigError(f"Unsupported channel type: {channel_type!r}")

    def _to_masked_view(self, channel: NotificationChannel) -> MaskedChannelView:
        try:
            decrypted = decrypt_config(
                channel.encrypted_config,
                self._settings.channel_encryption_key,
            )
            hint, has_secret = mask_channel_config(channel.channel_type, decrypted)
        except Exception:
            hint, has_secret = ("encrypted", False)
        return MaskedChannelView(
            channel=channel,
            target_hint=hint,
            has_signing_secret=has_secret,
        )

    async def create_channel(
        self,
        auth: AuthContext,
        *,
        name: str,
        channel_type: str,
        config: dict[str, Any],
        min_severity: str,
        is_enabled: bool,
        ip_address: str | None,
    ) -> MaskedChannelView:
        """Validate SSRF & schema, AES-256-GCM encrypt config, persist, and audit-log."""
        cleaned_config = await self._validate_and_clean_config(channel_type, config)
        encrypted = encrypt_config(cleaned_config, self._settings.channel_encryption_key)
        safe_name = redact_text(name.strip(), max_length=120)

        channel = await notification_repo.create_channel(
            self._session,
            auth.organization_id,
            name=safe_name,
            channel_type=channel_type,
            encrypted_config=encrypted,
            min_severity=min_severity,
            is_enabled=is_enabled,
        )
        hint, has_secret = mask_channel_config(channel.channel_type, cleaned_config)

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="notification_channel.created",
            resource_type="notification_channel",
            resource_id=channel.id,
            metadata={
                "name": channel.name,
                "channel_type": channel.channel_type,
                "min_severity": channel.min_severity,
                "target_hint": hint,
                "has_signing_secret": has_secret,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return MaskedChannelView(
            channel=channel,
            target_hint=hint,
            has_signing_secret=has_secret,
        )

    async def list_channels(self, auth: AuthContext) -> list[MaskedChannelView]:
        """List organization notification channels with all secret fields masked."""
        channels = await notification_repo.list_channels(self._session, auth.organization_id)
        return [self._to_masked_view(ch) for ch in channels]

    async def list_channel_deliveries(
        self,
        auth: AuthContext,
        channel_id: UUID,
        *,
        limit: int = 20,
    ) -> list[WebhookDelivery]:
        """Verify channel ownership in tenant org and return recent delivery logs (INV-02)."""
        channel = await notification_repo.get_channel(
            self._session,
            auth.organization_id,
            channel_id,
        )
        if channel is None:
            raise NotificationChannelNotFoundError(
                f"Notification channel '{channel_id}' not found.",
            )
        return await notification_repo.list_channel_deliveries(
            self._session,
            auth.organization_id,
            channel_id,
            limit=limit,
        )

    async def delete_channel(
        self,
        auth: AuthContext,
        *,
        channel_id: UUID,
        ip_address: str | None,
    ) -> None:
        """Delete a tenant-scoped notification channel and record an immutable audit log."""
        existing = await notification_repo.get_channel(
            self._session,
            auth.organization_id,
            channel_id,
        )
        if existing is None:
            raise NotificationChannelNotFoundError(
                f"Notification channel '{channel_id}' not found.",
            )

        deleted = await notification_repo.delete_channel(
            self._session,
            auth.organization_id,
            channel_id,
        )
        if not deleted:
            raise NotificationChannelNotFoundError(
                f"Notification channel '{channel_id}' not found.",
            )

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="notification_channel.deleted",
            resource_type="notification_channel",
            resource_id=channel_id,
            metadata={
                "name": existing.name,
                "channel_type": existing.channel_type,
            },
            ip_address=ip_address,
        )
        await self._session.commit()


def get_notification_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    host_resolver: Annotated[HostAddressResolverProtocol, Depends(get_host_resolver)],
) -> NotificationService:
    """FastAPI dependency assembling NotificationService (keeps api/v1 free of SQLAlchemy)."""
    return NotificationService(
        session=session,
        settings=settings,
        host_resolver=host_resolver,
    )
