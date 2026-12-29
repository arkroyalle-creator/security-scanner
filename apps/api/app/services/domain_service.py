"""Domain lifecycle, quota enforcement, ownership verification, and audit logging service."""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.core.guardrails.dns_verify import (
    AsyncDNSResolver,
    DNSResolverProtocol,
    DNSVerificationResult,
    generate_verification_token,
    verify_dns_txt,
)
from app.core.guardrails.domain_validator import normalize_and_validate_hostname
from app.core.guardrails.ssrf import (
    AsyncHostAddressResolver,
    HostAddressResolverProtocol,
    SSRFBlockedError,
    resolve_and_validate_host,
)
from app.db.repositories import audit_repo, domain_repo, org_repo
from app.db.session import get_db
from app.models.domain import Domain
from app.services.exceptions import (
    DomainAlreadyExistsError,
    DomainNotFoundError,
    DomainVerificationFailedError,
    QuotaExceededError,
)

_VERIFICATION_VALIDITY_DAYS = 90


def _compute_next_scan_at(
    verified_at: datetime,
    scan_cadence: str,
    preferred_scan_hour_utc: int,
) -> datetime | None:
    if scan_cadence == "manual":
        return None
    base_utc = verified_at.astimezone(UTC)
    scheduled = base_utc.replace(
        hour=preferred_scan_hour_utc,
        minute=0,
        second=0,
        microsecond=0,
    )
    if scheduled <= base_utc:
        delta_days = 1 if scan_cadence == "daily" else 7
        scheduled += timedelta(days=delta_days)
    return scheduled


def get_dns_resolver() -> DNSResolverProtocol:
    """DI provider for the live non-blocking DNS TXT resolver."""
    return AsyncDNSResolver()


def get_host_resolver() -> HostAddressResolverProtocol:
    """DI provider for the live non-blocking A/AAAA host resolver."""
    return AsyncHostAddressResolver()


class DomainService:
    """Application service coordinating domain CRUD, quotas, guardrails, and audit trails."""

    def __init__(
        self,
        session: AsyncSession,
        dns_resolver: DNSResolverProtocol,
        host_resolver: HostAddressResolverProtocol,
    ) -> None:
        self._session = session
        self._dns_resolver = dns_resolver
        self._host_resolver = host_resolver

    async def register_domain(
        self,
        auth: AuthContext,
        *,
        raw_hostname: str,
        scan_cadence: str,
        ip_address: str | None,
    ) -> Domain:
        """Validate, quota-check, create an unverified domain, and record an audit log."""
        hostname = normalize_and_validate_hostname(raw_hostname)

        org = await org_repo.get_organization_for_update(self._session, auth.organization_id)
        if org is None:
            raise DomainNotFoundError("Organization not found.")

        existing = await domain_repo.get_by_hostname(self._session, auth.organization_id, hostname)
        if existing is not None:
            raise DomainAlreadyExistsError(
                f"Domain '{hostname}' is already registered in this organization.",
            )

        current_count = await domain_repo.count_domains(self._session, auth.organization_id)
        if current_count >= org.max_domains:
            raise QuotaExceededError(
                f"Organization plan limit reached ({org.max_domains} max domains).",
            )

        verification_token = generate_verification_token()
        try:
            domain = await domain_repo.create_domain(
                self._session,
                auth.organization_id,
                hostname=hostname,
                verification_token=verification_token,
                scan_cadence=scan_cadence,
            )
        except IntegrityError as exc:
            await self._session.rollback()
            raise DomainAlreadyExistsError(
                f"Domain '{hostname}' is already registered in this organization.",
            ) from exc

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="domain.created",
            resource_type="domain",
            resource_id=domain.id,
            metadata={
                "hostname": domain.hostname,
                "scan_cadence": domain.scan_cadence,
                "verification_method": domain.verification_method,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return domain

    async def verify_domain_ownership(
        self,
        auth: AuthContext,
        *,
        domain_id: UUID,
        ip_address: str | None,
    ) -> tuple[Domain, DNSVerificationResult, list[str]]:
        """Enforce SSRF check and live DNS TXT proof of ownership, recording audit outcomes."""
        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain {domain_id} not found.")

        try:
            resolved_ips = await resolve_and_validate_host(
                domain.hostname,
                resolver=self._host_resolver,
            )
        except SSRFBlockedError as exc:
            await audit_repo.create_audit_log(
                self._session,
                auth.organization_id,
                actor_user_id=auth.user_id,
                action="domain.verification_failed",
                resource_type="domain",
                resource_id=domain.id,
                metadata={
                    "hostname": domain.hostname,
                    "reason": "ssrf_blocked",
                    "detail": str(exc),
                },
                ip_address=ip_address,
            )
            await self._session.commit()
            raise

        verification_result = await verify_dns_txt(
            domain.hostname,
            domain.verification_token,
            resolver=self._dns_resolver,
        )
        if not verification_result.verified:
            error_code = verification_result.error or "TOKEN_MISMATCH"
            await audit_repo.create_audit_log(
                self._session,
                auth.organization_id,
                actor_user_id=auth.user_id,
                action="domain.verification_failed",
                resource_type="domain",
                resource_id=domain.id,
                metadata={
                    "hostname": domain.hostname,
                    "method": verification_result.method,
                    "reason": error_code,
                },
                ip_address=ip_address,
            )
            await self._session.commit()
            raise DomainVerificationFailedError(
                error_code=error_code,
                detail=(
                    f"DNS TXT ownership verification failed for '{domain.hostname}' "
                    f"({error_code})."
                ),
            )

        verified_at = verification_result.checked_at
        expires_at = verified_at + timedelta(days=_VERIFICATION_VALIDITY_DAYS)
        next_scan_at = _compute_next_scan_at(
            verified_at,
            domain.scan_cadence,
            domain.preferred_scan_hour_utc,
        )

        updated_domain = await domain_repo.mark_verified(
            self._session,
            auth.organization_id,
            domain.id,
            verified_at=verified_at,
            expires_at=expires_at,
            next_scan_at=next_scan_at,
        )
        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="domain.verified",
            resource_type="domain",
            resource_id=updated_domain.id,
            metadata={
                "hostname": updated_domain.hostname,
                "method": verification_result.method,
                "resolved_ips": resolved_ips,
                "verification_expires_at": expires_at.isoformat(),
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return (updated_domain, verification_result, resolved_ips)

    async def list_domains(
        self,
        auth: AuthContext,
        *,
        limit: int = 25,
        cursor: UUID | None = None,
    ) -> tuple[list[Domain], UUID | None]:
        """List tenant-scoped domains with deterministic cursor pagination."""
        rows = await domain_repo.list_domains(
            self._session,
            auth.organization_id,
            limit=limit + 1,
            cursor=cursor,
        )
        if len(rows) > limit:
            page = rows[:limit]
            return (page, page[-1].id)
        return (rows, None)

    async def delete_domain(
        self,
        auth: AuthContext,
        *,
        domain_id: UUID,
        ip_address: str | None,
    ) -> None:
        """Delete a tenant-scoped domain and record a domain.deleted audit entry."""
        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain {domain_id} not found.")

        deleted = await domain_repo.delete_domain(self._session, auth.organization_id, domain_id)
        if not deleted:
            raise DomainNotFoundError(f"Domain {domain_id} not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="domain.deleted",
            resource_type="domain",
            resource_id=domain_id,
            metadata={"hostname": domain.hostname},
            ip_address=ip_address,
        )
        await self._session.commit()


def get_domain_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    dns_resolver: Annotated[DNSResolverProtocol, Depends(get_dns_resolver)],
    host_resolver: Annotated[HostAddressResolverProtocol, Depends(get_host_resolver)],
) -> DomainService:
    """FastAPI dependency assembling DomainService (keeps api/v1 free of SQLAlchemy)."""
    return DomainService(
        session=session,
        dns_resolver=dns_resolver,
        host_resolver=host_resolver,
    )
