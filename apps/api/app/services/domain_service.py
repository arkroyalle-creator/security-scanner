"""Domain lifecycle, quota enforcement, ownership verification, schedule, and audit service."""

from dataclasses import dataclass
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
    generate_verification_token,
    verify_dns_txt,
)
from app.core.guardrails.domain_validator import normalize_and_validate_hostname
from app.core.guardrails.http_verify import (
    AsyncWellKnownVerifier,
    HttpxWellKnownVerifier,
)
from app.core.guardrails.ssrf import (
    AsyncHostAddressResolver,
    HostAddressResolverProtocol,
    SSRFBlockedError,
    resolve_and_validate_host,
)
from app.db.repositories import audit_repo, domain_repo, org_repo
from app.db.session import get_db
from app.models.domain import Domain
from app.schemas.domain import DomainUpdateRequest, VerificationMethod
from app.services.billing import PLAN_ALLOWED_CADENCES, normalize_plan_tier
from app.services.exceptions import (
    DomainAlreadyExistsError,
    DomainNotFoundError,
    DomainVerificationFailedError,
    ForbiddenError,
    QuotaExceededError,
)

_VERIFICATION_VALIDITY_DAYS = 90


@dataclass(frozen=True)
class DomainVerificationOutcome:
    """Unified ownership verification result for dns_txt and http_well_known methods."""

    verified: bool
    method: VerificationMethod
    checked_at: datetime


def _compute_next_scan_at(
    reference_utc: datetime,
    scan_cadence: str,
    preferred_scan_hour_utc: int,
) -> datetime | None:
    if scan_cadence == "manual":
        return None
    base_utc = reference_utc.astimezone(UTC)
    if scan_cadence == "daily":
        scheduled = base_utc.replace(
            hour=preferred_scan_hour_utc,
            minute=0,
            second=0,
            microsecond=0,
        )
        if scheduled <= base_utc:
            scheduled += timedelta(days=1)
        return scheduled

    # Weekly cadence: 7 days ahead aligned to preferred_scan_hour_utc:00:00 UTC
    return (base_utc + timedelta(days=7)).replace(
        hour=preferred_scan_hour_utc,
        minute=0,
        second=0,
        microsecond=0,
    )


def get_dns_resolver() -> DNSResolverProtocol:
    """DI provider for the live non-blocking DNS TXT resolver."""
    return AsyncDNSResolver()


def get_host_resolver() -> HostAddressResolverProtocol:
    """DI provider for the live non-blocking A/AAAA host resolver."""
    return AsyncHostAddressResolver()


def get_well_known_verifier(
    host_resolver: Annotated[HostAddressResolverProtocol, Depends(get_host_resolver)],
) -> AsyncWellKnownVerifier:
    """DI provider for the pinned-IP HTTP /.well-known ownership verifier."""
    return HttpxWellKnownVerifier(host_resolver=host_resolver)


class DomainService:
    """Application service coordinating domain CRUD, quotas, guardrails, schedule, and audits."""

    def __init__(
        self,
        session: AsyncSession,
        dns_resolver: DNSResolverProtocol,
        host_resolver: HostAddressResolverProtocol,
        well_known_verifier: AsyncWellKnownVerifier | None = None,
    ) -> None:
        self._session = session
        self._dns_resolver = dns_resolver
        self._host_resolver = host_resolver
        self._well_known_verifier: AsyncWellKnownVerifier = (
            well_known_verifier
            if well_known_verifier is not None
            else HttpxWellKnownVerifier(host_resolver=host_resolver)
        )

    async def register_domain(
        self,
        auth: AuthContext,
        *,
        raw_hostname: str,
        scan_cadence: str,
        verification_method: VerificationMethod = "dns_txt",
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
                verification_method=verification_method,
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
    ) -> tuple[Domain, DomainVerificationOutcome, list[str]]:
        """Enforce SSRF check and live dns_txt or http_well_known proof of ownership."""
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
                    "method": domain.verification_method,
                    "reason": "ssrf_blocked",
                    "detail": str(exc),
                },
                ip_address=ip_address,
            )
            await self._session.commit()
            raise

        method: VerificationMethod = (
            "http_well_known" if domain.verification_method == "http_well_known" else "dns_txt"
        )
        verified = False
        checked_at = datetime.now(UTC)
        error_code = "TOKEN_MISMATCH"
        extra_meta: dict[str, object] = {}

        if method == "http_well_known":
            try:
                wk_result = await self._well_known_verifier.verify_token(
                    domain.hostname,
                    domain.verification_token,
                    resolved_ips=resolved_ips,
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
                        "method": method,
                        "reason": "ssrf_blocked",
                        "detail": str(exc),
                    },
                    ip_address=ip_address,
                )
                await self._session.commit()
                raise

            verified = wk_result.verified
            checked_at = wk_result.checked_at
            error_code = wk_result.reason or "TOKEN_MISMATCH"
            extra_meta["checked_url"] = wk_result.checked_url
        else:
            dns_result = await verify_dns_txt(
                domain.hostname,
                domain.verification_token,
                resolver=self._dns_resolver,
            )
            verified = dns_result.verified
            checked_at = dns_result.checked_at
            error_code = dns_result.error or "TOKEN_MISMATCH"

        if not verified:
            await audit_repo.create_audit_log(
                self._session,
                auth.organization_id,
                actor_user_id=auth.user_id,
                action="domain.verification_failed",
                resource_type="domain",
                resource_id=domain.id,
                metadata={
                    "hostname": domain.hostname,
                    "method": method,
                    "reason": error_code,
                    **extra_meta,
                },
                ip_address=ip_address,
            )
            await self._session.commit()
            label = "HTTP /.well-known" if method == "http_well_known" else "DNS TXT"
            raise DomainVerificationFailedError(
                error_code=error_code,
                detail=(
                    f"{label} ownership verification failed for '{domain.hostname}' "
                    f"({error_code})."
                ),
            )

        expires_at = checked_at + timedelta(days=_VERIFICATION_VALIDITY_DAYS)
        next_scan_at = _compute_next_scan_at(
            checked_at,
            domain.scan_cadence,
            domain.preferred_scan_hour_utc,
        )

        updated_domain = await domain_repo.mark_verified(
            self._session,
            auth.organization_id,
            domain.id,
            verified_at=checked_at,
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
                "method": method,
                "resolved_ips": resolved_ips,
                "verification_expires_at": expires_at.isoformat(),
                **extra_meta,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        outcome = DomainVerificationOutcome(
            verified=True,
            method=method,
            checked_at=checked_at,
        )
        return (updated_domain, outcome, resolved_ips)

    async def update_domain(
        self,
        auth: AuthContext,
        *,
        domain_id: UUID,
        payload: DomainUpdateRequest,
        ip_address: str | None = None,
    ) -> Domain:
        """Update scan cadence, preferred UTC hour, or verification method with plan checks."""
        org = await org_repo.get_organization_for_update(self._session, auth.organization_id)
        if org is None:
            raise DomainNotFoundError("Organization not found.")

        domain = await domain_repo.get_by_id(self._session, auth.organization_id, domain_id)
        if domain is None:
            raise DomainNotFoundError(f"Domain {domain_id} not found.")

        tier = normalize_plan_tier(org.plan_tier)
        if payload.scan_cadence is not None:
            allowed_cadences = PLAN_ALLOWED_CADENCES[tier]
            if payload.scan_cadence not in allowed_cadences:
                raise ForbiddenError(
                    f"Scan cadence '{payload.scan_cadence}' requires a higher plan tier "
                    f"(current plan: '{tier}').",
                )

        new_cadence = (
            payload.scan_cadence if payload.scan_cadence is not None else domain.scan_cadence
        )
        new_hour = (
            payload.preferred_scan_hour_utc
            if payload.preferred_scan_hour_utc is not None
            else domain.preferred_scan_hour_utc
        )
        new_method = (
            payload.verification_method
            if payload.verification_method is not None
            else domain.verification_method
        )

        reset_verification = (
            payload.verification_method is not None
            and payload.verification_method != domain.verification_method
            and domain.is_verified
        )
        effective_verified = domain.is_verified and not reset_verification
        next_scan_at = (
            _compute_next_scan_at(datetime.now(UTC), new_cadence, new_hour)
            if effective_verified
            else None
        )

        updated = await domain_repo.update_domain_settings(
            self._session,
            auth.organization_id,
            domain.id,
            scan_cadence=new_cadence,
            preferred_scan_hour_utc=new_hour,
            verification_method=new_method,
            reset_verification=reset_verification,
            next_scan_at=next_scan_at,
        )
        if updated is None:
            raise DomainNotFoundError(f"Domain {domain_id} not found.")

        await audit_repo.create_audit_log(
            self._session,
            auth.organization_id,
            actor_user_id=auth.user_id,
            action="domain.updated",
            resource_type="domain",
            resource_id=updated.id,
            metadata={
                "hostname": updated.hostname,
                "scan_cadence": new_cadence,
                "preferred_scan_hour_utc": new_hour,
                "verification_method": new_method,
                "verification_reset": reset_verification,
            },
            ip_address=ip_address,
        )
        await self._session.commit()
        return updated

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
    well_known_verifier: Annotated[
        AsyncWellKnownVerifier,
        Depends(get_well_known_verifier),
    ],
) -> DomainService:
    """FastAPI dependency assembling DomainService (keeps api/v1 free of SQLAlchemy)."""
    return DomainService(
        session=session,
        dns_resolver=dns_resolver,
        host_resolver=host_resolver,
        well_known_verifier=well_known_verifier,
    )
