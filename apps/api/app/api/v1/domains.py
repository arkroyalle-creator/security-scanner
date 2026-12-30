"""Thin HTTP v1 endpoints for domain registration, listing, scheduling, verification & deletion."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status

from app.core.auth import AuthContext, require_org_role
from app.core.guardrails.http_verify import WELL_KNOWN_PATH
from app.schemas.domain import (
    DnsTxtVerificationInstructions,
    DomainCreateRequest,
    DomainCreateResponse,
    DomainListResponse,
    DomainResponse,
    DomainUpdateRequest,
    DomainVerifyResponse,
    HttpWellKnownVerificationInstructions,
    VerificationInstructions,
)
from app.services.domain_service import DomainService, get_domain_service

router = APIRouter(prefix="/orgs/{org_id}/domains", tags=["domains"])

_ADMIN_ROLES = ("owner", "admin")
_READ_ROLES = ("owner", "admin", "member", "viewer")


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


def _build_verification_instructions(
    *,
    method: str,
    hostname: str,
    token: str,
) -> VerificationInstructions:
    if method == "http_well_known":
        return HttpWellKnownVerificationInstructions(
            url=f"https://{hostname}{WELL_KNOWN_PATH}",
            value=token,
        )
    return DnsTxtVerificationInstructions(
        host=hostname,
        value=token,
    )


@router.post(
    "",
    response_model=DomainCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_domain(
    payload: DomainCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[DomainService, Depends(get_domain_service)],
) -> DomainCreateResponse:
    """Register a target domain and issue cryptographic ownership setup instructions."""
    domain = await service.register_domain(
        auth,
        raw_hostname=payload.hostname,
        scan_cadence=payload.scan_cadence,
        verification_method=payload.verification_method,
        ip_address=_extract_client_ip(request),
    )
    return DomainCreateResponse(
        id=domain.id,
        organization_id=domain.organization_id,
        hostname=domain.hostname,
        verification_token=domain.verification_token,
        verification_method=domain.verification_method,
        is_verified=domain.is_verified,
        verified_at=domain.verified_at,
        verification_expires_at=domain.verification_expires_at,
        scan_cadence=domain.scan_cadence,
        preferred_scan_hour_utc=domain.preferred_scan_hour_utc,
        next_scan_at=domain.next_scan_at,
        last_security_score=domain.last_security_score,
        created_at=domain.created_at,
        updated_at=domain.updated_at,
        verification_instructions=_build_verification_instructions(
            method=domain.verification_method,
            hostname=domain.hostname,
            token=domain.verification_token,
        ),
    )


@router.get(
    "",
    response_model=DomainListResponse,
    status_code=status.HTTP_200_OK,
)
async def list_domains(
    auth: Annotated[AuthContext, Depends(require_org_role(_READ_ROLES))],
    service: Annotated[DomainService, Depends(get_domain_service)],
    cursor: Annotated[UUID | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> DomainListResponse:
    """List organization domains using deterministic UUID cursor pagination."""
    domains, next_cursor = await service.list_domains(auth, limit=limit, cursor=cursor)
    return DomainListResponse(
        items=[DomainResponse.model_validate(domain) for domain in domains],
        next_cursor=next_cursor,
        limit=limit,
    )


@router.patch(
    "/{domain_id}",
    response_model=DomainResponse,
    status_code=status.HTTP_200_OK,
)
async def update_domain(
    domain_id: UUID,
    payload: DomainUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[DomainService, Depends(get_domain_service)],
) -> DomainResponse:
    """Update a domain's scan cadence, UTC hour, or verification method (human admin+ only)."""
    updated = await service.update_domain(
        auth,
        domain_id=domain_id,
        payload=payload,
        ip_address=_extract_client_ip(request),
    )
    return DomainResponse.model_validate(updated)


@router.post(
    "/{domain_id}/verify",
    response_model=DomainVerifyResponse,
    status_code=status.HTTP_200_OK,
)
async def verify_domain(
    domain_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[DomainService, Depends(get_domain_service)],
) -> DomainVerifyResponse:
    """Run live SSRF validation and dns_txt or http_well_known ownership verification."""
    domain, result, resolved_ips = await service.verify_domain_ownership(
        auth,
        domain_id=domain_id,
        ip_address=_extract_client_ip(request),
    )
    return DomainVerifyResponse(
        domain=DomainResponse.model_validate(domain),
        verified=result.verified,
        method=result.method,
        checked_at=result.checked_at,
        resolved_ips=resolved_ips,
    )


@router.delete(
    "/{domain_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_domain(
    domain_id: UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_org_role(_ADMIN_ROLES))],
    service: Annotated[DomainService, Depends(get_domain_service)],
) -> Response:
    """Delete a tenant-scoped domain and record an audit log entry."""
    await service.delete_domain(
        auth,
        domain_id=domain_id,
        ip_address=_extract_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
