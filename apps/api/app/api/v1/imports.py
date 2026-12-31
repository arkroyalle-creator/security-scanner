"""Thin HTTP v1 controller for Authorized External Scan Imports (zero SQLAlchemy)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status

from app.core.auth import AuthContext, require_org_role_or_api_key
from app.schemas.scan_import import ScanImportRequest, ScanImportResponse
from app.services.import_service import ScanImportService, get_scan_import_service

router = APIRouter(prefix="/orgs/{org_id}/imports", tags=["imports"])


def _extract_client_ip(request: Request) -> str | None:
    if request.client is None:
        return None
    return request.client.host


@router.post(
    "/scan",
    response_model=ScanImportResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_external_scan(
    payload: ScanImportRequest,
    request: Request,
    auth: Annotated[
        AuthContext,
        Depends(require_org_role_or_api_key("member", "scans:write")),
    ],
    service: Annotated[ScanImportService, Depends(get_scan_import_service)],
) -> ScanImportResponse:
    """Import authorized SARIF 2.1.0 or Nuclei JSONL findings offline (INV-01, INV-06)."""
    return await service.import_scan(
        auth,
        payload,
        ip_address=_extract_client_ip(request),
    )
