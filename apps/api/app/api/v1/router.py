"""Root router aggregating all /api/v1 endpoints."""

from fastapi import APIRouter

from app.api.v1.api_keys import router as api_keys_router
from app.api.v1.assets import router as assets_router
from app.api.v1.audit_logs import router as audit_logs_router
from app.api.v1.domains import router as domains_router
from app.api.v1.findings import router as findings_router
from app.api.v1.imports import router as imports_router
from app.api.v1.members import router as members_router
from app.api.v1.notification_channels import router as notification_channels_router
from app.api.v1.orgs import router as orgs_router
from app.api.v1.overview import router as overview_router
from app.api.v1.public_reports import router as public_reports_router
from app.api.v1.public_scans import router as public_scans_router
from app.api.v1.reports import router as reports_router
from app.api.v1.scans import router as scans_router
from app.api.v1.trends import router as trends_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(api_keys_router)
api_v1_router.include_router(assets_router)
api_v1_router.include_router(audit_logs_router)
api_v1_router.include_router(domains_router)
api_v1_router.include_router(findings_router)
api_v1_router.include_router(imports_router)
api_v1_router.include_router(members_router)
api_v1_router.include_router(notification_channels_router)
api_v1_router.include_router(orgs_router)
api_v1_router.include_router(overview_router)
api_v1_router.include_router(public_reports_router)
api_v1_router.include_router(public_scans_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(scans_router)
api_v1_router.include_router(trends_router)
