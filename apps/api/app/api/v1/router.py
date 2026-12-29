"""Root router aggregating all /api/v1 endpoints."""

from fastapi import APIRouter

from app.api.v1.domains import router as domains_router
from app.api.v1.findings import router as findings_router
from app.api.v1.public_scans import router as public_scans_router
from app.api.v1.scans import router as scans_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(domains_router)
api_v1_router.include_router(findings_router)
api_v1_router.include_router(public_scans_router)
api_v1_router.include_router(scans_router)
