"""Pydantic v2 DTOs for Authorized External Scan Imports (SARIF 2.1.0 & Nuclei JSONL)."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ImportFormat = Literal["sarif", "nuclei_jsonl"]
ImportSource = Literal["import_sarif", "import_nuclei"]

MAX_IMPORT_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB (INV-10)
MAX_IMPORT_FINDINGS = 500


class ScanImportRequest(BaseModel):
    """Request body for POST /api/v1/orgs/{org_id}/imports/scan (zero outbound network calls)."""

    model_config = ConfigDict(extra="forbid")

    domain_id: UUID
    format: ImportFormat
    payload: str = Field(..., min_length=1, max_length=MAX_IMPORT_PAYLOAD_BYTES)
    engagement_ref: str | None = Field(default=None, max_length=160)
    authorization_attestation: bool


class ScanImportResponse(BaseModel):
    """Summary returned after persisting an authorized external pentest/bounty import."""

    model_config = ConfigDict(frozen=True)

    scan_id: UUID
    domain_id: UUID
    source: ImportSource
    engagement_ref: str | None
    imported_count: int
    deduplicated_count: int
    security_score: int
    security_grade: str
    findings_summary: dict[str, int]
