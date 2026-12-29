"""Pydantic v2 response schemas for Scan Reports API v1."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ScanReportMetadataResponse(BaseModel):
    """Metadata envelope for a generated executive scan report."""

    model_config = ConfigDict(frozen=True)

    id: UUID
    scan_job_id: UUID
    format: Literal["pdf", "json", "csv"]
    sha256_hash: str
    file_size_bytes: int
    generated_at: datetime
    download_url: str
