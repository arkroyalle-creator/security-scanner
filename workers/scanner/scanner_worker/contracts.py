"""Unified scanner plugin contracts, asset models, and deterministic findings (INV-04)."""

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from scanner_worker.urlnorm import normalize_url

if TYPE_CHECKING:
    from scanner_worker.guardrails.rate_limiter import AdaptiveWafRateLimiter

Severity = Literal["critical", "high", "medium", "low", "info"]
AssetType = Literal["subdomain", "http_service", "api_endpoint", "ip_address"]
ExecutionPhase = Literal["recon", "probe", "scan"]
PluginStatus = Literal[
    "ok",
    "error",
    "timeout",
    "throttled_aborted",
    "skipped",
    "skipped_binary_unavailable",
]


class DiscoveredAsset(BaseModel):
    """Normalized attack surface asset emitted by a scanner plugin."""

    model_config = ConfigDict(frozen=True)

    asset_type: AssetType
    value: str = Field(..., min_length=1)
    ip_addresses: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    tech_stack: tuple[str, ...] = ()
    http_status: int | None = None
    page_title: str | None = None
    tls_issuer: str | None = None
    tls_expires_at: datetime | None = None


class UnifiedFinding(BaseModel):
    """Tool-agnostic security finding emitted by every BaseScannerPlugin."""

    model_config = ConfigDict(frozen=True)

    plugin_id: str = Field(..., min_length=1)
    check_id: str = Field(..., min_length=1)
    asset_value: str = Field(..., min_length=1)
    location: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    severity: Severity
    cvss_score: Decimal | None = Field(default=None, ge=Decimal("0.0"), le=Decimal("10.0"))
    cwe_id: str | None = None
    owasp_category: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation_summary: str = Field(..., min_length=1)

    @property
    def rule_id(self) -> str:
        """Canonical rule/check identifier alias."""
        return self.check_id

    @property
    def raw_evidence(self) -> dict[str, Any]:
        """Backward-compatible alias for redacted evidence payload."""
        return self.evidence

    @property
    def normalized_target(self) -> str:
        """Canonical normalized location URL (§5.4)."""
        return normalize_url(self.location)

    def fingerprint(self) -> str:
        """Compute deterministic SHA-256 deduplication key using normalized URLs (§5.4)."""
        canonical = (
            f"{self.plugin_id}:{normalize_url(self.asset_value)}:"
            f"{self.check_id}:{self.normalized_target}"
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PluginContext:
    """Execution context supplied to each scanner plugin across recon -> probe -> scan phases."""

    scan_job_id: UUID
    organization_id: UUID
    domain_id: UUID
    hostname: str
    resolved_ips: tuple[str, ...]
    scheme: Literal["https", "http"] = "https"
    port: int = 443
    timeout_seconds: float = 20.0
    allow_mock_hosts: frozenset[str] = frozenset()
    env: str = "production"
    max_hosts: int = 15
    discovered_hosts: list[str] = field(default_factory=list)
    tech_stack_map: dict[str, list[str]] = field(default_factory=dict)
    tls_metadata_map: dict[str, tuple[str | None, datetime | None]] = field(default_factory=dict)
    rate_limiter: "AdaptiveWafRateLimiter | None" = None


@dataclass(frozen=True)
class PluginResult:
    """Structured outcome returned by a single scanner plugin execution."""

    plugin_id: str
    assets: tuple[DiscoveredAsset, ...]
    findings: tuple[UnifiedFinding, ...]
    duration_ms: int
    error: str | None = None
    status: PluginStatus = "ok"


class BaseScannerPlugin(ABC):
    """Abstract base class decoupling core orchestration from concrete scanner checks."""

    plugin_id: str
    version: str = "1.0.0"
    execution_phase: ExecutionPhase = "scan"
    requires_verified_domain: bool = True
    timeout_seconds: float = 20.0

    @property
    def name(self) -> str:
        """Canonical plugin name alias matching plugin_id."""
        return self.plugin_id

    @abstractmethod
    async def run(self, ctx: PluginContext) -> PluginResult:
        """Execute non-destructive checks and return discovered assets and UnifiedFindings."""
        raise NotImplementedError

    async def execute(self, ctx: PluginContext) -> PluginResult:
        """Alias for run(ctx)."""
        return await self.run(ctx)
