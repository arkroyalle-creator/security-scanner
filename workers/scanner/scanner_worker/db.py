"""Standalone SQLAlchemy 2.0 async engine and core table definitions for scanner_worker."""

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    SmallInteger,
    String,
    Table,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from scanner_worker.config import WorkerSettingsConfig

metadata = MetaData()

organizations_table = Table(
    "organizations",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("name", Text, nullable=False),
    Column("plan_tier", Text, nullable=False),
    Column("max_scans_per_month", Integer, nullable=False),
    Column("report_language", Text, nullable=False),
    Column("max_subdomains_per_domain", Integer, nullable=False),
    Column("purge_requested_at", DateTime(timezone=True), nullable=True),
    Column("purge_state", Text, nullable=True),
    Column("brand_display_name", String(80), nullable=True),
    Column("brand_primary_color", String(7), nullable=True),
    Column("brand_logo_data_uri", Text, nullable=True),
)

ai_triage_cache_table = Table(
    "ai_triage_cache",
    metadata,
    Column("cache_key", Text, primary_key=True),
    Column("template_id", Text, nullable=False),
    Column("normalized_hash", Text, nullable=False),
    Column("model_name", Text, nullable=False),
    Column("response_json", JSONB, nullable=False),
    Column("hit_count", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
)

domains_table = Table(
    "domains",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("hostname", Text, nullable=False),
    Column("verification_token", Text, nullable=False),
    Column("verification_method", Text, nullable=False),
    Column("is_verified", Boolean, nullable=False),
    Column("verified_at", DateTime(timezone=True), nullable=True),
    Column("verification_expires_at", DateTime(timezone=True), nullable=True),
    Column("scan_cadence", Text, nullable=False),
    Column("preferred_scan_hour_utc", Integer, nullable=False),
    Column("next_scan_at", DateTime(timezone=True), nullable=True),
    Column("last_security_score", SmallInteger, nullable=True),
)

scan_jobs_table = Table(
    "scan_jobs",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("domain_id", PG_UUID(as_uuid=True), nullable=False),
    Column("trigger_type", Text, nullable=False),
    Column("source", String(32), nullable=False),
    Column("engagement_ref", String(160), nullable=True),
    Column("status", Text, nullable=False),
    Column("score", SmallInteger, nullable=True),
    Column("findings_summary", JSONB, nullable=False),
    Column("error_code", Text, nullable=True),
    Column("error_message", Text, nullable=True),
    Column("started_at", DateTime(timezone=True), nullable=True),
    Column("completed_at", DateTime(timezone=True), nullable=True),
    Column("heartbeat_at", DateTime(timezone=True), nullable=True),
    Column("attempt_count", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

assets_table = Table(
    "assets",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("domain_id", PG_UUID(as_uuid=True), nullable=False),
    Column("asset_type", Text, nullable=False),
    Column("value", Text, nullable=False),
    Column("ip_addresses", JSONB, nullable=False),
    Column("ports", JSONB, nullable=False),
    Column("tech_stack", JSONB, nullable=False),
    Column("http_status", Integer, nullable=True),
    Column("page_title", Text, nullable=True),
    Column("tls_issuer", Text, nullable=True),
    Column("tls_expires_at", DateTime(timezone=True), nullable=True),
    Column("is_active", Boolean, nullable=False),
    Column("first_seen_at", DateTime(timezone=True), nullable=False),
    Column("last_seen_at", DateTime(timezone=True), nullable=False),
)

findings_table = Table(
    "findings",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("domain_id", PG_UUID(as_uuid=True), nullable=False),
    Column("asset_id", PG_UUID(as_uuid=True), nullable=True),
    Column("first_scan_id", PG_UUID(as_uuid=True), nullable=True),
    Column("last_scan_id", PG_UUID(as_uuid=True), nullable=True),
    Column("fingerprint", Text, nullable=False),
    Column("normalized_target", Text, nullable=True),
    Column("plugin_id", Text, nullable=False),
    Column("title", Text, nullable=False),
    Column("severity", Text, nullable=False),
    Column("status", Text, nullable=False),
    Column("cvss_score", Numeric(3, 1), nullable=True),
    Column("cwe_id", Text, nullable=True),
    Column("owasp_category", Text, nullable=True),
    Column("evidence", JSONB, nullable=False),
    Column("remediation_summary", Text, nullable=True),
    Column("ai_triage", JSONB, nullable=True),
    Column("first_seen_at", DateTime(timezone=True), nullable=False),
    Column("last_seen_at", DateTime(timezone=True), nullable=False),
    Column("resolved_at", DateTime(timezone=True), nullable=True),
    Column("risk_accepted_until", DateTime(timezone=True), nullable=True),
    Column("suppression_reason", Text, nullable=True),
    Column("assigned_to_user_id", PG_UUID(as_uuid=True), nullable=True),
)

finding_events_table = Table(
    "finding_events",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("finding_id", PG_UUID(as_uuid=True), nullable=False),
    Column("scan_job_id", PG_UUID(as_uuid=True), nullable=True),
    Column("event_type", Text, nullable=False),
    Column("actor_user_id", PG_UUID(as_uuid=True), nullable=True),
    Column("previous_status", Text, nullable=True),
    Column("new_status", Text, nullable=True),
    Column("note", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

scan_reports_table = Table(
    "scan_reports",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("scan_job_id", PG_UUID(as_uuid=True), nullable=False),
    Column("format", Text, nullable=False),
    Column("storage_key", Text, nullable=False),
    Column("sha256_hash", Text, nullable=False),
    Column("file_size_bytes", Integer, nullable=False),
    Column("generated_at", DateTime(timezone=True), nullable=False),
)

notification_channels_table = Table(
    "notification_channels",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("name", Text, nullable=False),
    Column("channel_type", Text, nullable=False),
    Column("encrypted_config", LargeBinary, nullable=False),
    Column("min_severity", Text, nullable=False),
    Column("is_enabled", Boolean, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

webhook_deliveries_table = Table(
    "webhook_deliveries",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=False),
    Column("channel_id", PG_UUID(as_uuid=True), nullable=False),
    Column("scan_job_id", PG_UUID(as_uuid=True), nullable=True),
    Column("attempt_number", Integer, nullable=False),
    Column("http_status", Integer, nullable=True),
    Column("status", Text, nullable=False),
    Column("error_detail", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

org_purge_jobs_table = Table(
    "org_purge_jobs",
    metadata,
    Column("id", PG_UUID(as_uuid=True), primary_key=True),
    Column("organization_id", PG_UUID(as_uuid=True), nullable=True),
    Column("requested_by", PG_UUID(as_uuid=True), nullable=True),
    Column("state", Text, nullable=False),
    Column("steps_completed", JSONB, nullable=False),
    Column("idempotency_key", Text, nullable=False),
    Column("error_detail", Text, nullable=True),
    Column("started_at", DateTime(timezone=True), nullable=True),
    Column("completed_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
)


def create_worker_engine(
    settings: WorkerSettingsConfig,
    *,
    use_null_pool: bool = False,
) -> AsyncEngine:
    """Create a non-blocking asyncpg SQLAlchemy engine for worker tasks."""
    if use_null_pool:
        return create_async_engine(str(settings.database_url), poolclass=NullPool)
    return create_async_engine(
        str(settings.database_url),
        pool_pre_ping=True,
        pool_size=4,
        max_overflow=4,
    )


def create_worker_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Build an async_sessionmaker bound to the worker engine."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
