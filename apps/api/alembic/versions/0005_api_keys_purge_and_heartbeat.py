"""Add scoped api_keys, org_purge_jobs (INV-11), and scan_jobs heartbeat/attempt_count.

Revision ID: 0005_api_keys_purge_heartbeat
Revises: 0004_v4_hardening_rls
Create Date: 2026-12-30 00:40:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_api_keys_purge_heartbeat"
down_revision: str | None = "0004_v4_hardening_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Additive purge columns on organizations
    op.add_column(
        "organizations",
        sa.Column("purge_requested_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "organizations",
        sa.Column("purge_state", sa.Text(), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_organizations_purge_state"),
        "organizations",
        "purge_state IS NULL OR purge_state IN ('requested', 'running', 'completed')",
    )

    # 2. Additive heartbeat_at & attempt_count on scan_jobs + partial index
    op.add_column(
        "scan_jobs",
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "attempt_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_attempt_count"),
        "scan_jobs",
        "attempt_count >= 0",
    )
    op.create_index(
        "idx_scan_jobs_stale_heartbeat",
        "scan_jobs",
        ["status", "heartbeat_at"],
        unique=False,
        postgresql_where=sa.text("status = 'running'"),
    )

    # 3. api_keys table + index + RLS
    op.create_table(
        "api_keys",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("key_prefix", sa.Text(), nullable=False),
        sa.Column("key_hash", sa.Text(), nullable=False),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("""'["scans:trigger","findings:read"]'::jsonb"""),
            nullable=False,
        ),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_api_keys_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_api_keys")),
        sa.UniqueConstraint("key_hash", name=op.f("uq_api_keys_key_hash")),
    )
    op.create_index(
        "idx_api_keys_org_created",
        "api_keys",
        ["organization_id", sa.desc("created_at")],
        unique=False,
    )
    op.execute("ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_api_keys ON api_keys
            USING (organization_id = current_org_id())
            WITH CHECK (organization_id = current_org_id());
        """
    )

    # 4. org_purge_jobs table (INV-11)
    op.create_table(
        "org_purge_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("requested_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "state",
            sa.Text(),
            server_default=sa.text("'requested'"),
            nullable=False,
        ),
        sa.Column(
            "steps_completed",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "state IN ('requested', 'db_cascade', 'bucket_cleanup', "
            "'redis_sweep', 'ai_cache_purge', 'completed', 'failed')",
            name=op.f("ck_org_purge_jobs_state"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_org_purge_jobs_organization_id_organizations"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_org_purge_jobs")),
        sa.UniqueConstraint("idempotency_key", name=op.f("uq_org_purge_jobs_idempotency_key")),
    )


def downgrade() -> None:
    op.drop_table("org_purge_jobs")

    op.execute("DROP POLICY IF EXISTS tenant_isolation_api_keys ON api_keys;")
    op.execute("ALTER TABLE api_keys DISABLE ROW LEVEL SECURITY;")
    op.drop_index("idx_api_keys_org_created", table_name="api_keys")
    op.drop_table("api_keys")

    op.drop_index("idx_scan_jobs_stale_heartbeat", table_name="scan_jobs")
    op.drop_constraint(op.f("ck_scan_jobs_attempt_count"), "scan_jobs", type_="check")
    op.drop_column("scan_jobs", "attempt_count")
    op.drop_column("scan_jobs", "heartbeat_at")

    op.drop_constraint(op.f("ck_organizations_purge_state"), "organizations", type_="check")
    op.drop_column("organizations", "purge_state")
    op.drop_column("organizations", "purge_requested_at")
