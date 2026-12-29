"""v4.0 hardening: findings.normalized_target, notifications, and GUC Row-Level Security.

Revision ID: 0004_v4_hardening_rls
Revises: 0003_scanning_findings
Create Date: 2026-12-29 23:45:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_v4_hardening_rls"
down_revision: str | None = "0003_scanning_findings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_RLS_TENANT_TABLES: tuple[str, ...] = (
    "domains",
    "scan_jobs",
    "assets",
    "findings",
    "finding_events",
    "scan_reports",
    "notification_channels",
    "webhook_deliveries",
    "audit_logs",
)


def upgrade() -> None:
    # 1. Additive normalized_target column & index on findings (§5.4)
    op.add_column("findings", sa.Column("normalized_target", sa.Text(), nullable=True))
    op.create_index(
        "idx_findings_domain_norm_target",
        "findings",
        ["domain_id", "normalized_target"],
        unique=False,
    )

    # 2. notification_channels
    op.create_table(
        "notification_channels",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("channel_type", sa.Text(), nullable=False),
        sa.Column("encrypted_config", sa.LargeBinary(), nullable=False),
        sa.Column(
            "min_severity",
            sa.Text(),
            server_default=sa.text("'high'"),
            nullable=False,
        ),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "channel_type IN ('email', 'slack', 'discord', 'telegram', 'webhook')",
            name=op.f("ck_notification_channels_channel_type"),
        ),
        sa.CheckConstraint(
            "min_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name=op.f("ck_notification_channels_min_severity"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_notification_channels_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_channels")),
    )
    op.create_index(
        "idx_notification_channels_org",
        "notification_channels",
        ["organization_id"],
        unique=False,
    )

    # 3. webhook_deliveries
    op.create_table(
        "webhook_deliveries",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("channel_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "attempt_number",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "attempt_number >= 1",
            name=op.f("ck_webhook_deliveries_attempt_number"),
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'delivered', 'failed')",
            name=op.f("ck_webhook_deliveries_status"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_webhook_deliveries_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["notification_channels.id"],
            name=op.f("fk_webhook_deliveries_channel_id_notification_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_job_id"],
            ["scan_jobs.id"],
            name=op.f("fk_webhook_deliveries_scan_job_id_scan_jobs"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_webhook_deliveries")),
    )
    op.create_index(
        "idx_webhook_deliveries_org_created",
        "webhook_deliveries",
        ["organization_id", sa.desc("created_at")],
        unique=False,
    )

    # 4. GUC-scoped Row-Level Security function & policies (§4.3 / INV-02)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION current_org_id() RETURNS UUID
        LANGUAGE sql STABLE AS $$
            SELECT NULLIF(current_setting('app.current_org_id', true), '')::uuid
        $$;
        """
    )
    for table_name in _RLS_TENANT_TABLES:
        op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table_name} ON {table_name}
                USING (organization_id = current_org_id())
                WITH CHECK (organization_id = current_org_id());
            """
        )


def downgrade() -> None:
    for table_name in reversed(_RLS_TENANT_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table_name} ON {table_name};")
        op.execute(f"ALTER TABLE {table_name} DISABLE ROW LEVEL SECURITY;")
    op.execute("DROP FUNCTION IF EXISTS current_org_id();")

    op.drop_index("idx_webhook_deliveries_org_created", table_name="webhook_deliveries")
    op.drop_table("webhook_deliveries")

    op.drop_index("idx_notification_channels_org", table_name="notification_channels")
    op.drop_table("notification_channels")

    op.drop_index("idx_findings_domain_norm_target", table_name="findings")
    op.drop_column("findings", "normalized_target")
