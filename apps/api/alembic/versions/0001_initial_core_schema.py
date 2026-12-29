"""Initial core multi-tenant schema: organizations, organization_members, domains.

Revision ID: 0001_initial_core_schema
Revises:
Create Date: 2026-12-29 22:40:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_core_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Shared updated_at trigger function (Section 4)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION set_updated_at()
        RETURNS TRIGGER AS $$
        BEGIN
            NEW.updated_at = NOW();
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    # 1. Organizations (Multi-Tenant Root)
    op.create_table(
        "organizations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column(
            "plan_tier",
            sa.Text(),
            server_default=sa.text("'free'"),
            nullable=False,
        ),
        sa.Column(
            "max_domains",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column(
            "max_subdomains_per_domain",
            sa.Integer(),
            server_default=sa.text("15"),
            nullable=False,
        ),
        sa.Column(
            "max_scans_per_month",
            sa.Integer(),
            server_default=sa.text("4"),
            nullable=False,
        ),
        sa.Column(
            "report_language",
            sa.Text(),
            server_default=sa.text("'en'"),
            nullable=False,
        ),
        sa.Column("white_label_logo_url", sa.Text(), nullable=True),
        sa.Column("billing_email", sa.Text(), nullable=True),
        sa.Column(
            "billing_provider",
            sa.Text(),
            server_default=sa.text("'manual'"),
            nullable=True,
        ),
        sa.Column("external_customer_id", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "plan_tier IN ('free', 'starter', 'pro', 'agency')",
            name=op.f("ck_organizations_plan_tier"),
        ),
        sa.CheckConstraint(
            "report_language IN ('en', 'ar', 'ckb')",
            name=op.f("ck_organizations_report_language"),
        ),
        sa.CheckConstraint(
            "billing_provider IN ('manual', 'payoneer', 'stripe', 'paddle', 'polar')",
            name=op.f("ck_organizations_billing_provider"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organizations")),
        sa.UniqueConstraint("slug", name=op.f("uq_organizations_slug")),
    )

    # 2. Organization Members (RBAC)
    op.create_table(
        "organization_members",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "role",
            sa.Text(),
            server_default=sa.text("'owner'"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('owner', 'admin', 'member', 'viewer')",
            name=op.f("ck_organization_members_role"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_organization_members_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organization_members")),
        sa.UniqueConstraint(
            "organization_id",
            "user_id",
            name="uq_organization_members_org_user",
        ),
    )

    # 3. Domains & Cryptographic Ownership Verification
    op.create_table(
        "domains",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("hostname", sa.Text(), nullable=False),
        sa.Column("verification_token", sa.Text(), nullable=False),
        sa.Column(
            "verification_method",
            sa.Text(),
            server_default=sa.text("'dns_txt'"),
            nullable=False,
        ),
        sa.Column(
            "is_verified",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "scan_cadence",
            sa.Text(),
            server_default=sa.text("'weekly'"),
            nullable=False,
        ),
        sa.Column(
            "preferred_scan_hour_utc",
            sa.Integer(),
            server_default=sa.text("2"),
            nullable=False,
        ),
        sa.Column("next_scan_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_security_score", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "hostname = LOWER(hostname)",
            name=op.f("ck_domains_hostname_lowercase"),
        ),
        sa.CheckConstraint(
            "verification_method IN ('dns_txt', 'http_well_known')",
            name=op.f("ck_domains_verification_method"),
        ),
        sa.CheckConstraint(
            "scan_cadence IN ('manual', 'weekly', 'daily')",
            name=op.f("ck_domains_scan_cadence"),
        ),
        sa.CheckConstraint(
            "preferred_scan_hour_utc BETWEEN 0 AND 23",
            name=op.f("ck_domains_preferred_scan_hour_utc"),
        ),
        sa.CheckConstraint(
            "last_security_score BETWEEN 0 AND 100",
            name=op.f("ck_domains_last_security_score"),
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_domains_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_domains")),
        sa.UniqueConstraint(
            "organization_id",
            "hostname",
            name="uq_domains_org_hostname",
        ),
    )

    op.create_index(
        "idx_domains_due_scans",
        "domains",
        ["next_scan_at"],
        unique=False,
        postgresql_where=sa.text("is_verified = TRUE AND scan_cadence <> 'manual'"),
    )

    # updated_at triggers (Section 4)
    op.execute(
        """
        CREATE TRIGGER trg_orgs_updated
        BEFORE UPDATE ON organizations
        FOR EACH ROW EXECUTE FUNCTION set_updated_at();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_domains_updated
        BEFORE UPDATE ON domains
        FOR EACH ROW EXECUTE FUNCTION set_updated_at();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_domains_updated ON domains;")
    op.execute("DROP TRIGGER IF EXISTS trg_orgs_updated ON organizations;")
    op.drop_index(
        "idx_domains_due_scans",
        table_name="domains",
        postgresql_where=sa.text("is_verified = TRUE AND scan_cadence <> 'manual'"),
    )
    op.drop_table("domains")
    op.drop_table("organization_members")
    op.drop_table("organizations")
    op.execute("DROP FUNCTION IF EXISTS set_updated_at();")
