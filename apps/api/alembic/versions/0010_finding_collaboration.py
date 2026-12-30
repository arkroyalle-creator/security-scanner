"""Add finding assignment (assigned_to_user_id) and GUC-RLS finding_comments table.

Revision ID: 0010_finding_collab
Revises: 0009_org_branding
Create Date: 2026-12-30 23:59:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010_finding_collab"
down_revision: str | None = "0009_org_branding"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Nullable team assignee column + tenant-scoped index on findings
    op.add_column(
        "findings",
        sa.Column("assigned_to_user_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_index(
        "ix_findings_org_assignee",
        "findings",
        ["organization_id", "assigned_to_user_id"],
        unique=False,
    )

    # 2. Tenant-scoped remediation discussion threads (finding_comments)
    op.create_table(
        "finding_comments",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("author_user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            name=op.f("fk_finding_comments_organization_id_organizations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_finding_comments_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding_comments")),
    )
    op.create_index(
        "ix_finding_comments_finding_created",
        "finding_comments",
        ["finding_id", "created_at"],
        unique=False,
    )

    # 3. Mandatory GUC Row-Level Security (INV-02, ADR-011) + app_authenticated role grants
    op.execute("ALTER TABLE finding_comments ENABLE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_finding_comments ON finding_comments
            USING (organization_id = current_org_id())
            WITH CHECK (organization_id = current_org_id());
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_authenticated') THEN
                CREATE ROLE app_authenticated NOLOGIN NOBYPASSRLS;
            END IF;
        END $$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA public TO app_authenticated;")
    op.execute("GRANT SELECT, INSERT, DELETE ON finding_comments TO app_authenticated;")


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation_finding_comments ON finding_comments;")
    op.execute("ALTER TABLE finding_comments DISABLE ROW LEVEL SECURITY;")
    op.drop_index("ix_finding_comments_finding_created", table_name="finding_comments")
    op.drop_table("finding_comments")

    op.drop_index("ix_findings_org_assignee", table_name="findings")
    op.drop_column("findings", "assigned_to_user_id")
