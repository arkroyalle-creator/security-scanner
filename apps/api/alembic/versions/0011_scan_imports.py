"""Add external scan import provenance columns (source, engagement_ref) to scan_jobs.

Revision ID: 0011_scan_imports
Revises: 0010_finding_collab
Create Date: 2027-01-01 00:35:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_scan_imports"
down_revision: str | None = "0010_finding_collab"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scan_jobs",
        sa.Column(
            "source",
            sa.String(length=32),
            server_default=sa.text("'scanner'"),
            nullable=False,
        ),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("engagement_ref", sa.String(length=160), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_scan_jobs_source"),
        "scan_jobs",
        "source IN ('scanner', 'import_sarif', 'import_nuclei')",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_scan_jobs_source"), "scan_jobs", type_="check")
    op.drop_column("scan_jobs", "engagement_ref")
    op.drop_column("scan_jobs", "source")
