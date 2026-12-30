"""Add risk_accepted_until and suppression_reason to findings with partial expiry index.

Revision ID: 0008_finding_risk_expiry
Revises: 0007_scan_trigger_types
Create Date: 2026-12-30 22:25:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_finding_risk_expiry"
down_revision: str | None = "0007_scan_trigger_types"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("risk_accepted_until", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("suppression_reason", sa.Text(), nullable=True),
    )
    op.create_index(
        "ix_findings_risk_accepted_until",
        "findings",
        ["risk_accepted_until"],
        unique=False,
        postgresql_where=sa.text("risk_accepted_until IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_findings_risk_accepted_until", table_name="findings")
    op.drop_column("findings", "suppression_reason")
    op.drop_column("findings", "risk_accepted_until")
