"""Add white-label Agency branding columns to organizations.

Revision ID: 0009_org_branding
Revises: 0008_finding_risk_expiry
Create Date: 2026-12-30 23:25:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_org_branding"
down_revision: str | None = "0008_finding_risk_expiry"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column("brand_display_name", sa.String(length=80), nullable=True),
    )
    op.add_column(
        "organizations",
        sa.Column("brand_primary_color", sa.String(length=7), nullable=True),
    )
    op.add_column(
        "organizations",
        sa.Column("brand_logo_data_uri", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("organizations", "brand_logo_data_uri")
    op.drop_column("organizations", "brand_primary_color")
    op.drop_column("organizations", "brand_display_name")
