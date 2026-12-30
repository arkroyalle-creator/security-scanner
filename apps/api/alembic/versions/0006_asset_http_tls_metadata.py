"""Add nullable HTTP and TLS metadata columns to assets for EASM inventory.

Revision ID: 0006_asset_http_tls_metadata
Revises: 0005_api_keys_purge_heartbeat
Create Date: 2026-12-30 17:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_asset_http_tls_metadata"
down_revision: str | None = "0005_api_keys_purge_heartbeat"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("http_status", sa.Integer(), nullable=True))
    op.add_column("assets", sa.Column("page_title", sa.Text(), nullable=True))
    op.add_column("assets", sa.Column("tls_issuer", sa.Text(), nullable=True))
    op.add_column(
        "assets",
        sa.Column("tls_expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("assets", "tls_expires_at")
    op.drop_column("assets", "tls_issuer")
    op.drop_column("assets", "page_title")
    op.drop_column("assets", "http_status")
