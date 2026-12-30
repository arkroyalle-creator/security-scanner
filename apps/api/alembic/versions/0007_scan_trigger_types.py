"""Allow api and github_action values in scan_jobs.trigger_type (ARCHITECTURE.md §4).

Revision ID: 0007_scan_trigger_types
Revises: 0006_asset_http_tls_metadata
Create Date: 2026-12-30 17:15:00+00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007_scan_trigger_types"
down_revision: str | None = "0006_asset_http_tls_metadata"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_scan_jobs_trigger_type"), "scan_jobs", type_="check")
    op.create_check_constraint(
        op.f("ck_scan_jobs_trigger_type"),
        "scan_jobs",
        "trigger_type IN ('manual', 'scheduled', 'ci_webhook', 'api', 'github_action')",
    )


def downgrade() -> None:
    op.execute(
        "UPDATE scan_jobs SET trigger_type = 'ci_webhook' "
        "WHERE trigger_type IN ('api', 'github_action')"
    )
    op.drop_constraint(op.f("ck_scan_jobs_trigger_type"), "scan_jobs", type_="check")
    op.create_check_constraint(
        op.f("ck_scan_jobs_trigger_type"),
        "scan_jobs",
        "trigger_type IN ('manual', 'scheduled', 'ci_webhook')",
    )
