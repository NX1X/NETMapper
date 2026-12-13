"""Four organization compliance fields.

Revision ID: 0037_org_compliance_fields
Revises: 0036_org_management
Create Date: 2026-06-12
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0037_org_compliance_fields"
down_revision = "0036_org_management"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("organization_settings") as batch_op:
        batch_op.add_column(
            sa.Column("audit_log_external_archive_url", sa.String(500), nullable=True)
        )
        batch_op.add_column(
            sa.Column("data_residency_region", sa.String(32), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "legal_hold_active",
                sa.Boolean(),
                nullable=False,
                server_default="false",
            )
        )
        batch_op.add_column(
            sa.Column(
                "data_export_format",
                sa.String(16),
                nullable=False,
                server_default="json",
            )
        )

    # Seed the existing single row so it reflects the defaults.
    op.execute(
        "UPDATE organization_settings "
        "SET legal_hold_active = false, data_export_format = 'json' "
        "WHERE id = 1"
    )


def downgrade() -> None:
    with op.batch_alter_table("organization_settings") as batch_op:
        for col in (
            "audit_log_external_archive_url",
            "data_residency_region",
            "legal_hold_active",
            "data_export_format",
        ):
            batch_op.drop_column(col)
