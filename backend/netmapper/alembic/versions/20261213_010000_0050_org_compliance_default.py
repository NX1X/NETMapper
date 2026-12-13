"""organization_settings.compliance_mode defaults to none, without quotes.

Revision ID: 0050_org_compliance_default
Revises: 0049_log_settings_retention_90
Create Date: 2026-12-13

Migration 0036 added ``compliance_mode`` with ``server_default="'none'"``.
Alembic and SQLAlchemy quote a plain string server default themselves, so
the database default became the 6-character string ``'none'``, quotes
included. The existing singleton row got that value when the column was
added, and ``GET /organization`` returned ``"compliance_mode": "'none'"``.

Upgrade:
  - Sets the ``compliance_mode`` server default to ``none``.
  - Changes every row that holds the quoted value ``'none'`` to ``none``.

Downgrade restores the 0036 server default (``'none'`` with quotes). It
does not write the quoted value back into rows: that value was never valid
for the API, and ``none`` is what 0036 meant to store.

Portable across SQLite + Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0050_org_compliance_default"
down_revision = "0049_log_settings_retention_90"
branch_labels = None
depends_on = None

QUOTED_NONE = "'none'"

_organization_settings = sa.table(
    "organization_settings",
    sa.column("compliance_mode", sa.String),
)


def upgrade() -> None:
    with op.batch_alter_table("organization_settings") as batch_op:
        batch_op.alter_column(
            "compliance_mode",
            existing_type=sa.String(16),
            existing_nullable=True,
            server_default="none",
        )
    op.execute(
        _organization_settings.update()
        .where(_organization_settings.c.compliance_mode == QUOTED_NONE)
        .values(compliance_mode="none")
    )


def downgrade() -> None:
    with op.batch_alter_table("organization_settings") as batch_op:
        batch_op.alter_column(
            "compliance_mode",
            existing_type=sa.String(16),
            existing_nullable=True,
            server_default=QUOTED_NONE,
        )
