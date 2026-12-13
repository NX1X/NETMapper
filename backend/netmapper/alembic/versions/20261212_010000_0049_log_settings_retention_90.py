"""Release prep: LogSetting.retention_days defaults to 90 days, not 30.

Revision ID: 0049_log_settings_retention_90
Revises: 0048_probe_history
Create Date: 2026-12-12

Audit retention resolves from ``NETMAPPER_AUDIT_RETENTION_DAYS``, then
``log_settings.retention_days``, then 90 days. Migration 0017 seeded the
singleton row with 30 days, and the column default was 30. So every
install pruned audit rows after 30 days, not the documented 90, although
no admin chose 30.

Upgrade:
  - Sets the ``retention_days`` server default to ``90``.
  - Changes the seeded row from 30 to 90 only when it is untouched: id 1,
    ``retention_days = 30``, ``updated_by IS NULL`` (PATCH
    /admin/log-settings always sets ``updated_by``), and no
    ``log_settings.update`` audit row that names ``retention_days``. The
    audit check keeps a 30-day value that an admin saved before their user
    was deleted (the FK is ON DELETE SET NULL). Any other saved value is
    left as it is.

Downgrade restores the server default ``30`` and changes the same
untouched row (90, ``updated_by IS NULL``, no audit evidence) back to 30.

Portable across SQLite + Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0049_log_settings_retention_90"
down_revision = "0048_probe_history"
branch_labels = None
depends_on = None

_log_settings = sa.table(
    "log_settings",
    sa.column("id", sa.Integer),
    sa.column("retention_days", sa.Integer),
    sa.column("updated_by", sa.Integer),
)
_audit_log = sa.table(
    "audit_log",
    sa.column("action", sa.String),
    sa.column("context", sa.JSON),
)


def _move_untouched_row(old_days: int, new_days: int) -> None:
    """Change the untouched seed row from ``old_days`` to ``new_days``."""
    admin_saved_retention = sa.exists().where(
        sa.and_(
            _audit_log.c.action == "log_settings.update",
            sa.cast(_audit_log.c.context, sa.Text).like("%retention_days%"),
        )
    )
    op.execute(
        _log_settings.update()
        .where(
            sa.and_(
                _log_settings.c.id == 1,
                _log_settings.c.retention_days == old_days,
                _log_settings.c.updated_by.is_(None),
                ~admin_saved_retention,
            )
        )
        .values(retention_days=new_days)
    )


def upgrade() -> None:
    with op.batch_alter_table("log_settings") as batch_op:
        batch_op.alter_column(
            "retention_days",
            existing_type=sa.Integer(),
            existing_nullable=False,
            server_default="90",
        )
    _move_untouched_row(30, 90)


def downgrade() -> None:
    _move_untouched_row(90, 30)
    with op.batch_alter_table("log_settings") as batch_op:
        batch_op.alter_column(
            "retention_days",
            existing_type=sa.Integer(),
            existing_nullable=False,
            server_default="30",
        )
