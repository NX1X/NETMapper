"""alert_rule: add throttle_per_minute; user: add email + last_login_at

Adds:
  - alert_rules.throttle_per_minute  Integer nullable  (null = no throttle)
  - users.email                      String  nullable
  - users.last_login_at              DateTime nullable

``alert_rules.severity`` already exists in the model (it was shipped in the
baseline migration 0001) so this migration does NOT add it again.

Engine portability:
  * SQLite: batch mode (render_as_batch=True in env.py) rewrites tables.
  * Postgres: plain ADD COLUMN statements; no server_default needed for
    nullable columns.

Reversible: downgrade drops all three columns.

Revision ID: 0013_alert_throttle_user_email
Revises: 0012_scan_history_progress
Create Date: 2026-05-24 02:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0013_alert_throttle_user_email"
down_revision: Union[str, Sequence[str], None] = "0012_scan_history_progress"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # alert_rules: add throttle_per_minute
    with op.batch_alter_table("alert_rules") as batch_op:
        batch_op.add_column(
            sa.Column("throttle_per_minute", sa.Integer(), nullable=True)
        )

    # users: add email + last_login_at
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(sa.Column("email", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("last_login_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("last_login_at")
        batch_op.drop_column("email")

    with op.batch_alter_table("alert_rules") as batch_op:
        batch_op.drop_column("throttle_per_minute")
