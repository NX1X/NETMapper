"""notification_channels: add quiet_hours_start/end; create alert_deliveries table

Adds:
  - notification_channels.quiet_hours_start  String nullable  ("HH:MM" 24h)
  - notification_channels.quiet_hours_end    String nullable  ("HH:MM" 24h)
  - alert_deliveries table (new; per-attempt delivery audit)

``alert_deliveries`` schema:
  id             PK
  alert_id       FK -> alerts.id  ON DELETE CASCADE
  channel_id     FK -> notification_channels.id  ON DELETE SET NULL
  attempted_at   DateTime indexed
  status         String  ("delivered" / "failed" / "skipped")
  error_message  Text nullable
  latency_ms     Integer nullable

Engine portability:
  * SQLite: batch mode handles ALTER TABLE; CREATE TABLE is plain DDL.
  * Postgres: standard ADD COLUMN + CREATE TABLE.

Reversible: downgrade drops the table and the two columns.

Revision ID: 0014_channel_quiet_delivery
Revises: 0013_alert_throttle_user_email
Create Date: 2026-05-24 03:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0014_channel_quiet_delivery"
down_revision: Union[str, Sequence[str], None] = "0013_alert_throttle_user_email"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # notification_channels: quiet hours window
    with op.batch_alter_table("notification_channels") as batch_op:
        batch_op.add_column(sa.Column("quiet_hours_start", sa.String(), nullable=True))
        batch_op.add_column(sa.Column("quiet_hours_end", sa.String(), nullable=True))

    # alert_deliveries: new per-attempt audit table
    op.create_table(
        "alert_deliveries",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("channel_id", sa.Integer(), nullable=True),
        sa.Column("attempted_at", sa.DateTime(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["notification_channels.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_alert_deliveries_id"), "alert_deliveries", ["id"], unique=False
    )
    op.create_index(
        op.f("ix_alert_deliveries_alert_id"),
        "alert_deliveries",
        ["alert_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_alert_deliveries_channel_id"),
        "alert_deliveries",
        ["channel_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_alert_deliveries_attempted_at"),
        "alert_deliveries",
        ["attempted_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_alert_deliveries_status"),
        "alert_deliveries",
        ["status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_alert_deliveries_status"), table_name="alert_deliveries")
    op.drop_index(
        op.f("ix_alert_deliveries_attempted_at"), table_name="alert_deliveries"
    )
    op.drop_index(op.f("ix_alert_deliveries_channel_id"), table_name="alert_deliveries")
    op.drop_index(op.f("ix_alert_deliveries_alert_id"), table_name="alert_deliveries")
    op.drop_index(op.f("ix_alert_deliveries_id"), table_name="alert_deliveries")
    op.drop_table("alert_deliveries")

    with op.batch_alter_table("notification_channels") as batch_op:
        batch_op.drop_column("quiet_hours_end")
        batch_op.drop_column("quiet_hours_start")
