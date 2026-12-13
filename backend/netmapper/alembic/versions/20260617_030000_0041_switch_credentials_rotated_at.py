"""credentials_rotated_at column on switches.

Revision ID: 0041_switch_creds_rotated_at
Revises: 0040_device_kind
Create Date: 2026-06-17

Original revision id was '0041_switch_credentials_rotated_at' (34 chars).
Renamed to '0041_switch_creds_rotated_at' (28 chars) because Alembic's
default ``alembic_version.version_num`` column is VARCHAR(32). SQLite is
lax about VARCHAR length so the original worked in tests, but Postgres
rejected the UPDATE with StringDataRightTruncation when the container
booted against a live DB. Down-revision is unchanged.

Adds a single nullable DateTime column ``credentials_rotated_at`` to the
``switches`` table. This records the last time the operator explicitly
confirmed that switch credentials have been rotated, enabling the frontend
to show a "> 90 days ago" warning chip without an extra round-trip.

NULL means the operator has never confirmed a rotation (or the switch was
added before this column existed - safe default: show the warning).

Uses ``op.batch_alter_table`` so the migration works on SQLite (test path)
and PostgreSQL (prod path) alike.

Downgrade: drops the column.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0041_switch_creds_rotated_at"
down_revision = "0040_device_kind"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.add_column(
            sa.Column("credentials_rotated_at", sa.DateTime(), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.drop_column("credentials_rotated_at")
