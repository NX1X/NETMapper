"""add target_all_switches to scan_schedules + welcome_seen to users

``scan_schedules.target_all_switches`` - Boolean flag that, when
True, causes the schedule to scan ALL non-deleted switches on each fire
instead of a single named switch. When True, ``switch_id`` MUST be NULL;
when False, ``switch_id`` MUST be NOT NULL (XOR enforced in application
code and documented on the CheckConstraint in the ORM model).

``users.welcome_seen`` - Boolean flag that the
frontend flips to True the first time the user dismisses the "welcome"
onboarding modal. Used by GET /me/welcome-status + POST /me/welcome-seen.

Schema changes:

  scan_schedules (ALTER TABLE via batch_alter - SQLite friendly):
    target_all_switches  Boolean NOT NULL DEFAULT FALSE

  users (ALTER TABLE via batch_alter - SQLite friendly):
    welcome_seen  Boolean NOT NULL DEFAULT FALSE

No new tables. No index changes beyond what SQLAlchemy creates for the
Boolean columns (none - Boolean columns in these tables are not individually
indexed; they appear in WHERE clauses on small-enough row counts that a
full-table scan is faster).

Engine portability: ``batch_alter_table`` is SQLite and Postgres compatible.
``server_default=sa.text("false")`` renders as the string literal ``false``
on Postgres and as ``0`` on SQLite (both correct for a BOOLEAN NOT NULL).

Revision ID: 0025_target_all_and_welcome_seen
Revises: 0024_user_totp
Create Date: 2026-05-28 03:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0025_target_all_and_welcome_seen"
down_revision: Union[str, Sequence[str], None] = "0024_user_totp"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- scan_schedules ---
    # Adds target_all_switches (new column) and changes switch_id
    # to nullable so an all-switches schedule can exist without a named switch.
    # batch_alter_table re-creates the table on SQLite (required to change
    # column nullability there) and issues ALTER TABLE on Postgres.
    with op.batch_alter_table("scan_schedules") as batch_op:
        batch_op.add_column(
            sa.Column(
                "target_all_switches",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        # Make switch_id nullable so target_all_switches=True rows can omit it.
        batch_op.alter_column(
            "switch_id",
            existing_type=sa.Integer(),
            nullable=True,
        )

    # --- users: add welcome_seen ---
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column(
                "welcome_seen",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )


def downgrade() -> None:
    # --- users: drop welcome_seen ---
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("welcome_seen")

    # --- scan_schedules: reverse the target_all_switches changes ---
    # Note: existing target_all_switches=True rows (switch_id IS NULL) would
    # violate the NOT NULL constraint we're restoring. Callers should ensure
    # no such rows exist before downgrading, or the batch_alter will fail.
    with op.batch_alter_table("scan_schedules") as batch_op:
        batch_op.alter_column(
            "switch_id",
            existing_type=sa.Integer(),
            nullable=False,
        )
        batch_op.drop_column("target_all_switches")
