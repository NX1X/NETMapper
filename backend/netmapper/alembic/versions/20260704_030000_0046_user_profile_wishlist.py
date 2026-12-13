"""User profile wishlist columns.

Revision ID: 0046_user_profile_wishlist
Revises: 0045_seed_pilot_eula_privacy
Create Date: 2026-07-04

Adds the remaining wishlist columns to the users table:

  - Org context: department, team, location, employee_id
  - Preferences: timezone (IANA), locale (BCP-47), theme
  - Security metadata: failed_login_count, locked_until

Notes:
  - No manager_user_id FK yet (deferred; needs approval-flow scope).
  - No avatar upload (only avatar_url from migration 0044 is supported).
  - display_name is NOT stored - it is computed on read in the User
    Pydantic response (first_name + " " + last_name, else username).
  - failed_login_count / locked_until are ADDED (columns) but not yet
    enforced by the login handler.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0046_user_profile_wishlist"
down_revision = "0045_seed_pilot_eula_privacy"
branch_labels = None
depends_on = None


_NEW_COLUMNS = (
    ("department", sa.String(length=128), True, None),
    ("team", sa.String(length=128), True, None),
    ("location", sa.String(length=128), True, None),
    ("employee_id", sa.String(length=64), True, None),
    ("timezone", sa.String(length=64), True, None),
    ("locale", sa.String(length=16), True, None),
    ("theme", sa.String(length=16), True, None),
    ("failed_login_count", sa.Integer(), False, "0"),
    ("locked_until", sa.DateTime(), True, None),
)


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        for name, coltype, nullable, server_default in _NEW_COLUMNS:
            kwargs: dict = {"nullable": nullable}
            if server_default is not None:
                kwargs["server_default"] = server_default
            batch_op.add_column(sa.Column(name, coltype, **kwargs))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        for name, *_ in _NEW_COLUMNS:
            batch_op.drop_column(name)
