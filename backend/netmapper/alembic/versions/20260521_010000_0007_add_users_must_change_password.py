"""add users.must_change_password column

Adds a boolean flag indicating the user MUST change their password before
any non-/auth/* endpoint will accept the token. ``create_admin.py`` sets
this to ``True`` for newly-bootstrapped admins so the operator cannot
ship a deployment that runs forever on whatever password was typed at
``docker compose exec backend python create_admin.py``.

The server default is ``false`` so existing rows in older deployments
keep working unchanged - the gate only fires on rows where the column is
explicitly set to ``true`` (by ``create_admin.py``, or by a future admin
endpoint that pins a forgotten user).

Engine portability: ``op.add_column`` with a ``server_default`` is plain
DDL that SQLite and PostgreSQL both accept (SQLite requires the default
when adding a NOT NULL column to an existing table, which is exactly what
we do here). No partition / dialect-specific handling needed.

Revision ID: 0007_must_change_password
Revises: 0006_widen_scan_id
Create Date: 2026-05-21
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0007_must_change_password"
down_revision: Union[str, Sequence[str], None] = "0006_widen_scan_id"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add the must_change_password column to users.

    NOT NULL + server_default=false so:
    * SQLite is happy (ADD COLUMN ... NOT NULL needs a default on SQLite).
    * Existing rows transparently get ``false`` (no forced rotation for
      users that pre-date this migration).
    """
    op.add_column(
        "users",
        sa.Column(
            "must_change_password",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )


def downgrade() -> None:
    """Drop the column. Lossy if rows had must_change_password=true."""
    op.drop_column("users", "must_change_password")
