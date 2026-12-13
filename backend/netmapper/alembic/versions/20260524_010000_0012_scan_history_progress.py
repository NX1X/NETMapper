"""scan_history: add switches_done progress column

Adds a ``switches_done`` INTEGER column to ``scan_history`` so clients can
poll ``GET /scans/{scan_id}`` for live progress before the full scan
completes.  The column is incremented once per switch after each switch
finishes (success or failure) and committed immediately, so the value is
always monotonically increasing during a running scan.

``server_default='0'`` handles the backfill of any rows that already exist
in the table before this migration runs.  We do NOT drop the server_default
afterwards - SQLAlchemy's ``Column(default=0)`` takes over for new rows
inserted through the ORM, while the server_default continues to protect
any raw-SQL inserts that omit the column (harmless, belt-and-suspenders).

Engine portability:

* **SQLite** - uses Alembic batch mode (``render_as_batch=True`` in env.py)
  which rewrites the table.  The SQLite test suite uses
  ``Base.metadata.create_all`` so it picks up the new column from the
  ORM definition without running this migration.
* **Postgres** - plain ``ADD COLUMN`` with a server_default then
  ``ALTER COLUMN SET DEFAULT 0`` is the canonical pattern; we just add the
  column and let the server_default do the backfill in one DDL statement.

Reversible: downgrade drops the column.  Existing rows lose the
``switches_done`` value (which was always a transient progress signal,
not application data).

Revision ID: 0012_scan_history_progress
Revises: 0011_fk_cascade
Create Date: 2026-05-24 01:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0012_scan_history_progress"
down_revision: Union[str, Sequence[str], None] = "0011_fk_cascade"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # render_as_batch in env.py handles SQLite's lack of inline ALTER TABLE.
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.add_column(
            sa.Column(
                "switches_done",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("scan_history") as batch_op:
        batch_op.drop_column("switches_done")
