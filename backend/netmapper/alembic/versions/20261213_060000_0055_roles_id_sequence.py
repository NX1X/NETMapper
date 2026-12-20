"""Move the roles.id sequence past the seeded system roles.

Revision ID: 0055_roles_id_sequence
Revises: 0054_obs_default_partition
Create Date: 2026-12-13

Migration 0031 inserted the system roles admin, operator and viewer with
the explicit ids 1, 2 and 3. On PostgreSQL an explicit id does not advance
the sequence behind ``roles.id``, so the next role created without an id
(a custom role, from an extension) got id 1 and failed with a duplicate key.
The first three tries failed that way.

Upgrade (PostgreSQL only; SQLite takes max(id) + 1 by itself):
  - Sets the sequence so the next id is max(roles.id) + 1. Running it again
    is safe.

Downgrade does nothing: a sequence ahead of the data is harmless.
"""

from __future__ import annotations

from alembic import op

revision = "0055_roles_id_sequence"
down_revision = "0054_obs_default_partition"
branch_labels = None
depends_on = None

# setval(seq, n, true): the next nextval() returns n + 1. COALESCE covers an
# empty table (next id 1).
SYNC_SQL = """
    SELECT setval(
        pg_get_serial_sequence('public.roles', 'id'),
        COALESCE((SELECT max(id) FROM public.roles), 0) + 1,
        false
    )
    WHERE pg_get_serial_sequence('public.roles', 'id') IS NOT NULL
"""


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute(SYNC_SQL)


def downgrade() -> None:
    pass
