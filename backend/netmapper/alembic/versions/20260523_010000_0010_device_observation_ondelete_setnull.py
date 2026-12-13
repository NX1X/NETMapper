"""device_observation.device_id: nullable + ON DELETE SET NULL

The DeviceObservation table is documented (database.py docstring) as an
append-only forensic history that must outlive a deleted
Device row. Before this migration the FK had:
    device_id  INTEGER  NOT NULL  REFERENCES devices(id)   -- no ondelete rule
which meant any DELETE on devices (single-row OR bulk) failed on Postgres
with `ForeignKeyViolation` the moment that device had any observations.

This migration:
  1) drops the existing FK constraint
  2) makes the column nullable (the snapshot columns - mac_address, switch_id,
     port, vlan, ip_address, observed_at - already carry the forensic data,
     so device_id going to NULL doesn't lose any history)
  3) re-creates the FK with `ON DELETE SET NULL`

After this, deleting a Device sets device_id=NULL on every observation that
referenced it; the observation rows themselves are preserved.

downgrade() restores the original NOT NULL + no-cascade shape. Beware: if
any observations have device_id=NULL when the downgrade runs, Postgres
will reject the NOT NULL change. That's the right behaviour - downgrading
past this migration on a database with orphaned observations would lose
information.

Revision ID: 0010_obs_setnull
Revises: 0009_force_rotate_legacy
Create Date: 2026-05-23 01:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0010_obs_setnull"
down_revision: Union[str, Sequence[str], None] = "0009_force_rotate_legacy"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# The constraint name comes from Postgres's autogen pattern when the FK was
# declared inline on the column without an explicit name:
#   <table>_<column>_fkey
# Verified against the live DB before writing this migration.
_FK_NAME = "device_observation_device_id_fkey"


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    # SQLite cannot ALTER constraints in place. The test suite uses in-memory
    # SQLite and creates the schema via Base.metadata.create_all(); the
    # model already declares the new shape, so create_all() emits the right
    # schema. Therefore on SQLite this migration is a no-op. On Postgres
    # (production) we do the actual ALTER work.
    if dialect == "sqlite":
        return

    # Postgres: drop + recreate the FK with the new cascade behaviour, and
    # relax the NOT NULL on the column. Doing it in a single ALTER TABLE
    # keeps the metadata transaction-consistent.
    op.drop_constraint(_FK_NAME, "device_observation", type_="foreignkey")
    op.alter_column(
        "device_observation",
        "device_id",
        existing_type=sa.Integer(),
        nullable=True,
    )
    op.create_foreign_key(
        _FK_NAME,
        "device_observation",
        "devices",
        ["device_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "sqlite":
        return

    # Restore the original NOT NULL + no-ondelete shape. If any observations
    # have device_id=NULL the ALTER ... SET NOT NULL will reject - that's
    # the correct safeguard; downgrading past this migration on data that
    # has already used the SET NULL behaviour would lose information.
    op.drop_constraint(_FK_NAME, "device_observation", type_="foreignkey")
    op.alter_column(
        "device_observation",
        "device_id",
        existing_type=sa.Integer(),
        nullable=False,
    )
    op.create_foreign_key(
        _FK_NAME,
        "device_observation",
        "devices",
        ["device_id"],
        ["id"],
    )
