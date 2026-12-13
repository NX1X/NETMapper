"""widen scan_id to BIGINT on scan_history + device_observation

`scan_id` is minted in ``main.py`` as ``int(time.time() * 1000)`` - a
13-digit millisecond-precision epoch (e.g. ``1779336053834``). The
original schema declared the column as ``Integer``, which becomes
``INT4`` on PostgreSQL with a max value of 2,147,483,647 (~2.1e9).
The first real scan against a Postgres deployment overflowed the type:

    psycopg.errors.NumericValueOutOfRange: integer out of range
    INSERT INTO scan_history (scan_id, ...) VALUES (1779336053834, ...)

SQLite masked the bug because its ``INTEGER`` is dynamic-width 8-byte
affinity (effectively BIGINT for any value), so tests passed.

Two columns are affected:

* ``scan_history.scan_id`` (Alembic 0005, migration ``add_scheduler``)
* ``device_observation.scan_id`` (Alembic 0003, migration
  ``add_device_observation``)

On PostgreSQL, both are widened in place with ``ALTER COLUMN ... TYPE
BIGINT``. Both columns hold values that already fit in INT4 *or* are
empty, so the cast is lossless. For the partitioned
``device_observation`` table, the ALTER on the partitioned root
cascades to every child partition automatically (Postgres requirement
for partitioned-by-RANGE tables: schema changes propagate to leaves).

On SQLite the on-disk representation never changed (variable-width
integers were always large enough); we still run ``batch_alter_table``
so the declared schema matches the model and so future Alembic
``autogenerate`` runs do not see a phantom diff. Existing rows survive
the batch table-recreate verbatim.

Revision ID: 0006_widen_scan_id
Revises: 0005_add_scheduler
Create Date: 2026-05-21
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006_widen_scan_id"
down_revision: Union[str, Sequence[str], None] = "0005_add_scheduler"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Widen ``scan_id`` from INT4 to INT8 on the two affected tables."""
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "postgresql":
        # ALTER on the partitioned root cascades to child partitions.
        # ``USING scan_id::bigint`` keeps the cast explicit even though
        # int->bigint is implicit on Postgres; documents intent and is
        # required if the column ever held NULLs of a non-int type.
        op.execute(
            "ALTER TABLE scan_history "
            "ALTER COLUMN scan_id TYPE BIGINT USING scan_id::bigint;"
        )
        op.execute(
            "ALTER TABLE device_observation "
            "ALTER COLUMN scan_id TYPE BIGINT USING scan_id::bigint;"
        )
    elif dialect == "sqlite":
        # SQLite can't ALTER COLUMN TYPE; batch_alter_table recreates the
        # table with the new schema. Values are copied verbatim - SQLite's
        # dynamic-width INTEGER already held them losslessly.
        with op.batch_alter_table("scan_history") as batch_op:
            batch_op.alter_column(
                "scan_id",
                existing_type=sa.Integer(),
                type_=sa.BigInteger(),
                existing_nullable=False,
            )
        with op.batch_alter_table("device_observation") as batch_op:
            batch_op.alter_column(
                "scan_id",
                existing_type=sa.Integer(),
                type_=sa.BigInteger(),
                existing_nullable=True,
            )
    else:
        # Generic ALTER COLUMN path for any other engine SQLAlchemy supports.
        op.alter_column(
            "scan_history",
            "scan_id",
            existing_type=sa.Integer(),
            type_=sa.BigInteger(),
            existing_nullable=False,
        )
        op.alter_column(
            "device_observation",
            "scan_id",
            existing_type=sa.Integer(),
            type_=sa.BigInteger(),
            existing_nullable=True,
        )


def downgrade() -> None:
    """Narrow ``scan_id`` back to INT4.

    Downgrade is LOSSY by definition: any row written after the upgrade
    can hold a scan_id larger than INT4_MAX (2,147,483,647) and the
    narrowing ALTER will fail on Postgres for those rows. Operators
    MUST verify the data fits before downgrading:

        SELECT MAX(scan_id) FROM scan_history;
        SELECT MAX(scan_id) FROM device_observation;

    Both must be <= 2147483647 for the downgrade to succeed.
    """
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "postgresql":
        op.execute(
            "ALTER TABLE device_observation "
            "ALTER COLUMN scan_id TYPE INTEGER USING scan_id::integer;"
        )
        op.execute(
            "ALTER TABLE scan_history "
            "ALTER COLUMN scan_id TYPE INTEGER USING scan_id::integer;"
        )
    elif dialect == "sqlite":
        with op.batch_alter_table("device_observation") as batch_op:
            batch_op.alter_column(
                "scan_id",
                existing_type=sa.BigInteger(),
                type_=sa.Integer(),
                existing_nullable=True,
            )
        with op.batch_alter_table("scan_history") as batch_op:
            batch_op.alter_column(
                "scan_id",
                existing_type=sa.BigInteger(),
                type_=sa.Integer(),
                existing_nullable=False,
            )
    else:
        op.alter_column(
            "device_observation",
            "scan_id",
            existing_type=sa.BigInteger(),
            type_=sa.Integer(),
            existing_nullable=True,
        )
        op.alter_column(
            "scan_history",
            "scan_id",
            existing_type=sa.BigInteger(),
            type_=sa.Integer(),
            existing_nullable=False,
        )
