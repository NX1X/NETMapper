"""Add a DEFAULT partition to device_observation.

Revision ID: 0054_obs_default_partition
Revises: 0053_audit_log_append_only
Create Date: 2026-12-13

On PostgreSQL ``device_observation`` is ``PARTITION BY RANGE (observed_at)``.
Migration 0003 created only two monthly partitions: the month it ran in and
the next one. Nothing creates later months, so from the third month on every
scan that writes an observation failed with "no partition of relation
device_observation found for row", and the scan was rolled back.

Upgrade (PostgreSQL only; SQLite has a plain table):
  - Creates ``device_observation_default`` as the DEFAULT partition. Rows
    outside every monthly partition go there. The two monthly partitions
    from 0003 stay as they are.
  - Skips the step when the table is not partitioned or a default partition
    already exists, so running it twice is safe.

Note for a later retention job: a new monthly partition cannot be attached
while the default partition holds rows for that month; move those rows
first.

Downgrade drops the default partition and the rows in it.
"""

from __future__ import annotations

from alembic import op

revision = "0054_obs_default_partition"
down_revision = "0053_audit_log_append_only"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1
                  FROM pg_partitioned_table p
                 WHERE p.partrelid = to_regclass('public.device_observation')
            ) AND NOT EXISTS (
                SELECT 1
                  FROM pg_partitioned_table p
                 WHERE p.partrelid = to_regclass('public.device_observation')
                   AND p.partdefid <> 0
            ) THEN
                CREATE TABLE public.device_observation_default
                    PARTITION OF public.device_observation DEFAULT;
            END IF;
        END
        $$;
        """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute("DROP TABLE IF EXISTS public.device_observation_default")
