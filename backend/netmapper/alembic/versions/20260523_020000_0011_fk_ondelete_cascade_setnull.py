"""switches/devices/users FKs: add ON DELETE rules for safe deletion

Before this migration, several FK constraints had no ondelete rule, which
made DELETE statements fail on Postgres whenever the parent row had any
children. The first symptom was DELETE /switches/{id} returning 500 with:

    psycopg.errors.ForeignKeyViolation: update or delete on table
    "switches" violates foreign key constraint
    "scan_schedules_switch_id_fkey" on table "scan_schedules"

This migration fixes ALL such FKs in one shot, choosing the right cascade
behaviour per relationship intent:

  scan_schedules.switch_id      -> ON DELETE CASCADE
       (one schedule per switch; orphans are meaningless)
  neighbors.switch_id            -> ON DELETE CASCADE
       (neighbor rows describe what *this* switch saw; orphans
        carry no useful meaning)
  devices.switch_id              -> ON DELETE SET NULL
       (devices are real-world endpoints; we lose the
        "which switch last saw it" pointer but keep the row)
  device_observation.switch_id   -> ON DELETE SET NULL
       (forensic history that must outlive a switch delete)
  alerts.device_id               -> ON DELETE SET NULL
       (alert record outlives the device it was raised about)
  audit_log.actor_id             -> ON DELETE SET NULL
       (audit log outlives the user account that performed
        the action; actor_username carries the readable identity)

SQLite test path is unaffected: tests use Base.metadata.create_all() which
emits the new shape directly from the updated models. The upgrade/downgrade
SQL here is Postgres-only.

Revision ID: 0011_fk_cascade
Revises: 0010_obs_setnull
Create Date: 2026-05-23 02:00:00 UTC
"""

from __future__ import annotations

from typing import List, Sequence, Tuple, Union

from alembic import op

revision: str = "0011_fk_cascade"
down_revision: Union[str, Sequence[str], None] = "0010_obs_setnull"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# (constraint_name, table_name, column, ref_table, ondelete_for_upgrade)
# The constraint names come from Postgres's autogen pattern when the FK was
# declared inline without an explicit name: <table>_<column>_fkey. Verified
# against the live DB before writing this migration.
_FKS_TO_REWRITE: List[Tuple[str, str, str, str, str]] = [
    (
        "scan_schedules_switch_id_fkey",
        "scan_schedules",
        "switch_id",
        "switches",
        "CASCADE",
    ),
    ("neighbors_switch_id_fkey", "neighbors", "switch_id", "switches", "CASCADE"),
    ("devices_switch_id_fkey", "devices", "switch_id", "switches", "SET NULL"),
    (
        "device_observation_switch_id_fkey",
        "device_observation",
        "switch_id",
        "switches",
        "SET NULL",
    ),
    ("alerts_device_id_fkey", "alerts", "device_id", "devices", "SET NULL"),
    ("audit_log_actor_id_fkey", "audit_log", "actor_id", "users", "SET NULL"),
]


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        # In-memory SQLite tests use Base.metadata.create_all(), which already
        # emits the new shape from the updated models. ALTER on FKs is also
        # awkward on SQLite (the dialect doesn't support DROP CONSTRAINT
        # in-place). No-op here.
        return

    for name, table, column, ref_table, ondelete in _FKS_TO_REWRITE:
        op.drop_constraint(name, table, type_="foreignkey")
        op.create_foreign_key(
            name,
            table,
            ref_table,
            [column],
            ["id"],
            ondelete=ondelete,
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        return

    # Restore the original no-cascade FKs. WARNING: if any rows have been
    # cascade-deleted or SET-NULLed under this migration's behaviour,
    # downgrading does NOT resurrect them - the data is gone. Restoring
    # the constraint shape is a structural rollback, not a data rollback.
    for name, table, column, ref_table, _ondelete in _FKS_TO_REWRITE:
        op.drop_constraint(name, table, type_="foreignkey")
        op.create_foreign_key(
            name,
            table,
            ref_table,
            [column],
            ["id"],
        )
