"""alerts.alert_rule_id: ON DELETE SET NULL.

Revision ID: 0056_alerts_rule_fk_setnull
Revises: 0055_roles_id_sequence
Create Date: 2026-12-13

The baseline schema (0001) created ``alerts.alert_rule_id`` as a foreign key
to ``alert_rules.id`` with no ON DELETE rule, and migration 0011 did not
include it. PostgreSQL therefore refused to delete an alert rule that had
fired at least once, and ``DELETE /alert-rules/{id}`` returned 500:

    psycopg.errors.ForeignKeyViolation: update or delete on table
    "alert_rules" violates foreign key constraint
    "alerts_alert_rule_id_fkey" on table "alerts"

An alert records something that happened, so it must outlive its rule, the
same way it outlives a deleted device (``alerts.device_id`` is ON DELETE SET
NULL since 0011). The title, message and context columns keep the story.

Upgrade (PostgreSQL only): recreate the constraint with ON DELETE SET NULL.
SQLite is skipped like in 0011: SQLite databases are built by
``create_all()`` from the models, which already carry the new rule, and
SQLite cannot alter a foreign key in place.

Downgrade: restore the constraint without an ON DELETE rule. This is a
structural rollback only; alerts whose rule was deleted keep a NULL
``alert_rule_id``.
"""

from __future__ import annotations

from alembic import op

revision = "0056_alerts_rule_fk_setnull"
down_revision = "0055_roles_id_sequence"
branch_labels = None
depends_on = None

_NAME = "alerts_alert_rule_id_fkey"


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.drop_constraint(_NAME, "alerts", type_="foreignkey")
    op.create_foreign_key(
        _NAME,
        "alerts",
        "alert_rules",
        ["alert_rule_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.drop_constraint(_NAME, "alerts", type_="foreignkey")
    op.create_foreign_key(
        _NAME,
        "alerts",
        "alert_rules",
        ["alert_rule_id"],
        ["id"],
    )
