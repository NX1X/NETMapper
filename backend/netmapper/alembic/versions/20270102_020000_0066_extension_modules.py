"""Add the ``extension_modules`` table and store the extension seed mode.

Revision ID: 0066_extension_modules
Revises: 0065_license_tables_cleanup
Create Date: 2027-01-02

``extension_modules`` holds the on/off state of each extension (see
``netmapper.extension_state``).

Upgrade:

* Creates the table, empty.
* Writes the ``system_settings`` row ``extension_seed_mode``: ``upgrade`` if
  ``users`` has a row, else ``fresh``. It decides the state of an extension
  that Core sees for the first time. The first state sync changes
  ``upgrade`` to ``fresh``.

Downgrade:

* Drops the table and the ``system_settings`` row. The on/off state is lost.

Portable across SQLite and Postgres.
"""

from __future__ import annotations

from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "0066_extension_modules"
down_revision = "0065_license_tables_cleanup"
branch_labels = None
depends_on = None

_SEED_MODE_KEY = "extension_seed_mode"

_system_settings = sa.table(
    "system_settings",
    sa.column("key", sa.String),
    sa.column("value", sa.String),
    sa.column("updated_at", sa.DateTime),
)


def _delete_seed_mode() -> None:
    op.execute(
        _system_settings.delete().where(_system_settings.c.key == _SEED_MODE_KEY)
    )


def upgrade() -> None:
    op.create_table(
        "extension_modules",
        sa.Column("id", sa.String(39), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("enabled_by", sa.Integer(), nullable=True),
        sa.Column("changed_at", sa.DateTime(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_version", sa.String(255), nullable=False),
        sa.Column("interface", sa.String(16), nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.ForeignKeyConstraint(["enabled_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )

    has_users = (
        op.get_bind()
        .execute(sa.select(sa.literal(1)).select_from(sa.table("users")).limit(1))
        .first()
        is not None
    )
    _delete_seed_mode()
    op.execute(
        _system_settings.insert().values(
            key=_SEED_MODE_KEY,
            value="upgrade" if has_users else "fresh",
            updated_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
    )


def downgrade() -> None:
    _delete_seed_mode()
    op.drop_table("extension_modules")
