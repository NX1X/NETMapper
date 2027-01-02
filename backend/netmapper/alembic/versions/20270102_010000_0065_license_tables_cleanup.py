"""Remove the unused license tables and the ``license:manage`` permission.

Revision ID: 0065_license_tables_cleanup
Revises: 0064_ssh_profile_default
Create Date: 2027-01-02

Migration 0029 created ``license_records`` and ``license_check_attempts``.
Core has no model for them and never reads or writes them. Migration 0031
gave the ``license:manage`` permission to the admin role. No route checks
it.

Upgrade:

* Both tables are dropped only when both exist and both are empty. If one
  of them holds a row, both stay as they are. Data is never dropped. The
  migration log says that they were kept.
* Every ``role_permissions`` row with the key ``license:manage`` is
  deleted, for built-in and custom roles.

Downgrade:

* A table that the upgrade dropped is created again, empty, with the schema
  of migration 0029. A table that was kept is not changed.
* The ``license:manage`` rows are not restored. The database does not
  record which custom roles had the key, and nothing checks it.

Portable across SQLite and Postgres.
"""

from __future__ import annotations

import logging

import sqlalchemy as sa
from alembic import op

revision = "0065_license_tables_cleanup"
down_revision = "0064_ssh_profile_default"
branch_labels = None
depends_on = None

logger = logging.getLogger("alembic.runtime.migration")


def _has_rows(table_name: str) -> bool:
    query = sa.select(sa.literal(1)).select_from(sa.table(table_name)).limit(1)
    return op.get_bind().execute(query).first() is not None


def _drop_unused_tables() -> None:
    inspector = sa.inspect(op.get_bind())
    names = ("license_check_attempts", "license_records")
    present = [name for name in names if inspector.has_table(name)]
    if len(present) != len(names):
        if present:
            logger.warning("Kept %s: the other table is missing.", present[0])
        return
    if any(_has_rows(name) for name in names):
        logger.warning(
            "Kept license_records and license_check_attempts: they hold data."
        )
        return
    # license_check_attempts has the foreign key, so it goes first.
    for name in names:
        op.drop_table(name)


def upgrade() -> None:
    _drop_unused_tables()
    role_permissions = sa.table("role_permissions", sa.column("permission_key"))
    op.execute(
        role_permissions.delete().where(
            role_permissions.c.permission_key == "license:manage"
        )
    )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    has_records = inspector.has_table("license_records")
    has_attempts = inspector.has_table("license_check_attempts")

    if not has_records:
        op.create_table(
            "license_records",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("license_jwt_text", sa.Text(), nullable=True),
            sa.Column("keygen_license_id", sa.String(128), nullable=True),
            sa.Column("customer_name", sa.String(200), nullable=True),
            sa.Column("tier", sa.String(64), nullable=True),
            sa.Column("max_switches", sa.Integer(), nullable=True),
            sa.Column("features_json", sa.Text(), nullable=True),
            sa.Column("activated_at", sa.DateTime(), nullable=True),
            sa.Column("expires_at", sa.DateTime(), nullable=True),
            sa.Column("last_online_check_at", sa.DateTime(), nullable=True),
            sa.Column("last_online_check_status", sa.String(32), nullable=True),
            sa.Column("revoked_at", sa.DateTime(), nullable=True),
            sa.Column(
                "is_current",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("FALSE"),
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_license_records_id", "license_records", ["id"])
        op.create_index(
            "ix_license_records_is_current", "license_records", ["is_current"]
        )

    if not has_attempts:
        op.create_table(
            "license_check_attempts",
            sa.Column("id", sa.Integer(), nullable=False),
            sa.Column("license_record_id", sa.Integer(), nullable=True),
            sa.Column("attempted_at", sa.DateTime(), nullable=True),
            sa.Column("source", sa.String(32), nullable=True),
            sa.Column(
                "online",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("FALSE"),
            ),
            sa.Column(
                "success",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("FALSE"),
            ),
            sa.Column("response_summary", sa.String(500), nullable=True),
            sa.ForeignKeyConstraint(
                ["license_record_id"],
                ["license_records.id"],
                ondelete="SET NULL",
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            "ix_license_check_attempts_id", "license_check_attempts", ["id"]
        )
        op.create_index(
            "ix_license_check_attempts_license_record_id",
            "license_check_attempts",
            ["license_record_id"],
        )
