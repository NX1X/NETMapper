"""SSH host key store, error codes, and the ssh_host_keys:manage permission.

Revision ID: 0059_ssh_host_keys
Revises: 0058_service_users_token_audit
Create Date: 2026-12-23

Switch scans and the SSH DHCP sources now check the SSH host key of the
device against a store in the database (see ``netmapper/ssh_host_keys.py``).

Upgrade:
  - Creates ``ssh_host_keys``: one row per endpoint ``(host, port)``
    (unique), with the trusted key and the last refused (pending) key.
  - Adds ``switches.last_scan_error_code`` and
    ``dhcp_sources.last_error_code`` (VARCHAR(64) NULL), a machine-readable
    reason next to the existing free-text error.
  - Adds a ``role_permissions`` row ``ssh_host_keys:manage`` for the system
    role ``admin``, looked up by name. A role that already has the key is
    skipped, so the upgrade is safe to run twice. Operator and viewer do
    not get it; custom roles are not changed.

No data migration: keys are learned on the first connection after the
upgrade (policy ``accept-new``), or imported once at startup from the
deprecated ``NETMAPPER_SSH_KNOWN_HOSTS_FILE``.

Downgrade drops the table, both columns and every ``ssh_host_keys:manage``
row (including grants made later to custom roles, because the key is
unknown to the older code). Trusted keys are lost; the older code accepts
any switch key again.

Portable across SQLite and Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0059_ssh_host_keys"
down_revision = "0058_service_users_token_audit"
branch_labels = None
depends_on = None

PERMISSION_KEY = "ssh_host_keys:manage"
ROLE_NAMES = ("admin",)


def upgrade() -> None:
    op.create_table(
        "ssh_host_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("trusted_key_type", sa.String(length=64), nullable=True),
        sa.Column("trusted_key_blob", sa.Text(), nullable=True),
        sa.Column("trusted_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("trust_source", sa.String(length=16), nullable=True),
        sa.Column("trusted_at", sa.DateTime(), nullable=True),
        sa.Column("trusted_by", sa.String(length=255), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("pending_key_type", sa.String(length=64), nullable=True),
        sa.Column("pending_key_blob", sa.Text(), nullable=True),
        sa.Column("pending_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("pending_reason", sa.String(length=16), nullable=True),
        sa.Column("pending_first_seen_at", sa.DateTime(), nullable=True),
        sa.Column("pending_last_seen_at", sa.DateTime(), nullable=True),
        sa.Column(
            "pending_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.UniqueConstraint("host", "port", name="uq_ssh_host_keys_host_port"),
    )

    with op.batch_alter_table("switches") as batch_op:
        batch_op.add_column(
            sa.Column("last_scan_error_code", sa.String(length=64), nullable=True)
        )
    with op.batch_alter_table("dhcp_sources") as batch_op:
        batch_op.add_column(
            sa.Column("last_error_code", sa.String(length=64), nullable=True)
        )

    bind = op.get_bind()
    for role_name in ROLE_NAMES:
        # Two parameters with an explicit type, as in 0052: one parameter in
        # both the select list and the comparison makes Postgres (psycopg)
        # deduce two types for it and the statement fails.
        bind.execute(
            sa.text(
                "INSERT INTO role_permissions (role_id, permission_key) "
                "SELECT r.id, CAST(:key AS VARCHAR(64)) FROM roles r "
                "WHERE r.name = :name AND NOT EXISTS ("
                "  SELECT 1 FROM role_permissions rp "
                "  WHERE rp.role_id = r.id AND rp.permission_key = :key_cmp"
                ")"
            ),
            {"key": PERMISSION_KEY, "key_cmp": PERMISSION_KEY, "name": role_name},
        )


def downgrade() -> None:
    op.get_bind().execute(
        sa.text("DELETE FROM role_permissions WHERE permission_key = :key"),
        {"key": PERMISSION_KEY},
    )
    with op.batch_alter_table("dhcp_sources") as batch_op:
        batch_op.drop_column("last_error_code")
    with op.batch_alter_table("switches") as batch_op:
        batch_op.drop_column("last_scan_error_code")
    op.drop_table("ssh_host_keys")
