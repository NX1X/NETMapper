"""SSH profile per switch: switches.ssh_profile.

Revision ID: 0062_switch_ssh_profile
Revises: 0061_scan_history_arp_count
Create Date: 2026-12-26

Each switch now has an SSH profile: ``strict``, ``compat`` or ``telnet``
(see ``netmapper/ssh_profiles.py``).

Upgrade adds ``switches.ssh_profile`` (VARCHAR(16) NOT NULL, server
default ``strict``). Every existing switch gets ``strict``. That is a
behavior change: ``strict`` no longer offers CBC ciphers or the MD5 and
SHA1 MACs. A switch that only offers those fails until an admin sets its
profile to ``compat``. No data migration is needed.

Downgrade drops the column. Every switch then connects with paramiko's
full default algorithm list again (the old behavior), and Telnet switches
connect over SSH.

Portable across SQLite and Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0062_switch_ssh_profile"
down_revision = "0061_scan_history_arp_count"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.add_column(
            sa.Column(
                "ssh_profile",
                sa.String(length=16),
                nullable=False,
                server_default="strict",
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.drop_column("ssh_profile")
