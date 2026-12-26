"""SSH profile "default": switches follow a global default SSH profile.

Revision ID: 0064_ssh_profile_default
Revises: 0062_switch_ssh_profile
Create Date: 2026-12-26

0.4.0 adds the setting ``ssh_profile_default`` ("Default SSH profile for
switches": strict, compat or legacy; strict when not set) and the
per-switch value ``default``, which means "use the global default". It
also adds the per-switch value ``legacy`` (asyncssh, see
``netmapper/ssh_legacy.py``). The column stays VARCHAR(16); no new column.

Upgrade:

* Every switch that is ``strict`` today becomes ``default``. While the
  global default is strict (the default), it connects exactly as before.
  An admin who later sets the global default to compat or legacy changes
  these switches too. Switches on compat or telnet keep their value.
* The column's server default becomes ``default``.

Downgrade:

* ``default`` becomes ``strict`` again and the server default goes back to
  ``strict``.
* ``legacy`` becomes ``compat``: the older code has no legacy profile and
  rejects the value. Such a switch then fails to connect until the
  upgrade is applied again (paramiko cannot reach it).

Portable across SQLite and Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0064_ssh_profile_default"
down_revision = "0062_switch_ssh_profile"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE switches SET ssh_profile = 'default' WHERE ssh_profile = 'strict'"
        )
    )
    with op.batch_alter_table("switches") as batch_op:
        batch_op.alter_column(
            "ssh_profile",
            existing_type=sa.String(length=16),
            existing_nullable=False,
            server_default="default",
        )


def downgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE switches SET ssh_profile = 'strict' WHERE ssh_profile = 'default'"
        )
    )
    op.execute(
        sa.text(
            "UPDATE switches SET ssh_profile = 'compat' WHERE ssh_profile = 'legacy'"
        )
    )
    with op.batch_alter_table("switches") as batch_op:
        batch_op.alter_column(
            "ssh_profile",
            existing_type=sa.String(length=16),
            existing_nullable=False,
            server_default="strict",
        )
