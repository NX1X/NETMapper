"""Firmware versions: switches.sys_descr and neighbors.neighbor_software_version.

Revision ID: 0063_firmware_versions
Revises: 0061_scan_history_arp_count
Create Date: 2026-12-26

Switches already store ``model`` and ``version``. For SNMP-scanned
switches both are parsed from sysDescr on a best-effort basis, so the raw
text is kept next to them in ``switches.sys_descr`` (TEXT NULL).

LLDP neighbours get ``neighbors.neighbor_software_version`` (VARCHAR
NULL): the LLDP-MED software revision, or the version parsed from the
LLDP system description.

Both columns start NULL and fill on the next scan. No data migration.

Downgrade drops both columns. The stored values are lost; the next scan
after an upgrade fills them again.

Portable across SQLite and Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0063_firmware_versions"
down_revision = "0061_scan_history_arp_count"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.add_column(sa.Column("sys_descr", sa.Text(), nullable=True))
    with op.batch_alter_table("neighbors") as batch_op:
        batch_op.add_column(
            sa.Column("neighbor_software_version", sa.String(), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("neighbors") as batch_op:
        batch_op.drop_column("neighbor_software_version")
    with op.batch_alter_table("switches") as batch_op:
        batch_op.drop_column("sys_descr")
