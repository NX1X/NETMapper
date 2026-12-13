"""switches: add auth_method, ssh_key_private, ssh_key_passphrase columns

Adds SSH key auth support to the ``switches`` table (experimental).

Columns:
  auth_method        String  not-null default 'password'
                     One of: "password" | "ssh_key"
                     Backfill: all existing rows get 'password'.
  ssh_key_private    Text nullable (EncryptedString - Fernet-encrypted PEM private key)
  ssh_key_passphrase Text nullable (EncryptedString - Fernet-encrypted passphrase)

Security notes:
  - ssh_key_private and ssh_key_passphrase are stored via the EncryptedString
    TypeDecorator (Fernet) so plaintext never touches the DB column.
  - Neither field is returned in GET /switches responses; SwitchResponse
    exposes has_ssh_key: bool instead.
  - Rotation or loss of NETMAPPER_ENCRYPTION_KEY makes stored keys unrecoverable
    (same as Switch.password). See CHANGELOG Security entry for this migration.

Engine portability: batch ALTER TABLE on SQLite, standard ADD COLUMN on Postgres.
Reversible: downgrade drops the three columns.

Revision ID: 0016_switch_ssh_key_auth
Revises: 0015_device_classification
Create Date: 2026-05-25 02:00:00 UTC
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0016_switch_ssh_key_auth"
down_revision: Union[str, Sequence[str], None] = "0015_device_classification"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.add_column(
            sa.Column(
                "auth_method",
                sa.String(),
                nullable=False,
                server_default="password",
            )
        )
        batch_op.add_column(sa.Column("ssh_key_private", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("ssh_key_passphrase", sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("switches") as batch_op:
        batch_op.drop_column("ssh_key_passphrase")
        batch_op.drop_column("ssh_key_private")
        batch_op.drop_column("auth_method")
