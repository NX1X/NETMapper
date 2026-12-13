"""encrypt notification_channel.config

Converts ``notification_channels.config`` from a JSON column (which on every
supported dialect stored cleartext secrets at rest - SMTP passwords, webhook
URLs, API tokens) to a Text column whose contents are Fernet-encrypted JSON
managed by ``crypto.EncryptedJSON``.

Engine portability:

* On SQLite, ``op.batch_alter_table`` recreates the table (the only way to
  ALTER a column type) - the existing rows are copied verbatim, so legacy
  cleartext JSON survives the migration. The ``EncryptedJSON`` read-back path
  parses legacy plaintext as JSON, so reads keep working; the next write
  re-encrypts.
* On PostgreSQL the equivalent ``ALTER COLUMN ... TYPE text USING config::text``
  is emitted by SQLAlchemy for the same op when not in batch mode. JSON/JSONB
  values render as their textual representation, which is valid JSON and so
  still parses through the legacy-plaintext branch of ``EncryptedJSON``.

In both cases existing rows stay readable and subsequent writes encrypt -
operators are NOT required to take downtime or rotate any credential to apply
this migration.

Revision ID: 0002_encrypt_channel_config
Revises: 0001_baseline_schema
Create Date: 2026-05-20
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0002_encrypt_channel_config"
down_revision: Union[str, Sequence[str], None] = "0001_baseline_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Switch notification_channels.config from JSON to Text.

    Rows are preserved (existing cleartext JSON is read back via the
    EncryptedJSON legacy-plaintext branch on the next SELECT). No data
    transformation is needed at migration time; encryption happens lazily on
    the next write through the ORM.
    """
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "sqlite":
        # SQLite cannot ALTER COLUMN TYPE; batch mode recreates the table.
        with op.batch_alter_table("notification_channels") as batch_op:
            batch_op.alter_column(
                "config",
                existing_type=sa.JSON(),
                type_=sa.Text(),
                existing_nullable=False,
            )
    else:
        # PostgreSQL (and any other engine with native ALTER COLUMN): the
        # explicit USING clause makes the JSON/JSONB -> text coercion lossless.
        # ``postgresql_using`` is honoured by alembic on Postgres dialects;
        # on every other engine it is silently ignored, leaving a plain
        # ALTER COLUMN ... TYPE text which is enough for backends that allow
        # implicit JSON -> text casts.
        op.alter_column(
            "notification_channels",
            "config",
            existing_type=sa.JSON(),
            type_=sa.Text(),
            existing_nullable=False,
            postgresql_using="config::text",
        )


def downgrade() -> None:
    """Revert config to a JSON column.

    Downgrade is best-effort: rows written AFTER the upgrade hold Fernet
    ciphertext (a base64-ish string), not JSON. Casting that to JSON on
    Postgres will raise; operators must first decrypt-and-rewrite the column
    out of band before downgrading. SQLite's batch mode will copy the rows
    as-is into a JSON column; the values will be string-typed JSON until the
    application re-writes them.
    """
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "sqlite":
        with op.batch_alter_table("notification_channels") as batch_op:
            batch_op.alter_column(
                "config",
                existing_type=sa.Text(),
                type_=sa.JSON(),
                existing_nullable=False,
            )
    else:
        op.alter_column(
            "notification_channels",
            "config",
            existing_type=sa.Text(),
            type_=sa.JSON(),
            existing_nullable=False,
            postgresql_using="config::json",
        )
