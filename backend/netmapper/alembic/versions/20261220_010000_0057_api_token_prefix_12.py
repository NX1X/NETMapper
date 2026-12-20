"""api_tokens.token_prefix: widen from VARCHAR(8) to VARCHAR(12).

Revision ID: 0057_api_token_prefix_12
Revises: 0056_alerts_rule_fk_setnull
Create Date: 2026-12-20

New API tokens (0.2.0) have the form ``nmt_`` + 32 base62 characters + a
6-character CRC32 checksum. Their ``token_prefix`` is ``nmt_`` plus the
first 8 body characters: 12 characters. That keeps the same 8 secret
characters that legacy tokens store, so the prefix lookup during auth stays
as selective as before and the stored prefix reveals no more than before.

Legacy tokens keep their 8-character prefix. No row changes on upgrade.

Upgrade: widen the column to VARCHAR(12). The index on ``token_prefix``
stays.

Downgrade: cut every prefix to its first 8 characters, then narrow the
column back to VARCHAR(8). The pre-0.2.0 auth code looks up a bearer token
by its first 8 characters, so tokens in the new format keep working after
a downgrade.

Portable across SQLite + Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0057_api_token_prefix_12"
down_revision = "0056_alerts_rule_fk_setnull"
branch_labels = None
depends_on = None

_api_tokens = sa.table("api_tokens", sa.column("token_prefix", sa.String))


def upgrade() -> None:
    with op.batch_alter_table("api_tokens") as batch_op:
        batch_op.alter_column(
            "token_prefix",
            existing_type=sa.String(8),
            type_=sa.String(12),
            existing_nullable=False,
        )


def downgrade() -> None:
    op.execute(
        _api_tokens.update()
        .where(sa.func.length(_api_tokens.c.token_prefix) > 8)
        .values(token_prefix=sa.func.substr(_api_tokens.c.token_prefix, 1, 8))
    )
    with op.batch_alter_table("api_tokens") as batch_op:
        batch_op.alter_column(
            "token_prefix",
            existing_type=sa.String(12),
            type_=sa.String(8),
            existing_nullable=False,
        )
