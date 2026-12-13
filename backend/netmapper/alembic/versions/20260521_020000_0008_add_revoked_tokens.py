"""add revoked_tokens table

Adds the server-side JWT revocation list. ``auth.get_current_user`` consults
this table on every authenticated request and returns 401 when the incoming
token's ``jti`` is present.

``POST /auth/logout`` writes a row here pointing at the caller's
own token, so closing the SPA tab actually invalidates the token instead of
just dropping the client-side reference.

Engine portability: plain table + plain indexes. No partition / dialect
gymnastics needed. The unique index on ``jti`` is what makes the per-request
lookup O(log n).

Revision ID: 0008_add_revoked_tokens
Revises: 0007_must_change_password
Create Date: 2026-05-21
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0008_add_revoked_tokens"
down_revision: Union[str, Sequence[str], None] = "0007_must_change_password"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the revoked_tokens table + supporting indexes."""
    op.create_table(
        "revoked_tokens",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("jti", sa.String(), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(), nullable=False),
        sa.Column("actor_username", sa.String(), nullable=True),
        sa.Column("reason", sa.String(), nullable=True),
    )
    op.create_index("ix_revoked_tokens_id", "revoked_tokens", ["id"])
    op.create_index("ix_revoked_tokens_jti", "revoked_tokens", ["jti"], unique=True)
    op.create_index("ix_revoked_tokens_expires_at", "revoked_tokens", ["expires_at"])
    op.create_index("ix_revoked_tokens_revoked_at", "revoked_tokens", ["revoked_at"])


def downgrade() -> None:
    """Drop the table and its indexes."""
    op.drop_index("ix_revoked_tokens_revoked_at", table_name="revoked_tokens")
    op.drop_index("ix_revoked_tokens_expires_at", table_name="revoked_tokens")
    op.drop_index("ix_revoked_tokens_jti", table_name="revoked_tokens")
    op.drop_index("ix_revoked_tokens_id", table_name="revoked_tokens")
    op.drop_table("revoked_tokens")
