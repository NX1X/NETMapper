"""Service users and the API token id on audit rows.

Revision ID: 0058_service_users_token_audit
Revises: 0057_api_token_prefix_12
Create Date: 2026-12-23

Adds two nullable-safe columns:

* ``users.is_service_account`` (BOOLEAN NOT NULL, server default false). A
  service user cannot sign in to the web app; it only owns API tokens, so a
  token gets the role of that user. Existing users stay normal users.
* ``audit_log.api_token_id`` (INTEGER NULL, indexed). The id of the API
  token that authenticated the request. Existing rows stay NULL. There is no
  foreign key: token rows are deleted with their user, and the audit row
  must keep the id.

Upgrade adds the columns and the index. No row changes.

Downgrade drops the index and both columns. Service users then become
normal users that nobody can sign in as (their password is a hash of a
random value that was never shown), and their tokens keep working. Delete
or deactivate service users before a downgrade if they must stop. The
token ids on audit rows are lost.

Portable across SQLite + Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0058_service_users_token_audit"
down_revision = "0057_api_token_prefix_12"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column(
                "is_service_account",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
    with op.batch_alter_table("audit_log") as batch_op:
        batch_op.add_column(sa.Column("api_token_id", sa.Integer(), nullable=True))
        batch_op.create_index(
            "ix_audit_log_api_token_id", ["api_token_id"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("audit_log") as batch_op:
        batch_op.drop_index("ix_audit_log_api_token_id")
        batch_op.drop_column("api_token_id")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("is_service_account")
