"""First-admin setup code, session cut-off and pending 2FA enrolment.

Revision ID: 0051_auth_setup_code_sessions
Revises: 0050_org_compliance_default
Create Date: 2026-12-13

Upgrade:
  - Creates ``setup_codes``. One row (``id=1``) holds the SHA-256 hex digest
    of the one-time code that ``POST /auth/bootstrap`` requires. The raw code
    is printed to the backend log at startup and is never stored.
  - Adds ``users.tokens_valid_after``. A JWT whose ``iat`` is before this
    instant is rejected, so a password change, password reset, role change
    or 2FA change ends the user's other sessions.
  - Adds ``users.totp_pending_secret_encrypted`` and
    ``users.totp_pending_backup_codes_json``. ``POST /me/2fa/setup`` writes
    the new enrolment here; the active 2FA columns change only after
    ``POST /me/2fa/verify`` succeeds.

All new columns are nullable with no default, so existing rows need no
backfill and existing sessions stay valid.

Downgrade drops the three columns and the table.

Portable across SQLite + Postgres via ``batch_alter_table``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0051_auth_setup_code_sessions"
down_revision = "0050_org_compliance_default"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "setup_codes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("tokens_valid_after", sa.DateTime(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("totp_pending_secret_encrypted", sa.Text(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("totp_pending_backup_codes_json", sa.Text(), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("totp_pending_backup_codes_json")
        batch_op.drop_column("totp_pending_secret_encrypted")
        batch_op.drop_column("tokens_valid_after")
    op.drop_table("setup_codes")
