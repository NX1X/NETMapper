"""force password rotation for legacy admin accounts

Backfills ``must_change_password=True`` on every admin/superuser account
that pre-dates this migration's rollout timestamp (2026-05-21 03:00:00 UTC).

Why only admins?
  Viewers do not have write privileges, so forcing rotation on rollout day
  creates more support friction than risk reduction. The admin / superuser
  roles are the high-blast-radius accounts.

Why filter by created_at < cutoff?
  Post-rollout admins go through the modern flow (``create_admin.py`` already
  sets the flag on creation). The cutoff prevents this migration from
  re-flagging a freshly-created admin who already rotated.

``downgrade()`` is intentionally a no-op.  Rolling back the migration while
admins have NOT yet rotated their passwords would silently un-force them,
which is a security footgun worse than the minor inconvenience of re-applying
the migration.

Revision ID: 0009_force_rotate_legacy
Revises: 0008_add_revoked_tokens
Create Date: 2026-05-21 03:00:00 UTC
"""

from __future__ import annotations

from datetime import datetime
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0009_force_rotate_legacy"
down_revision: Union[str, Sequence[str], None] = "0008_add_revoked_tokens"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The migration's own timestamp (2026-05-21 03:00:00 UTC).  Accounts created
# STRICTLY BEFORE this cutoff and still holding must_change_password=False are
# considered "legacy" and are backfilled.  Accounts created at or after this
# timestamp went through the modern create_admin.py flow and are left alone.
_ROLLOUT_CUTOFF = datetime(2026, 5, 21, 3, 0, 0)


def upgrade() -> None:
    """Set must_change_password=True for pre-rollout admin/superuser accounts.

    Uses a bound parameter for the cutoff so that the datetime is formatted
    correctly by the underlying DBAPI regardless of dialect (SQLite uses
    strings; Postgres uses native timestamps - both handle a Python datetime
    parameter without special handling here).
    """
    op.execute(sa.text("""
            UPDATE users
               SET must_change_password = TRUE
             WHERE must_change_password = FALSE
               AND role IN ('admin', 'superuser')
               AND created_at < :rollout_cutoff
            """).bindparams(rollout_cutoff=_ROLLOUT_CUTOFF))


def downgrade() -> None:
    # Backfill: irreversible by design - downgrading would silently
    # un-force admins who haven't rotated yet.
    pass
