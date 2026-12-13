"""Deactivate the placeholder legal documents seeded by 0029.

Revision ID: 0045_seed_pilot_eula_privacy
Revises: 0044_user_profile_fields
Create Date: 2026-07-04

Migration 0029 seeded three empty stub documents (terms-of-service,
privacy-policy, license-agreement). This revision deactivates them, so the
policy-acknowledgement gate stays inert until an administrator (or an edition
plugin) publishes real documents.

An earlier version of this revision also seeded edition-specific legal
documents; the revision id is kept so existing databases keep a valid
history, and documents they already hold stay in place. Downgrade
therefore only reactivates the stubs and never deletes documents.
"""

from __future__ import annotations

from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "0045_seed_pilot_eula_privacy"
down_revision = "0044_user_profile_fields"
branch_labels = None
depends_on = None

_LEGACY_STUB_SLUGS = ("terms-of-service", "privacy-policy", "license-agreement")


def _set_stubs_active(active: bool) -> None:
    legal_docs = sa.table(
        "legal_documents",
        sa.column("slug", sa.String()),
        sa.column("is_active", sa.Boolean()),
        sa.column("updated_at", sa.DateTime()),
    )
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    op.get_bind().execute(
        legal_docs.update()
        .where(legal_docs.c.slug.in_(_LEGACY_STUB_SLUGS))
        .values(is_active=active, updated_at=now)
    )


def upgrade() -> None:
    _set_stubs_active(False)


def downgrade() -> None:
    _set_stubs_active(True)
