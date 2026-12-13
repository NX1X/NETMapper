"""User profile fields.

Revision ID: 0044_user_profile_fields
Revises: 0043_ai_prompt_templates
Create Date: 2026-07-04

Adds first_name / last_name / avatar_url / job_title / phone columns to
the users table so the admin console and future self-service profile
page have somewhere to persist basic identity data. All columns are
nullable strings; no data migration required.

Downgrade: drops the five columns via batch_alter_table for SQLite +
Postgres portability.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0044_user_profile_fields"
down_revision = "0043_ai_prompt_templates"
branch_labels = None
depends_on = None


_NEW_COLUMNS = (
    ("first_name", sa.String(length=64)),
    ("last_name", sa.String(length=64)),
    ("avatar_url", sa.String(length=1024)),
    ("job_title", sa.String(length=128)),
    ("phone", sa.String(length=32)),
)


def upgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        for name, coltype in _NEW_COLUMNS:
            batch_op.add_column(sa.Column(name, coltype, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch_op:
        for name, _ in _NEW_COLUMNS:
            batch_op.drop_column(name)
