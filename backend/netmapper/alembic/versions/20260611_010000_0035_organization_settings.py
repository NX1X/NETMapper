"""Organization settings table for white-label org profile.

Single-row table (id=1 enforced by CHECK constraint).  The migration seeds
an empty row so subsequent UPDATE-based upserts in the application always
have a target without needing INSERT-or-UPDATE logic.

``logo_data`` is BYTEA (Postgres) / BLOB (SQLite): raw PNG or SVG bytes.
The API layer enforces a 200 KB cap and validates magic bytes before writing.

Revision ID: 0035_organization_settings
Revises: 0034_index_audit
Create Date: 2026-06-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0035_organization_settings"
down_revision = "0034_index_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organization_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=True),
        sa.Column("support_email", sa.String(254), nullable=True),
        sa.Column("support_url", sa.String(500), nullable=True),
        sa.Column("address", sa.Text(), nullable=True),
        sa.Column("timezone", sa.String(64), nullable=True),
        sa.Column("locale", sa.String(16), nullable=True),
        sa.Column("accent_color", sa.String(9), nullable=True),
        sa.Column("logo_mime", sa.String(64), nullable=True),
        sa.Column("logo_data", sa.LargeBinary(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.Column("updated_by_user_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"],
            ["users.id"],
            ondelete="SET NULL",
        ),
        sa.CheckConstraint("id = 1", name="organization_settings_single_row"),
    )

    # Seed the single row so the application can always UPDATE without INSERT.
    op.execute("INSERT INTO organization_settings (id) VALUES (1)")


def downgrade() -> None:
    op.drop_table("organization_settings")
