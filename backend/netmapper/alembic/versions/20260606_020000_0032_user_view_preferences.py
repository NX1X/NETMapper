"""user_view_preferences table for server-side bookmarks + tags.

Schema changes
--------------

user_view_preferences (CREATE TABLE - new):
    id          Integer PRIMARY KEY
    user_id     Integer NOT NULL FK -> users.id ON DELETE CASCADE
    kind        VARCHAR(64) NOT NULL
    value_json  JSON NOT NULL
    created_at  DateTime NOT NULL DEFAULT CURRENT_TIMESTAMP
    updated_at  DateTime NOT NULL DEFAULT CURRENT_TIMESTAMP

Indexes:
    ix_user_view_preferences_id              (id)
    ix_user_view_preferences_user_id         (user_id)
    ix_user_view_preferences_kind            (kind)
    uq_user_view_preferences_user_kind       (user_id, kind, unique)

Revision ID: 0032_user_view_preferences
Revises: 0031_advanced_rbac
Create Date: 2026-06-06
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "0032_user_view_preferences"
down_revision = "0031_advanced_rbac"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_view_preferences",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column("value_json", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_user_view_preferences_id",
        "user_view_preferences",
        ["id"],
    )
    op.create_index(
        "ix_user_view_preferences_user_id",
        "user_view_preferences",
        ["user_id"],
    )
    op.create_index(
        "ix_user_view_preferences_kind",
        "user_view_preferences",
        ["kind"],
    )
    op.create_index(
        "uq_user_view_preferences_user_kind",
        "user_view_preferences",
        ["user_id", "kind"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        "uq_user_view_preferences_user_kind",
        table_name="user_view_preferences",
    )
    op.drop_index(
        "ix_user_view_preferences_kind",
        table_name="user_view_preferences",
    )
    op.drop_index(
        "ix_user_view_preferences_user_id",
        table_name="user_view_preferences",
    )
    op.drop_index(
        "ix_user_view_preferences_id",
        table_name="user_view_preferences",
    )
    op.drop_table("user_view_preferences")
