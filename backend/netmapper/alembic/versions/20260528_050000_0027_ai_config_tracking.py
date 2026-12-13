"""AI credentials usage tracking.

Adds tracking columns to user_ai_configs so the credentials management
view can show last-used time, total query count, token totals, and the
status / error from the most recent attempt. This data drives the
"AI Credentials" tab the user requested for tracking which keys are
actually being used.

Revision ID: 0027_ai_config_tracking
Revises: 0026_api_tokens
Create Date: 2026-05-28
"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "0027_ai_config_tracking"
down_revision = "0026_api_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add tracking columns to user_ai_configs.

    All new columns are nullable or have server defaults so the migration
    is zero-downtime on a populated table; existing rows get 0 for the
    counters and NULL for the timestamps + error strings.
    """
    with op.batch_alter_table("user_ai_configs") as batch:
        batch.add_column(sa.Column("last_used_at", sa.DateTime(), nullable=True))
        batch.add_column(
            sa.Column(
                "total_queries",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch.add_column(
            sa.Column(
                "total_tokens_in",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch.add_column(
            sa.Column(
                "total_tokens_out",
                sa.Integer(),
                nullable=False,
                server_default="0",
            )
        )
        batch.add_column(sa.Column("last_status", sa.String(length=32), nullable=True))
        batch.add_column(sa.Column("last_error", sa.String(length=500), nullable=True))


def downgrade() -> None:
    """Drop the tracking columns. Coerces to a clean older schema."""
    with op.batch_alter_table("user_ai_configs") as batch:
        batch.drop_column("last_error")
        batch.drop_column("last_status")
        batch.drop_column("total_tokens_out")
        batch.drop_column("total_tokens_in")
        batch.drop_column("total_queries")
        batch.drop_column("last_used_at")
