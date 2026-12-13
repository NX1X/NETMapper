"""Asset retirement, telemetry columns, system_settings table.

Schema changes
--------------

switches (ALTER TABLE via batch_alter - SQLite friendly):
    retired_at  DateTime NULL

devices (ALTER TABLE via batch_alter - SQLite friendly):
    retired_at  DateTime NULL

users (ALTER TABLE via batch_alter - SQLite friendly):
    telemetry_anon_stats_enabled    Boolean NOT NULL DEFAULT FALSE
    telemetry_crash_reporting_enabled Boolean NOT NULL DEFAULT FALSE

system_settings (CREATE TABLE - new):
    key         VARCHAR(255) PRIMARY KEY
    value       VARCHAR(1024) NULL
    updated_at  DateTime NOT NULL (server default CURRENT_TIMESTAMP)

Revision ID: 0028_audit_retirement_anomaly_telemetry
Revises: 0027_ai_config_tracking
Create Date: 2026-05-28

Design notes
------------
- DateTime columns use nullable=True with no default; application code
  sets them to UTC now on retire. NULL means "not retired".
- Boolean columns use server_default text('false') for portability
  between SQLite (0/1) and Postgres (native bool). This mirrors the
  pattern from 0025_target_all_and_welcome_seen which passed review.
- system_settings.updated_at uses CURRENT_TIMESTAMP (ANSI SQL) NOT the
  SQLite-specific datetime('now') - see migration 0026 post-mortem.
- No Postgres-only DDL; this migration is fully portable.
"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
# NOTE: alembic_version.version_num is varchar(32) by default in Alembic;
# the original "0028_audit_retirement_anomaly_telemetry" (39 chars) was
# truncated by Postgres at insert time. Keep revision IDs <= 32 chars.
revision = "0028_retirement_anomaly"
down_revision = "0027_ai_config_tracking"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- switches.retired_at ---
    with op.batch_alter_table("switches") as batch:
        batch.add_column(sa.Column("retired_at", sa.DateTime(), nullable=True))

    # --- devices.retired_at ---
    with op.batch_alter_table("devices") as batch:
        batch.add_column(sa.Column("retired_at", sa.DateTime(), nullable=True))

    # --- users telemetry columns ---
    with op.batch_alter_table("users") as batch:
        batch.add_column(
            sa.Column(
                "telemetry_anon_stats_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch.add_column(
            sa.Column(
                "telemetry_crash_reporting_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )

    # --- system_settings table (new) ---
    # Check if the table already exists (defensive; fresh install won't have it,
    # but older manual-dev setups might). op.create_table is idempotent only if
    # we guard it; the standard pattern is just create_table and let alembic
    # handle conflicts.
    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(255), nullable=False),
        sa.Column("value", sa.String(1024), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.PrimaryKeyConstraint("key"),
    )


def downgrade() -> None:
    # Drop system_settings table.
    op.drop_table("system_settings")

    # Remove users telemetry columns.
    with op.batch_alter_table("users") as batch:
        batch.drop_column("telemetry_crash_reporting_enabled")
        batch.drop_column("telemetry_anon_stats_enabled")

    # Remove devices.retired_at.
    with op.batch_alter_table("devices") as batch:
        batch.drop_column("retired_at")

    # Remove switches.retired_at.
    with op.batch_alter_table("switches") as batch:
        batch.drop_column("retired_at")
