"""anomaly_results table for statistical scoring.

Schema changes
--------------

anomaly_results (CREATE TABLE - new):
    id          Integer PRIMARY KEY
    device_id   Integer NOT NULL FK -> devices.id ON DELETE CASCADE
    kind        VARCHAR(32) NOT NULL  (churn | ip_churn | vlan | unknown)
    score       Float NOT NULL
    details     JSON NULL
    created_at  DateTime NOT NULL (default CURRENT_TIMESTAMP)

Indexes:
    ix_anomaly_results_device_id        (device_id)
    ix_anomaly_results_kind             (kind)
    ix_anomaly_results_created_at       (created_at)
    ix_anomaly_results_kind_created     (kind, created_at)

Revision ID: 0030_anomaly_results  (22 chars - within 32-char Alembic limit)
Revises: 0029_license_legal
Create Date: 2026-06-05

Design notes
------------
- Float column for score; SQLite stores it as REAL, Postgres as DOUBLE PRECISION.
  Both are portable and require no dialect branching.
- JSON column for details; SQLite stores as TEXT, Postgres as JSONB.
- DateTime without timezone (naive UTC) matches the convention used throughout
  the existing models (Device.first_seen, AuditLog.occurred_at, etc.).
- ON DELETE CASCADE on device_id: deleting a Device should also clean up
  its anomaly scoring rows automatically.
- The composite index (kind, created_at) serves the primary query pattern:
  "all anomalies of kind X, newest first".
- No Postgres-only DDL; this migration is fully portable.
"""

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision = "0030_anomaly_results"
down_revision = "0029_license_legal"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "anomaly_results",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_anomaly_results_device_id", "anomaly_results", ["device_id"])
    op.create_index("ix_anomaly_results_kind", "anomaly_results", ["kind"])
    op.create_index("ix_anomaly_results_created_at", "anomaly_results", ["created_at"])
    op.create_index(
        "ix_anomaly_results_kind_created",
        "anomaly_results",
        ["kind", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_anomaly_results_kind_created", table_name="anomaly_results")
    op.drop_index("ix_anomaly_results_created_at", table_name="anomaly_results")
    op.drop_index("ix_anomaly_results_kind", table_name="anomaly_results")
    op.drop_index("ix_anomaly_results_device_id", table_name="anomaly_results")
    op.drop_table("anomaly_results")
