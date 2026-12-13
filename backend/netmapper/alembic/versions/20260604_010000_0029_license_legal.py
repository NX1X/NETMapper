"""license_records, license_check_attempts, legal_documents, legal_acceptances.

Schema changes
--------------

license_records (CREATE TABLE - new):
    Reserved for edition plugins. Core does not read or write it.

license_check_attempts (CREATE TABLE - new):
    Reserved for edition plugins. Core does not read or write it.

legal_documents (CREATE TABLE - new):
    Operator-managed legal documents (ToS, Privacy Policy, License Agreement).
    Seeded with 3 placeholder rows at migration time.

legal_acceptances (CREATE TABLE - new):
    Per-user, per-document acceptance records.

Revision ID: 0029_license_legal  (28 chars - within 32-char Alembic limit)
Revises: 0028_retirement_anomaly
Create Date: 2026-06-04

Design notes
------------
- DateTime columns use nullable=True with no server default; application code
  sets them at write time.
- Boolean columns use server_default=text('false') for Postgres/SQLite compat.
- Text columns for encrypted JWT storage (EncryptedString stores as Text).
- Seed rows inserted at the end of upgrade() so fresh installs have ToS/PP/LA
  placeholders. Downgrade deletes all rows via table drops.
- CURRENT_TIMESTAMP used for server defaults (not SQLite-specific datetime('now')).
- No Postgres-only DDL; migration is fully portable.
"""

from alembic import op
import sqlalchemy as sa

# Revision identifiers.
# NOTE: alembic_version.version_num is varchar(32) in Alembic by default.
# "0029_license_legal" = 18 chars. Well within 32.
revision = "0029_license_legal"
down_revision = "0028_retirement_anomaly"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ------------------------------------------------------------------
    # license_records
    # ------------------------------------------------------------------
    op.create_table(
        "license_records",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("license_jwt_text", sa.Text(), nullable=True),
        sa.Column("keygen_license_id", sa.String(128), nullable=True),
        sa.Column("customer_name", sa.String(200), nullable=True),
        sa.Column("tier", sa.String(64), nullable=True),
        sa.Column("max_switches", sa.Integer(), nullable=True),
        sa.Column("features_json", sa.Text(), nullable=True),
        sa.Column("activated_at", sa.DateTime(), nullable=True),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("last_online_check_at", sa.DateTime(), nullable=True),
        sa.Column("last_online_check_status", sa.String(32), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.Column(
            "is_current",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_license_records_id", "license_records", ["id"], unique=False)
    op.create_index(
        "ix_license_records_is_current",
        "license_records",
        ["is_current"],
        unique=False,
    )

    # ------------------------------------------------------------------
    # license_check_attempts
    # ------------------------------------------------------------------
    op.create_table(
        "license_check_attempts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("license_record_id", sa.Integer(), nullable=True),
        sa.Column("attempted_at", sa.DateTime(), nullable=True),
        sa.Column("source", sa.String(32), nullable=True),
        sa.Column(
            "online",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.Column(
            "success",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("FALSE"),
        ),
        sa.Column("response_summary", sa.String(500), nullable=True),
        sa.ForeignKeyConstraint(
            ["license_record_id"],
            ["license_records.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_license_check_attempts_id",
        "license_check_attempts",
        ["id"],
        unique=False,
    )
    op.create_index(
        "ix_license_check_attempts_license_record_id",
        "license_check_attempts",
        ["license_record_id"],
        unique=False,
    )

    # ------------------------------------------------------------------
    # legal_documents
    # ------------------------------------------------------------------
    op.create_table(
        "legal_documents",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("slug", sa.String(64), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("body_md", sa.Text(), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("TRUE"),
        ),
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
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug", name="uq_legal_documents_slug"),
    )
    op.create_index("ix_legal_documents_id", "legal_documents", ["id"], unique=False)

    # ------------------------------------------------------------------
    # legal_acceptances
    # ------------------------------------------------------------------
    op.create_table(
        "legal_acceptances",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("document_id", sa.Integer(), nullable=False),
        sa.Column("document_version", sa.String(32), nullable=False),
        sa.Column("accepted_at", sa.DateTime(), nullable=True),
        sa.Column("accepted_ip", sa.String(45), nullable=True),
        sa.Column("email_sent_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["document_id"],
            ["legal_documents.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_legal_acceptances_id", "legal_acceptances", ["id"], unique=False
    )
    op.create_index(
        "ix_legal_acceptances_user_id",
        "legal_acceptances",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_legal_acceptances_document_id",
        "legal_acceptances",
        ["document_id"],
        unique=False,
    )

    # ------------------------------------------------------------------
    # Seed legal documents - placeholder text for operator to replace.
    # ------------------------------------------------------------------
    placeholder = "To be replaced by the operator before launch."
    op.execute(
        sa.text(
            "INSERT INTO legal_documents (slug, title, version, body_md, is_active, created_at, updated_at) "
            "VALUES "
            "('terms-of-service', 'Terms of Service', '1.0', :body, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP), "
            "('privacy-policy', 'Privacy Policy', '1.0', :body, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP), "
            "('license-agreement', 'License Agreement', '1.0', :body, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
        ).bindparams(body=placeholder)
    )


def downgrade() -> None:
    op.drop_table("legal_acceptances")
    op.drop_table("legal_documents")
    op.drop_table("license_check_attempts")
    op.drop_table("license_records")
