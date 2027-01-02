"""Fixture extension history, revision 1: its own base."""

import sqlalchemy as sa
from alembic import op

revision = "sampleext_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ext_sample_ext_items", sa.Column("id", sa.Integer, primary_key=True)
    )


def downgrade():
    op.drop_table("ext_sample_ext_items")
