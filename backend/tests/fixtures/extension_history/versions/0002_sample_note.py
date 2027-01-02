"""Fixture extension history, revision 2: a batch column change."""

import sqlalchemy as sa
from alembic import op

revision = "sampleext_0002"
down_revision = "sampleext_0001"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("ext_sample_ext_items") as batch_op:
        batch_op.add_column(sa.Column("note", sa.String(length=64)))


def downgrade():
    with op.batch_alter_table("ext_sample_ext_items") as batch_op:
        batch_op.drop_column("note")
