"""add CVSS fields to incidents

Revision ID: c8d3e2f1a9b0
Revises: b2f4a8d1c5e9
Create Date: 2026-09-11

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "c8d3e2f1a9b0"
down_revision = "b2f4a8d1c5e9"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("incidents", schema=None) as batch_op:
        batch_op.add_column(sa.Column("cvss_vector", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("cvss_score", sa.Numeric(precision=3, scale=1), nullable=True))
        batch_op.add_column(sa.Column("cvss_rationale", sa.Text(), nullable=True))


def downgrade():
    with op.batch_alter_table("incidents", schema=None) as batch_op:
        batch_op.drop_column("cvss_rationale")
        batch_op.drop_column("cvss_score")
        batch_op.drop_column("cvss_vector")
