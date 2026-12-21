"""Add consented behavior and graph-derived investigation tables."""

from alembic import op
from app.connectors.schema import schema
from app.insights.schema import TABLES

revision = "0009_phase13_insights"
down_revision = "0008_phase12_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
