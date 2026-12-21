"""Add Phase 12 scoped threat intelligence and reassessment history."""

from alembic import op
from app.connectors.schema import schema
from app.intelligence.schema import TABLES

revision = "0008_phase12_intelligence"
down_revision = "0007_phase11_attachments"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
