"""Add local infrastructure consent and scoped encrypted results."""

from alembic import op
from app.connectors.schema import schema
from app.infrastructure.schema import TABLES

revision = "0006_phase10_infrastructure"
down_revision = "0005_phase09_forensics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
