"""Add generation-scoped attachment consent and encrypted findings."""

from alembic import op
from app.attachments import TABLES
from app.connectors.schema import schema

revision = "0007_phase11_attachments"
down_revision = "0006_phase10_infrastructure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
