"""Add opt-in forensic consent and versioned encrypted derived results."""

from alembic import op
from app.connectors.schema import schema
from app.forensics.schema import TABLES

revision = "0005_phase09_forensics"
down_revision = "0004_phase08_accounts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
