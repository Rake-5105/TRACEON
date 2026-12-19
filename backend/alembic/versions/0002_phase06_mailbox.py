"""Add bounded local owner, connector and transient acquisition records."""

from alembic import op
from app.connectors.schema import acquisitions, connections, flows, schema, selections, sessions

TABLES = (sessions, flows, connections, selections, acquisitions)

revision = "0002_phase06_mailbox"
down_revision = "0001_phase01_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
