"""Add discovery state, durable work dispatch, research results and replay."""

from alembic import op
from app.connectors.schema import schema
from app.monitoring.schema import TABLES

revision = "0003_phase07_monitoring"
down_revision = "0002_phase06_mailbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema.create_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
    op.execute("CREATE UNIQUE INDEX uq_mailbox_monitor_active ON mailbox_monitor (slot) "
               "WHERE enabled")


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
