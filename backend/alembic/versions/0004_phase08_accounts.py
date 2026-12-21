"""Allow independent monitors and enforce acquisition/mailbox consistency."""

from sqlalchemy import select

from alembic import op
from app.connectors.accounts import profiles
from app.connectors.schema import connections

revision = "0004_phase08_accounts"
down_revision = "0003_phase07_monitoring"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    profiles.create(bind, checkfirst=False)
    bind.execute(profiles.insert().from_select(["connection"], select(connections.c.id)))
    op.drop_index("uq_mailbox_monitor_active", table_name="mailbox_monitor")
    op.create_index("ix_mailbox_monitor_due", "mailbox_monitor", ["enabled", "next_sync"])
    op.create_unique_constraint(
        "uq_mailbox_acquisition_id_connection",
        "mailbox_acquisition",
        ["id", "connection"],
    )
    op.create_foreign_key(
        "fk_mailbox_job_own_acquisition",
        "mailbox_monitor_job",
        "mailbox_acquisition",
        ["acquisition", "connection"],
        ["id", "connection"],
    )


def downgrade() -> None:
    # Reinstating the single-account constraint deliberately refuses a multi-active database.
    op.execute(
        "CREATE UNIQUE INDEX uq_mailbox_monitor_active ON mailbox_monitor (slot) WHERE enabled"
    )
    op.drop_constraint("fk_mailbox_job_own_acquisition", "mailbox_monitor_job", type_="foreignkey")
    op.drop_constraint(
        "uq_mailbox_acquisition_id_connection", "mailbox_acquisition", type_="unique"
    )
    op.drop_index("ix_mailbox_monitor_due", table_name="mailbox_monitor")
    profiles.drop(op.get_bind(), checkfirst=False)
