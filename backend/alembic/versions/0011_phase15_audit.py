"""Add append-only operational audit events without touching existing records."""

from alembic import op
from app.connectors.audit import audit_events

revision = "0011_phase15_audit"
down_revision = "0010_phase14_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    audit_events.create(conn)
    if conn.dialect.name == "postgresql":
        op.execute("""
            CREATE TRIGGER phase15_audit_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
            ON mailbox_security_audit FOR EACH STATEMENT
            EXECUTE FUNCTION phase14_append_only()
        """)


def downgrade() -> None:
    audit_events.drop(op.get_bind())
