"""Add local response, incident and append-only history tables."""

from alembic import op
from app.connectors.schema import schema
from app.response.schema import TABLES

revision = "0012_phase16_response"
down_revision = "0011_phase15_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    schema.create_all(bind=conn, tables=TABLES, checkfirst=False)
    if conn.dialect.name == "postgresql":
        for name in ("response_policy", "response_journal"):
            op.execute(f"""
                CREATE TRIGGER phase16_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
                ON {name} FOR EACH STATEMENT EXECUTE FUNCTION phase14_append_only()
            """)


def downgrade() -> None:
    schema.drop_all(bind=op.get_bind(), tables=TABLES, checkfirst=False)
