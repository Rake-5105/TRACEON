"""Add encrypted evidence and append-only custody relations."""

from alembic import op
from app.connectors.schema import schema
from app.evidence.schema import IMMUTABLE, TABLES

revision = "0010_phase14_evidence"
down_revision = "0009_phase13_insights"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    schema.create_all(bind=conn, tables=TABLES, checkfirst=False)
    if conn.dialect.name == "postgresql":
        op.execute("""
            CREATE FUNCTION phase14_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'immutable evidence relation'; END; $$
        """)
        for table in IMMUTABLE:
            op.execute(f"""
                CREATE TRIGGER phase14_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
                ON {table.name} FOR EACH STATEMENT EXECUTE FUNCTION phase14_append_only()
            """)


def downgrade() -> None:
    conn = op.get_bind()
    schema.drop_all(bind=conn, tables=TABLES, checkfirst=False)
    if conn.dialect.name == "postgresql":
        op.execute("DROP FUNCTION phase14_append_only()")
