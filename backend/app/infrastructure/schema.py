"""Scoped local enrichment consent and encrypted occurrence records."""

from sqlalchemy import BigInteger, Boolean, Column, ForeignKey, LargeBinary, String, Table

from app.connectors.schema import schema

settings = Table(
    "mailbox_infrastructure_settings",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("enabled", Boolean, nullable=False),
)
results = Table(
    "mailbox_infrastructure_result",
    schema,
    Column("id", String(32), primary_key=True),
    Column(
        "acquisition", String(32), ForeignKey("mailbox_acquisition.id"), nullable=False, index=True
    ),
    Column("payload", LargeBinary, nullable=False),
)
TABLES = (settings, results)
