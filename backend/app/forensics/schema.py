"""Encrypted derived forensic results and separate per-generation consent."""

from sqlalchemy import BigInteger, Boolean, Column, ForeignKey, LargeBinary, String, Table

from app.connectors.schema import schema

settings = Table(
    "mailbox_forensic_settings",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("enabled", Boolean, nullable=False),
)
results = Table(
    "mailbox_forensic_result",
    schema,
    Column("acquisition", String(32), ForeignKey("mailbox_acquisition.id"), primary_key=True),
    Column("parser", String(32), primary_key=True),
    Column("policy", String(32), primary_key=True),
    Column("context", String(32), primary_key=True),
    Column("status", String(16), nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
TABLES = (settings, results)
