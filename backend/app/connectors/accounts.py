"""Owner-visible metadata for an existing verified connection."""

from sqlalchemy import Column, Float, ForeignKey, String, Table

from .schema import schema

profiles = Table(
    "mailbox_account_profile",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("label", String(80)),
    Column("config_ref", String(64)),
    Column("created_at", Float),
    Column("consented_at", Float),
    Column("updated_at", Float),
    Column("dispatch_at", Float),
)
