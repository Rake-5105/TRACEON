"""Durable local response state and append-only history."""

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    Table,
    UniqueConstraint,
)

from app.connectors.schema import schema

policies = Table(
    "response_policy",
    schema,
    Column("mailbox", ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("mode", String(24), nullable=False),
    Column("separate_approver", Boolean, nullable=False),
    Column("risk_required", Boolean, nullable=False),
    Column("actor", String(64), nullable=False),
    Column("at", Float, nullable=False),
    CheckConstraint(
        "mode IN ('monitoring', 'recommendation', 'approval', 'dry_run')",
        name="ck_response_policy_mode",
    ),
)
requests = Table(
    "response_request",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("acquisition", String(32), nullable=False),
    Column("generation", BigInteger, nullable=False),
    Column("nonce", String(32), nullable=False),
    Column("action", String(16), nullable=False),
    Column("status", String(16), nullable=False),
    Column("requester", String(64), nullable=False),
    Column("approver", String(64)),
    Column("created", Float, nullable=False),
    Column("approved", Float),
    Column("expires", Float, nullable=False),
    Column("policy_version", Integer, nullable=False),
    Column("model_version", String(32)),
    Column("reason", LargeBinary, nullable=False),
    UniqueConstraint("mailbox", "nonce", name="uq_response_request_nonce"),
    UniqueConstraint("id", "mailbox", "acquisition", name="uq_response_request_target"),
    ForeignKeyConstraint(
        ["acquisition", "mailbox"], ["mailbox_acquisition.id", "mailbox_acquisition.connection"]
    ),
    CheckConstraint("action IN ('quarantine', 'restore')", name="ck_response_request_action"),
    CheckConstraint(
        "status IN ('pending', 'approved', 'rejected', 'cancelled', 'succeeded')",
        name="ck_response_request_status",
    ),
    Index("ix_response_mailbox_requests", "mailbox", "created", "id"),
)
quarantine = Table(
    "response_quarantine",
    schema,
    Column("acquisition", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("active", Boolean, nullable=False),
    Column("request", String(32), nullable=False),
    Column("updated", Float, nullable=False),
    Index("ix_response_mailbox_quarantine", "mailbox", "active", "updated", "acquisition"),
    ForeignKeyConstraint(
        ["request", "mailbox", "acquisition"],
        [
            "response_request.id",
            "response_request.mailbox",
            "response_request.acquisition",
        ],
    ),
)
incidents = Table(
    "response_incident",
    schema,
    Column("acquisition", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("severity", String(12), nullable=False),
    Column("status", String(24), nullable=False),
    Column("created", Float, nullable=False),
    Column("updated", Float, nullable=False),
    Index("ix_response_mailbox_incidents", "mailbox", "updated", "acquisition"),
    ForeignKeyConstraint(
        ["acquisition", "mailbox"], ["mailbox_acquisition.id", "mailbox_acquisition.connection"]
    ),
)
indicators = Table(
    "response_indicator",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("kind", String(16), nullable=False),
    Column("mode", String(8), nullable=False),
    Column("lookup", String(64), nullable=False),
    Column("value", LargeBinary, nullable=False),
    Column("reason", LargeBinary, nullable=False),
    Column("actor", String(64), nullable=False),
    Column("created", Float, nullable=False),
    Column("expires", Float),
    Column("enabled", Boolean, nullable=False),
    UniqueConstraint("mailbox", "kind", "mode", "lookup", name="uq_response_indicator"),
)
journal = Table(
    "response_journal",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("acquisition", String(32)),
    Column("target", String(32)),
    Column("actor", String(64), nullable=False),
    Column("action", String(32), nullable=False),
    Column("at", Float, nullable=False),
    Column("request_id", String(96), nullable=False),
    Column("policy_version", Integer),
    Column("model_version", String(32)),
    Column("detail", LargeBinary),
    Index("ix_response_mailbox_history", "mailbox", "at", "id"),
    ForeignKeyConstraint(
        ["acquisition", "mailbox"], ["mailbox_acquisition.id", "mailbox_acquisition.connection"]
    ),
)

TABLES = (policies, requests, quarantine, incidents, indicators, journal)
