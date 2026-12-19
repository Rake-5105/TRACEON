"""Phase 07 durable discovery, dispatch and owner-facing event records."""

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Table,
    UniqueConstraint,
)

from app.connectors.schema import schema

monitors = Table(
    "mailbox_monitor",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("enabled", Boolean, nullable=False),
    Column("experimental", Boolean, nullable=False),
    Column("slot", Integer, nullable=False, default=1),
    Column("state", String(32), nullable=False),
    Column("transport", String(32), nullable=False),
    Column("baseline", Float),
    Column("last_sync", Float),
    Column("heartbeat", Float),
    Column("next_sync", Float, nullable=False),
    Column("gap", String(64)),
    Column("error", String(64)),
    Column("failures", Integer, nullable=False, default=0),
    Column("sequence", BigInteger, nullable=False, default=0),
    Column("sync_token", String(32)),
    Column("sync_until", Float, nullable=False, default=0),
    Column("cursor", LargeBinary),
    Column("continuation", LargeBinary),
)
Index(
    "uq_mailbox_monitor_active",
    monitors.c.slot,
    unique=True,
    postgresql_where=monitors.c.enabled,
    sqlite_where=monitors.c.enabled,
)

jobs = Table(
    "mailbox_monitor_job",
    schema,
    Column("id", String(32), primary_key=True),
    Column("connection", String(32), ForeignKey("mailbox_monitor.connection"), nullable=False),
    Column("generation", BigInteger, nullable=False),
    Column("page", BigInteger, nullable=False),
    Column("message_key", String(64), nullable=False),
    Column("reference", LargeBinary, nullable=False),
    Column("discovered_at", Float, nullable=False),
    Column("state", String(24), nullable=False),
    Column("error", String(64)),
    Column("attempts", Integer, nullable=False, default=0),
    Column("publish_failures", Integer, nullable=False, default=0),
    Column("available_at", Float, nullable=False),
    Column("lease", String(32)),
    Column("leased_until", Float, nullable=False, default=0),
    Column("acquisition", String(32), ForeignKey("mailbox_acquisition.id")),
    UniqueConstraint(
        "connection",
        "generation",
        "page",
        "message_key",
        name="uq_mailbox_monitor_page_message",
    ),
    Index("ix_mailbox_monitor_dispatch", "connection", "generation", "state", "available_at"),
)

results = Table(
    "mailbox_monitor_result",
    schema,
    Column("acquisition", String(32), ForeignKey("mailbox_acquisition.id"), primary_key=True),
    Column("version", String(32), primary_key=True),
    Column("state", String(32), nullable=False),
    Column("observations", JSON, nullable=False),
    Column("recorded_at", Float, nullable=False),
)

events = Table(
    "mailbox_monitor_event",
    schema,
    Column("id", BigInteger().with_variant(Integer, "sqlite"), primary_key=True),
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), nullable=False),
    Column("kind", String(24), nullable=False),
    Column("state", String(32), nullable=False),
    Column("at", Float, nullable=False),
    Column("detail", JSON, nullable=False),
    Index("ix_mailbox_monitor_event_replay", "connection", "id"),
)
hints = Table(
    "mailbox_monitor_hint",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_monitor.connection"), primary_key=True),
    Column("generation", BigInteger, primary_key=True),
    Column("event_key", String(64), primary_key=True),
    Column("observed_at", Float, nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
subscriptions = Table(
    "mailbox_monitor_subscription",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_monitor.connection"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("provider", String(12), nullable=False),
    Column("key", String(64), unique=True),
    Column("expiry", Float, nullable=False),
    Column("renewal", Float, nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
TABLES = (monitors, jobs, results, events, hints, subscriptions)
