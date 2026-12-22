"""Fixed Phase 06 schema, shared by the migration and connector store."""

from sqlalchemy import (
    BigInteger,
    Column,
    ForeignKey,
    LargeBinary,
    MetaData,
    String,
    Table,
    UniqueConstraint,
)

schema = MetaData()
sessions = Table(
    "mailbox_owner_session",
    schema,
    Column("sid", String(64), primary_key=True),
    Column("owner", String(64), nullable=False, index=True),
    Column("csrf", String(64), nullable=False),
    Column("expiry", BigInteger, nullable=False, index=True),
)
flows = Table(
    "mailbox_oauth_flow",
    schema,
    Column("state", String(64), primary_key=True),
    Column(
        "sid",
        String(64),
        ForeignKey("mailbox_owner_session.sid", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column("provider", String(12), nullable=False),
    Column("expiry", BigInteger, nullable=False, index=True),
    Column("payload", LargeBinary, nullable=False),
)
connections = Table(
    "mailbox_connection",
    schema,
    Column("id", String(32), primary_key=True),
    Column("owner", String(64), nullable=False, index=True),
    Column("provider", String(12), nullable=False),
    Column("account", String(64), nullable=False),
    Column("tenant", String(64), nullable=False),
    Column("status", String(32), nullable=False),
    Column("generation", BigInteger, nullable=False),
    Column("cooldown", BigInteger, nullable=False),
    Column("secret", LargeBinary, nullable=True),
    UniqueConstraint("owner", "provider", "tenant", "account", name="uq_mailbox_account_scope"),
)
selections = Table(
    "mailbox_selection",
    schema,
    Column("handle", String(64), primary_key=True),
    Column(
        "sid",
        String(64),
        ForeignKey("mailbox_owner_session.sid", ondelete="CASCADE"),
        nullable=False,
        index=True,
    ),
    Column(
        "connection", String(32), ForeignKey("mailbox_connection.id"), nullable=False, index=True
    ),
    Column("generation", BigInteger, nullable=False),
    Column("expiry", BigInteger, nullable=False, index=True),
    Column("payload", LargeBinary, nullable=False),
)
acquisitions = Table(
    "mailbox_acquisition",
    schema,
    Column("id", String(32), primary_key=True),
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), nullable=False),
    Column("message_key", String(64), nullable=False),
    Column("digest", String(64), nullable=False),
    Column("acquired_at", String(40), nullable=False),
    Column("provider_time", String(40), nullable=True),
    Column("parser_version", String(16), nullable=False),
    Column("representation", String(32), nullable=False),
    Column("byte_count", BigInteger, nullable=False),
    UniqueConstraint("connection", "message_key", "digest", name="uq_mailbox_acquired_version"),
    # PostgreSQL gets this constraint from the Phase 08 migration.
    UniqueConstraint("id", "connection", name="uq_mailbox_acquisition_id_connection").ddl_if(
        dialect="sqlite"
    ),
)
