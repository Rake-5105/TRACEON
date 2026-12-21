"""Additive intelligence, scoped sightings, work and assessment history."""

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
)

from app.connectors.schema import schema

sequence = BigInteger().with_variant(Integer, "sqlite")
preferences = Table(
    "ti_mailbox_preference",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("enabled", Boolean, nullable=False),
)
sightings = Table(
    "ti_sighting",
    schema,
    Column("id", sequence, primary_key=True),
    Column("acquisition", String(32), ForeignKey("mailbox_acquisition.id"), nullable=False),
    Column("kind", String(8), nullable=False),
    Column("key", String(64), nullable=False),
    Column("payload", LargeBinary, nullable=False),
    Column("pending", Boolean, nullable=False, default=True),
    Index("uq_ti_sighting", "acquisition", "kind", "key", unique=True),
    Index("ix_ti_sighting_match", "kind", "key", "id"),
    Index("ix_ti_sighting_pending", "pending", "id"),
)
findings = Table(
    "ti_finding",
    schema,
    Column("id", sequence, primary_key=True),
    Column("scope", String(64), nullable=False),
    Column("source", String(24), nullable=False),
    Column("kind", String(8), nullable=False),
    Column("key", String(64), nullable=False),
    Column("classification", String(16), nullable=False),
    Column("score", Integer),
    Column("reference", String(80)),
    Column("provider_observed", Float),
    Column("first_seen", Float, nullable=False),
    Column("last_seen", Float, nullable=False),
    Column("expires", Float, nullable=False),
    Column("payload", LargeBinary, nullable=False),
    Column("current", Boolean, nullable=False),
    Column("pending", Boolean, nullable=False),
    Column("cursor", sequence, nullable=False, default=0),
    Index("ix_ti_finding_match", "kind", "key", "scope", "current"),
    Index("ix_ti_finding_pending", "pending", "id"),
)
revisions = Table(
    "ti_revision",
    schema,
    Column("id", sequence, primary_key=True),
    Column("sighting", ForeignKey("ti_sighting.id"), nullable=False),
    Column("finding", ForeignKey("ti_finding.id"), nullable=False),
    Column("recorded", Float, nullable=False),
    Column("reason", String(24), nullable=False),
    Column("prior_state", String(24)),
    Column("state", String(24), nullable=False),
    Column("ml_state", String(32)),
    Column("ml_version", String(32)),
    Column("evidence", JSON, nullable=False),
    Index("uq_ti_revision", "sighting", "finding", unique=True),
)
audit = Table(
    "ti_audit",
    schema,
    Column("id", sequence, primary_key=True),
    Column("owner", String(64), nullable=False),
    Column("operation", String(24), nullable=False),
    Column("recorded", Float, nullable=False),
    Column("count", Integer, nullable=False),
)
schedule = Table(
    "ti_schedule",
    schema,
    Column("source", String(24), primary_key=True),
    Column("due", Float, nullable=False),
    Column("lease", String(32)),
    Column("lease_until", Float, nullable=False, default=0),
    Column("status", String(24), nullable=False, default="pending"),
    Column("failures", Integer, nullable=False, default=0),
    Column("last_success", Float),
    Column("count", Integer, nullable=False, default=0),
)
TABLES = (preferences, sightings, findings, revisions, audit, schedule)
