"""Bounded Phase 13 evidence, projections and signed-in review records."""

from sqlalchemy import (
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

preferences = Table(
    "insight_preference",
    schema,
    Column("mailbox", ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("campaigns", Boolean, nullable=False),
    Column("behavior", Boolean, nullable=False),
    Column("window_days", Integer, nullable=False),
    Column("similarity", Float, nullable=False),
    Column("rules", Boolean, nullable=False),
    Column("due", Float, nullable=False),
    Column("last_run", Float),
    Column("requested", Float),
    Column("status", String(24), nullable=False),
    Column("profile", LargeBinary),
    Index("ix_insight_due", "due", "mailbox"),
)
samples = Table(
    "insight_sample",
    schema,
    Column("acquisition", ForeignKey("mailbox_acquisition.id"), primary_key=True),
    Column("generation", BigInteger, primary_key=True),
    Column("campaigns", Boolean, nullable=False),
    Column("behavior", Boolean, nullable=False),
    Column("legacy", Boolean, nullable=False, default=False),
    Column("payload", LargeBinary, nullable=False),
)
leads = Table(
    "insight_campaign",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("generation", BigInteger, nullable=False),
    Column("first_at", Float, nullable=False),
    Column("last_at", Float, nullable=False),
    Column("updated", Float, nullable=False),
    Column("severity", String(12), nullable=False),
    Column("status", String(16), nullable=False, default="candidate"),
    Column("active", Boolean, nullable=False),
    Index("ix_insight_lead_mailbox", "mailbox", "generation", "id"),
)
members = Table(
    "insight_campaign_member",
    schema,
    Column("campaign", ForeignKey("insight_campaign.id"), primary_key=True),
    Column("acquisition", ForeignKey("mailbox_acquisition.id"), primary_key=True),
    Index("ix_insight_member_email", "acquisition", "campaign"),
)
edges = Table(
    "insight_campaign_edge",
    schema,
    Column("campaign", ForeignKey("insight_campaign.id"), primary_key=True),
    Column("left_email", ForeignKey("mailbox_acquisition.id"), primary_key=True),
    Column("right_email", ForeignKey("mailbox_acquisition.id"), primary_key=True),
    Column("payload", LargeBinary, nullable=False),
)
indicators = Table(
    "insight_campaign_indicator",
    schema,
    Column("campaign", ForeignKey("insight_campaign.id"), primary_key=True),
    Column("kind", String(12), primary_key=True),
    Column("key", String(64), primary_key=True),
    Index("ix_insight_indicator", "kind", "key", "campaign"),
)
anomalies = Table(
    "insight_anomaly",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("generation", BigInteger, nullable=False),
    Column("acquisition", ForeignKey("mailbox_acquisition.id"), nullable=False),
    Column("category", String(32), nullable=False),
    Column("status", String(16), nullable=False, default="new"),
    Column("detected", Float, nullable=False),
    Column("payload", LargeBinary, nullable=False),
    Index("ix_insight_anomaly_mailbox", "mailbox", "generation", "id"),
)
reviews = Table(
    "insight_review",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("actor", String(64), nullable=False),
    Column("target", String(32), nullable=False),
    Column("kind", String(12), nullable=False),
    Column("recorded", Float, nullable=False),
    Column("payload", LargeBinary, nullable=False),
    Index("ix_insight_review_target", "mailbox", "kind", "target", "recorded"),
)
TABLES = (preferences, samples, leads, members, edges, indicators, anomalies, reviews)
