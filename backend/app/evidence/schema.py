"""Phase 14 relational evidence, object encryption, and independent records."""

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
    UniqueConstraint,
)

from app.connectors.schema import schema

collections = Table(
    "evidence_collection",
    schema,
    Column("id", String(32), primary_key=True),
    Column("mailbox", ForeignKey("mailbox_connection.id"), nullable=False),
    Column("created", Float, nullable=False),
    Column("status", String(16), nullable=False),
    Column("count", Integer, nullable=False, default=0),
    Column("head", LargeBinary, nullable=False),
    Column("title", LargeBinary, nullable=False),
    Index("ix_evidence_collection_mailbox", "mailbox", "id"),
)
preferences = Table(
    "evidence_preference",
    schema,
    Column("mailbox", ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("collection", ForeignKey("evidence_collection.id")),
)
objects = Table(
    "evidence_object",
    schema,
    Column("id", String(32), primary_key=True),
    Column("collection", ForeignKey("evidence_collection.id"), nullable=False),
    Column("acquisition", ForeignKey("mailbox_acquisition.id")),
    Column("source_key", String(64), nullable=False),
    Column("part", String(48), nullable=False),
    Column("kind", String(16), nullable=False),
    Column("size", BigInteger, nullable=False),
    Column("digest", String(64), nullable=False),
    Column("stored", Float, nullable=False),
    Column("metadata", LargeBinary, nullable=False),
    UniqueConstraint("collection", "source_key", "part", name="uq_evidence_source_part"),
    Index("ix_evidence_collection_object", "collection", "id"),
)
blobs = Table(
    "evidence_blob",
    schema,
    Column("id", ForeignKey("evidence_object.id"), primary_key=True),
    Column("ciphertext", LargeBinary, nullable=False),
)
controls = Table(
    "evidence_control",
    schema,
    Column("id", ForeignKey("evidence_object.id"), primary_key=True),
    Column("restricted", Boolean, nullable=False, default=False),
    Column("retain_until", Float, nullable=False),
)
events = Table(
    "evidence_custody",
    schema,
    Column("collection", ForeignKey("evidence_collection.id"), primary_key=True),
    Column("sequence", Integer, primary_key=True),
    Column("id", String(32), nullable=False, unique=True),
    Column("evidence", ForeignKey("evidence_object.id"), index=True),
    Column("stamp", Float, nullable=False),
    Column("kind", String(40), nullable=False),
    Column("previous", String(64), nullable=False),
    Column("digest", String(64), nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
manifests = Table(
    "evidence_manifest",
    schema,
    Column("id", String(32), primary_key=True),
    Column("collection", ForeignKey("evidence_collection.id"), nullable=False, index=True),
    Column("created", Float, nullable=False),
    Column("digest", String(64), nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
exports = Table(
    "evidence_export",
    schema,
    Column("id", String(32), primary_key=True),
    Column("collection", ForeignKey("evidence_collection.id"), nullable=False, index=True),
    Column("created", Float, nullable=False),
    Column("digest", String(64), nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
alerts = Table(
    "evidence_integrity_alert",
    schema,
    Column("id", String(32), primary_key=True),
    Column("collection", ForeignKey("evidence_collection.id"), nullable=False, index=True),
    Column("created", Float, nullable=False),
    Column("kind", String(32), nullable=False),
    Column("payload", LargeBinary, nullable=False),
)
TABLES = (collections, preferences, objects, blobs, controls, events, manifests, exports, alerts)
IMMUTABLE = (objects, blobs, events, manifests, exports, alerts)
