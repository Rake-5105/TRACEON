"""Mailbox-side transport and scoped storage for static scan findings."""

import hashlib
import os
import socket
import struct
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    Connection,
    ForeignKey,
    LargeBinary,
    String,
    Table,
    select,
)

from app.connectors.contract import Secret, Unavailable
from app.connectors.schema import acquisitions, connections, schema

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes, Owner

VERSION = "attachment-static-1"
Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Token = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_./+-]{1,96}$")]
PartId = Annotated[str, Field(pattern=r"^1(?:\.[0-9]{1,3}){0,10}$")]

settings = Table(
    "mailbox_attachment_settings",
    schema,
    Column("connection", String(32), ForeignKey("mailbox_connection.id"), primary_key=True),
    Column("generation", BigInteger, nullable=False),
    Column("enabled", Boolean, nullable=False),
    Column("ocr", Boolean, nullable=False),
)
results = Table(
    "mailbox_attachment_result",
    schema,
    Column("id", String(32), primary_key=True),
    Column(
        "acquisition", String(32), ForeignKey("mailbox_acquisition.id"), nullable=False, index=True
    ),
    Column("payload", LargeBinary, nullable=False),
)
TABLES = (settings, results)


class ScanModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Part(ScanModel):
    part: PartId
    filename: Annotated[str, Field(max_length=96, pattern=r"^[^/\\:\x00-\x1f]+$")]
    declared: Token
    inline: bool
    transfer: Literal["", "base64", "quoted-printable", "8bit", "7bit", "binary"]
    decoded: int | None = Field(ge=0, le=786432)
    sha256: Hex | None
    detected: Token
    status: Literal[
        "observed", "unsupported", "partial", "limit", "invalid_encoding", "encrypted", "malformed"
    ]
    rules: list[Token] = Field(max_length=16)
    qr_status: Literal["observed", "none_detected"] | None = None
    qr: list[Literal["oversize", "url", "wifi", "mailto", "payment", "other"]] = Field(
        default_factory=list, max_length=8
    )
    ocr_status: Literal["observed", "empty", "unavailable_or_timeout"] | None = None
    ocr_language: Literal["eng"] | None = None
    ocr_words: int | None = Field(default=None, ge=0, le=4096)
    ocr_chars: int | None = Field(default=None, ge=0, le=32768)
    ocr_confidence: float | None = Field(default=None, ge=0, le=100)
    pages: int | None = Field(default=None, ge=0, le=5)
    pages_total: int | None = Field(default=None, ge=0, le=100000)


class Indicator(ScanModel):
    part: PartId
    method: Literal[
        "ocr",
        "qr",
        "pdf_text",
        "pdf_annotation",
        "office_text",
        "office_relationship",
        "archive_text",
        "text",
    ]
    page: int | None = Field(ge=1, le=5)
    host: Annotated[str, Field(pattern=r"^[a-z0-9.:%_-]{1,253}$")] | None = None
    scheme: Literal["http", "https"] | None = None
    url_group: int | None = Field(default=None, ge=1, le=48)
    status: Literal["normalized", "unsupported_or_invalid"]


class Report(ScanModel):
    status: Literal["observed", "partial"]
    scanner_schema: Literal["attachment-static-1"] = Field(alias="schema")
    acquisition_sha256: Hex
    parts: list[Part] = Field(max_length=20)
    urls: list[Indicator] = Field(max_length=48)
    ocr: bool
    antivirus: Literal["disabled"]
    coverage_limited: bool
    scan_ms: float = Field(ge=0, le=15000)


def read_exact(sock: socket.socket, size: int) -> bytes:
    output = bytearray()
    while len(output) < size:
        chunk = sock.recv(size - len(output))
        if not chunk:
            raise ValueError("short_frame")
        output.extend(chunk)
    return bytes(output)


def scan(raw: bytes, ocr: bool) -> Secret:
    path = os.getenv("TRACEON_ATTACHMENT_SOCKET")
    family = getattr(socket, "AF_UNIX", None)
    if not path or family is None:
        return {"status": "unavailable"}
    if not 1 <= len(raw) <= 1048576:
        return {"status": "size_limit"}
    try:
        with socket.socket(family) as sock:
            sock.settimeout(9)
            sock.connect(path)
            sock.sendall(b"TS11" + bytes([ocr]) + struct.pack("!I", len(raw)))
            if read_exact(sock, 1) != b"Y":
                return {"status": "busy"}
            sock.sendall(raw)
            length = struct.unpack("!I", read_exact(sock, 4))[0]
            if not 1 <= length <= 65536:
                return {"status": "failed"}
            output = read_exact(sock, length)
        for status in ("failed", "time_limit", "size_limit"):
            if output == ('{"status":"' + status + '"}').encode():
                return {"status": status}
        report = Report.model_validate_json(output)
        parts = {part.part for part in report.parts}
        if (
            report.acquisition_sha256 != hashlib.sha256(raw).hexdigest()
            or report.ocr != ocr
            or len(parts) != len(report.parts)
            or any(item.part not in parts for item in report.urls)
        ):
            return {"status": "failed"}
        return report.model_dump(exclude_none=True, by_alias=True)
    except (OSError, ValueError, ValidationError):
        return {"status": "unavailable"}


def preferences(conn: Connection, cid: str, generation: int) -> Secret:
    row = (
        conn.execute(
            select(settings.c.enabled, settings.c.ocr).where(
                settings.c.connection == cid, settings.c.generation == generation
            )
        )
        .mappings()
        .first()
    )
    return dict(row) if row else {"enabled": False, "ocr": False}


def configure(svc: "Mailboxes", owner: "Owner", cid: str, enabled: bool, ocr: bool) -> Secret:
    from app.monitoring.service import event

    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        row = svc.connection(conn, owner, cid, locked=True)
        svc.check(row)
        values = {"generation": row["generation"], "enabled": enabled, "ocr": enabled and ocr}
        stmt = svc.insert_unique(conn, settings).values(connection=cid, **values)
        conn.execute(stmt.on_conflict_do_update(index_elements=["connection"], set_=values))
        event(conn, cid, "account", "attachments_enabled" if enabled else "attachments_disabled")
    return {"enabled": enabled, "ocr": enabled and ocr}


def save(
    conn: Connection,
    svc: "Mailboxes",
    cid: str,
    acquisition: str,
    generation: int,
    scanned: Secret,
    ocr: bool,
    *,
    manual: bool = False,
) -> tuple[Secret, bool]:
    status = scanned["status"]
    key = f"{cid}:{acquisition}:{VERSION}:{generation}:{ocr}:{manual}:{status}"
    rid = hashlib.sha256(key.encode()).hexdigest()[:32]
    if conn.execute(select(results.c.id).where(results.c.id == rid)).scalar_one_or_none():
        return {"id": rid, "status": status}, False
    try:
        with conn.begin_nested():
            payload = svc.vault.seal(
                "attachment_scan", f"{cid}:{rid}", dict(scanned, analyzer=VERSION, manual=manual)
            )
            conn.execute(results.insert().values(id=rid, acquisition=acquisition, payload=payload))
    except Exception:
        return {"status": "unavailable"}, False
    return {"id": rid, "status": status}, True


def detail(svc: "Mailboxes", owner: "Owner", cid: str, rid: str) -> Secret:
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        payload = conn.execute(
            select(results.c.payload)
            .join(acquisitions, acquisitions.c.id == results.c.acquisition)
            .join(connections, connections.c.id == acquisitions.c.connection)
            .where(
                results.c.id == rid,
                acquisitions.c.connection == cid,
                connections.c.owner == owner.name,
            )
        ).scalar_one_or_none()
    if payload is None:
        raise Unavailable("attachment_result_not_found", 404)
    return svc.vault.open("attachment_scan", f"{cid}:{rid}", payload)
