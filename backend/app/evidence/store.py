"""Atomic preservation and serialized custody under the mailbox owner boundary."""

import base64
import logging
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import Connection, func, select, update
from sqlalchemy.engine import RowMapping

from app.connectors.contract import Acquired, Secret, Unavailable
from app.connectors.schema import acquisitions, connections

from .integrity import (
    MAX_CASE,
    MAX_EVENTS,
    MAX_ITEMS,
    ZERO,
    canonical,
    chain_valid,
    event_digest,
    sha256,
)
from .mime import Object, extract_objects
from .schema import alerts, blobs, collections, controls, events, objects, preferences

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes, Owner

LOGGER = logging.getLogger(__name__)
DAY = 86400


def scoped(conn: Connection, svc: "Mailboxes", mailbox: str, case: str, actor: str) -> RowMapping:
    """All mutations lock this row. The mailbox join derives owner authority."""
    result = (
        conn.execute(
            select(collections)
            .join(
                connections,
                connections.c.id == collections.c.mailbox,
            )
            .where(
                collections.c.id == case,
                collections.c.mailbox == mailbox,
                connections.c.owner == actor,
            )
            .with_for_update(of=collections)
        )
        .mappings()
        .first()
    )
    if result is None:
        raise Unavailable("collection_not_found", 404)
    return result


def create(svc: "Mailboxes", owner: "Owner", mailbox: str, title: str) -> Secret:
    case = uuid.uuid4().hex
    when = time.time()
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        svc.connection(conn, owner, mailbox, locked=True)
        if (
            conn.execute(
                select(func.count())
                .select_from(collections)
                .where(
                    collections.c.mailbox == mailbox,
                )
            ).scalar_one()
            >= 32
        ):
            raise Unavailable("collection_limit", 409)
        conn.execute(
            collections.insert().values(
                id=case,
                mailbox=mailbox,
                created=when,
                status="open",
                head=svc.vault.seal("evidence_head", case, {"count": 0, "hash": ZERO}),
                title=svc.vault.seal("evidence_title", case, {"title": title}),
            )
        )
        append(conn, svc, case, "COLLECTION_CREATED", owner.name, reason="dedicated_test")
    return {"id": case, "title": title, "status": "open", "created": when}


def append(
    conn: Connection,
    svc: "Mailboxes",
    case: str,
    kind: str,
    actor: str,
    *,
    evidence: str | None = None,
    reason: str = "",
    details: Secret | None = None,
) -> Secret:
    row = (
        conn.execute(
            select(collections.c.head, collections.c.count)
            .where(collections.c.id == case)
            .with_for_update()
        )
        .mappings()
        .one()
    )
    head = svc.vault.open("evidence_head", case, row["head"])
    if head["count"] != row["count"]:
        raise Unavailable("custody_integrity_error", 409)
    previous, count = head["hash"], row["count"]
    tail = conn.execute(
        select(events.c.sequence, events.c.digest, events.c.id)
        .where(
            events.c.collection == case,
        )
        .order_by(events.c.sequence.desc())
        .limit(1)
    ).first()
    if (tail is None and count != 0) or (tail is not None and tail[:2] != (count, previous)):
        raise Unavailable("custody_integrity_error", 409)
    seq = count + 1
    if seq > MAX_EVENTS:
        raise Unavailable("custody_capacity", 409)
    uid = uuid.uuid4().hex
    now = time.time()
    entry = dict(
        id=uid,
        sequence=seq,
        collection=case,
        evidence=evidence,
        kind=kind,
        actor=actor,
        stamp=now,
        reason=reason,
        description=kind.lower().replace("_", " "),
        previous_event=tail.id if tail is not None else None,
        details=details or {},
    )
    digest = event_digest(previous, entry)
    conn.execute(
        events.insert().values(
            collection=case,
            sequence=seq,
            id=uid,
            evidence=evidence,
            stamp=now,
            kind=kind,
            previous=previous,
            digest=digest,
            payload=svc.vault.seal("evidence_custody", f"{case}:{seq}", entry),
        )
    )
    conn.execute(
        update(collections)
        .where(collections.c.id == case)
        .values(
            count=seq,
            head=svc.vault.seal("evidence_head", case, {"count": seq, "hash": digest}),
        )
    )
    return entry


def record_alert(conn: Connection, svc: "Mailboxes", case: str, kind: str, actor: str) -> None:
    aid = uuid.uuid4().hex
    conn.execute(
        alerts.insert().values(
            id=aid,
            collection=case,
            created=time.time(),
            kind=kind,
            payload=svc.vault.seal("evidence_alert", aid, {"actor": actor}),
        )
    )
    LOGGER.warning("evidence_integrity_alert")


def custody(conn: Connection, svc: "Mailboxes", case: str) -> tuple[bool, list[Secret]]:
    entries: list[Secret] = []
    row = (
        conn.execute(
            select(collections.c.count, collections.c.head).where(collections.c.id == case)
        )
        .mappings()
        .one()
    )
    try:
        head = svc.vault.open("evidence_head", case, row["head"])
        for item in conn.execute(
            select(events)
            .where(events.c.collection == case)
            .order_by(events.c.sequence)
            .limit(MAX_EVENTS + 1)
        ).mappings():
            entry = svc.vault.open(
                "evidence_custody", f"{case}:{item['sequence']}", item["payload"]
            )
            if any(
                entry[key] != item[key] for key in ("id", "evidence", "stamp", "kind", "sequence")
            ):
                return False, []
            entries.append(dict(entry=entry, previous=item["previous"], hash=item["digest"]))
        valid = head["count"] == row["count"] and chain_valid(
            entries,
            head["count"],
            head["hash"],
            case,
        )
        return (True, entries) if valid else (False, [])
    except (Unavailable, ValueError, KeyError, TypeError):
        return False, []


def meta(svc: "Mailboxes", row: RowMapping) -> Secret:
    binding = f"{row['collection']}:{row['id']}"
    document = svc.vault.open("evidence_metadata", binding, row["metadata"])
    values = ("collection", "id", "kind", "size", "digest", "part", "acquisition", "stored")
    if any(document.get(key) != row[key] for key in values):
        raise Unavailable("evidence_metadata_integrity_error", 409)
    return document


def inspect(
    conn: Connection,
    svc: "Mailboxes",
    row: RowMapping,
) -> tuple[Secret, bytes | None]:
    check: Secret = dict(
        expected=row["digest"],
        actual=None,
        method="sha256_decrypted_bytes",
        status="verification_error",
    )
    try:
        document = meta(svc, row)
    except Unavailable:
        check["expected"] = None
        return check, None
    value = conn.execute(
        select(blobs.c.ciphertext).where(blobs.c.id == row["id"])
    ).scalar_one_or_none()
    if value is None:
        check["status"] = "missing"
        return check, None
    try:
        envelope = svc.vault.open("evidence_blob", f"{row['collection']}:{row['id']}", value)
        data = base64.b64decode(envelope["bytes"], validate=True)
    except (Unavailable, ValueError, TypeError, KeyError):
        check["status"] = "corrupted"
        return check, None
    check["actual"] = sha256(data)
    check["status"] = (
        "verified"
        if (check["actual"] == document["digest"] and len(data) == document["size"])
        else "modified"
    )
    return check, data if check["status"] == "verified" else None


def verify(
    conn: Connection,
    svc: "Mailboxes",
    row: RowMapping,
    actor: str,
    reason: str,
) -> tuple[Secret, bytes | None]:
    check, data = inspect(conn, svc, row)
    verification = append(
        conn,
        svc,
        row["collection"],
        "EVIDENCE_VERIFIED",
        actor,
        evidence=row["id"],
        reason=reason,
        details=check,
    )
    if check["status"] != "verified":
        LOGGER.warning("evidence_object_integrity_failure")
    return dict(check, event=verification["id"], stamp=verification["stamp"]), data


def rows_for(conn: Connection, case: str) -> list[RowMapping]:
    return list(
        conn.execute(
            select(objects, controls.c.restricted, controls.c.retain_until)
            .outerjoin(controls, controls.c.id == objects.c.id)
            .where(objects.c.collection == case)
            .order_by(objects.c.id)
            .limit(MAX_ITEMS + 1)
        ).mappings()
    )


def preserve(
    conn: Connection,
    svc: "Mailboxes",
    mailbox: str,
    case: str,
    owner: str,
    actor: str,
    message: Acquired,
    when: str,
    *,
    acquisition: str | None = None,
    reference: str | None = None,
    filename: str | None = None,
    snapshots: Secret | None = None,
) -> Secret:
    scope = scoped(conn, svc, mailbox, case, owner)
    if scope["status"] == "closed":
        raise Unavailable("collection_closed", 409)
    original = sha256(message.mime)
    if acquisition is not None:
        expected = conn.execute(
            select(acquisitions.c.digest).where(
                acquisitions.c.id == acquisition,
                acquisitions.c.connection == mailbox,
            )
        ).scalar_one_or_none()
        if expected != original:
            raise Unavailable("evidence_source_integrity_error", 409)
    source = acquisition or original
    extant: list[str] = list(
        conn.execute(
            select(objects.c.id)
            .where(
                objects.c.collection == case,
                objects.c.source_key == source,
            )
            .order_by(objects.c.id)
        )
        .scalars()
        .all()
    )
    if extant:
        return {"status": "duplicate", "ids": list(extant)}
    inventory = extract_objects(message.mime, filename, local=acquisition is None)
    if snapshots:
        for name in ("headers", "infrastructure", "attachments", "research", "intelligence"):
            if snapshots.get(name) is not None:
                data = canonical(snapshots[name])
                if len(data) <= 131072:
                    inventory.append(
                        Object(
                            "analysis",
                            name,
                            data,
                            {
                                "filename": None,
                                "declared_mime": "application/json",
                                "source_module": name,
                            },
                        )
                    )
    totals = (
        conn.execute(
            select(func.count(objects.c.id), func.coalesce(func.sum(objects.c.size), 0)).where(
                objects.c.collection == case
            )
        )
        .mappings()
        .one()
    )
    count, size = totals["count"], totals["coalesce"]
    if (
        count + len(inventory) > MAX_ITEMS
        or size + sum(len(obj.data) for obj in inventory) > MAX_CASE
    ):
        raise Unavailable("collection_size_limit", 409)
    ids = []
    root = uuid.uuid4().hex
    for obj in inventory:
        oid = root if obj.kind == "eml" else uuid.uuid4().hex
        stamp = time.time()
        basic = dict(
            id=oid,
            collection=case,
            acquisition=acquisition,
            kind=obj.kind,
            size=len(obj.data),
            digest=sha256(obj.data),
            part=obj.part,
            stored=stamp,
        )
        document = dict(
            **basic,
            mailbox=mailbox,
            acquired=when,
            actor=actor,
            representation=message.representation,
            provider_time=message.received,
            provider_reference=reference,
            parent=None if obj.kind == "eml" else root,
            details=obj.details,
        )
        binding = f"{case}:{oid}"
        conn.execute(
            objects.insert().values(
                **basic,
                source_key=source,
                metadata=svc.vault.seal("evidence_metadata", binding, document),
            )
        )
        append(
            conn,
            svc,
            case,
            "EVIDENCE_ACQUIRED",
            actor,
            evidence=oid,
            details={"sha256": basic["digest"], "acquired": when},
        )
        conn.execute(
            blobs.insert().values(
                id=oid,
                ciphertext=svc.vault.seal(
                    "evidence_blob",
                    binding,
                    {"bytes": base64.b64encode(obj.data).decode("ascii")},
                ),
            )
        )
        conn.execute(controls.insert().values(id=oid, retain_until=stamp + 30 * DAY))
        append(
            conn,
            svc,
            case,
            "EVIDENCE_STORED",
            actor,
            evidence=oid,
            details={"sha256": basic["digest"], "bytes": basic["size"]},
        )
        stored = conn.execute(select(objects).where(objects.c.id == oid)).mappings().one()
        result, _ = verify(conn, svc, stored, actor, "post_storage")
        if result["status"] != "verified":
            raise Unavailable("evidence_storage_verification_failed", 503)
        ids.append(oid)
    return {"status": "preserved", "ids": ids, "coverage": inventory[0].details["coverage"]}


def monitor_capture(
    conn: Connection,
    svc: "Mailboxes",
    cid: str,
    generation: int,
    owner: str,
    aid: str,
    message: Acquired,
    when: str,
    reference: str,
    snapshots: Callable[[], Secret],
) -> Secret | None:
    try:
        with conn.begin_nested():
            case = conn.execute(
                select(preferences.c.collection).where(
                    preferences.c.mailbox == cid,
                    preferences.c.generation == generation,
                )
            ).scalar_one_or_none()
            if case:
                return preserve(
                    conn,
                    svc,
                    cid,
                    case,
                    owner,
                    "monitor_service",
                    message,
                    when,
                    acquisition=aid,
                    reference=reference,
                    snapshots=snapshots(),
                )
    except Exception:
        LOGGER.warning("evidence_preservation_unavailable")
        return {"status": "unavailable"}
    return None


def now_iso() -> str:
    return datetime.now(UTC).isoformat()
