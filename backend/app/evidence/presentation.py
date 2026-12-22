"""Bounded, provenance-aware timelines, manifests and verified ZIP exports."""

import io
import time
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from zipfile import ZIP_STORED, ZipFile

from sqlalchemy import Connection, select
from sqlalchemy.engine import RowMapping

from app.connectors.contract import Secret, Unavailable
from app.connectors.schema import connections
from app.insights.schema import anomalies, leads, members, preferences
from app.intelligence.schema import revisions, sightings
from app.monitoring.schema import results

from .integrity import MAX_PACKAGE, ZERO, canonical, sha256, verify_package
from .schema import exports, manifests
from .store import append, custody, meta, record_alert, rows_for, verify

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes


def instant(value: object) -> str | None:
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, UTC).isoformat()
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone(UTC).isoformat() if parsed.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None
    return None


def timeline(
    conn: Connection,
    svc: "Mailboxes",
    case: str,
    mailbox: str,
    journal: list[Secret],
) -> list[Secret]:
    output: list[Secret] = []

    def add(
        key: str,
        kind: str,
        source: str,
        original: object,
        *,
        evidence: str | None = None,
        entity: str | None = None,
        normalized: str | None = None,
        module: str = "vault",
        detail: str | None = None,
    ) -> None:
        output.append(
            dict(
                id=key,
                collection=case,
                evidence=evidence,
                kind=kind,
                source=source,
                original=original,
                time=normalized or instant(original),
                related=entity,
                module=module,
                description=detail or kind.lower().replace("_", " "),
            )
        )

    anchors = {}
    for row in rows_for(conn, case):
        try:
            data = meta(svc, row)
        except Unavailable:
            continue
        oid, aid = data["id"], data["acquisition"]
        if data["kind"] == "analysis":
            module = data["details"]["source_module"]
            add(
                f"{oid}:analysis",
                "ANALYSIS_SNAPSHOT_PRESERVED",
                "system_generated",
                data["stored"],
                evidence=oid,
                entity=aid,
                module=module,
            )
        if data["kind"] != "eml":
            continue
        if aid:
            anchors[aid] = oid
        add(
            f"{oid}:acquired",
            "MESSAGE_ACQUIRED",
            "system_observed",
            data["acquired"],
            evidence=oid,
            entity=aid,
            module="acquisition",
        )
        if data["provider_time"]:
            add(
                f"{oid}:provider",
                "PROVIDER_RECEIVED",
                "provider_reported",
                data["provider_time"],
                evidence=oid,
                entity=aid,
                module="connector",
            )
        for field in data["details"]["timestamps"]:
            add(
                f"{oid}:header:{field['index']}",
                f"HEADER_{field['field'].upper()}",
                "header_claim",
                field["original"],
                normalized=field["normalized"],
                evidence=oid,
                entity=aid,
                module="headers",
            )
    for record in journal:
        entry = record["entry"]
        source = "system_generated" if entry["actor"] == "monitor_service" else "analyst_recorded"
        if entry["kind"] in {"EVIDENCE_ACQUIRED", "EVIDENCE_STORED", "EVIDENCE_VERIFIED"}:
            source = "system_observed"
        add(entry["id"], entry["kind"], source, entry["stamp"], evidence=entry["evidence"])
    if anchors:
        for row in conn.execute(
            select(results)
            .where(results.c.acquisition.in_(anchors))
            .order_by(results.c.recorded_at, results.c.version)
            .limit(128)
        ).mappings():
            aid = row["acquisition"]
            add(
                f"{aid}:research:{row['version']}",
                "RESEARCH_ANALYSIS",
                "system_generated",
                row["recorded_at"],
                evidence=anchors[aid],
                entity=aid,
                module="research",
            )
        query = (
            select(revisions.c.id, revisions.c.recorded, sightings.c.acquisition)
            .join(
                sightings,
                sightings.c.id == revisions.c.sighting,
            )
            .where(sightings.c.acquisition.in_(anchors))
            .order_by(revisions.c.id.desc())
            .limit(128)
        )
        for rid, stamp, aid in conn.execute(query):
            add(
                f"ti:{rid}",
                "INTELLIGENCE_REVISION",
                "system_generated",
                stamp,
                evidence=anchors[aid],
                entity=str(rid),
                module="intelligence",
            )
        query = (
            select(leads.c.id, leads.c.updated, members.c.acquisition)
            .join(
                members,
                members.c.campaign == leads.c.id,
            )
            .join(preferences, (preferences.c.mailbox == leads.c.mailbox)
                  & (preferences.c.generation == leads.c.generation))
            .join(connections, connections.c.id == leads.c.mailbox)
            .where(
                leads.c.mailbox == mailbox, members.c.acquisition.in_(anchors),
                preferences.c.campaigns.is_(True), connections.c.status == "connected",
                connections.c.generation == leads.c.generation,
            )
            .limit(128)
        )
        for rid, stamp, aid in conn.execute(query):
            add(
                f"lead:{rid}:{aid}",
                "CAMPAIGN_RELATIONSHIP",
                "inferred",
                stamp,
                evidence=anchors[aid],
                entity=str(rid),
                module="campaign",
            )
        query = (
            select(anomalies.c.id, anomalies.c.detected, anomalies.c.acquisition)
            .join(preferences, (preferences.c.mailbox == anomalies.c.mailbox)
                  & (preferences.c.generation == anomalies.c.generation))
            .join(connections, connections.c.id == anomalies.c.mailbox)
            .where(
                anomalies.c.mailbox == mailbox,
                anomalies.c.acquisition.in_(anchors),
                preferences.c.behavior.is_(True), connections.c.status == "connected",
                connections.c.generation == anomalies.c.generation,
            )
            .order_by(anomalies.c.detected.desc())
            .limit(128)
        )
        for rid, stamp, aid in conn.execute(query):
            add(
                f"anomaly:{rid}",
                "BEHAVIORAL_ANOMALY",
                "inferred",
                stamp,
                evidence=anchors[aid],
                entity=str(rid),
                module="behavior",
            )
    return sorted(
        output, key=lambda entry: (entry["time"] is None, entry["time"] or "", entry["id"])
    )


def export_path(row: Secret) -> str:
    folder, suffix = {
        "eml": ("evidence", "eml"),
        "attachment": ("attachments", "bin"),
        "analysis": ("reports", "json"),
    }[row["kind"]]
    return f"{folder}/{row['id']}.{suffix}"


def manifest(
    conn: Connection,
    svc: "Mailboxes",
    scope: RowMapping,
    journal: list[Secret],
) -> Secret:
    case = scope["id"]
    output = []
    history: dict[str, list[str]] = {}
    for item in journal:
        event = item["entry"]
        if event["kind"] == "EVIDENCE_VERIFIED" and event["evidence"]:
            history.setdefault(event["evidence"], []).append(event["id"])
    for row in rows_for(conn, case):
        item = meta(svc, row)
        manifest_item = dict(
            id=item["id"],
            kind=item["kind"],
            acquisition=item["acquisition"],
            size=item["size"],
            sha256=item["digest"],
            parent=item["parent"],
            acquired=item["acquired"],
            representation=item["representation"],
            original_filename=item["details"]["filename"],
            verification=history.get(item["id"], []),
            export_path=export_path(item),
        )
        output.append(manifest_item)
    content = dict(
        version="traceon-evidence-1",
        collection=case,
        mailbox=scope["mailbox"],
        created=journal[-1]["entry"]["stamp"] if journal else scope["created"],
        chain_count=len(journal),
        chain_head=journal[-1]["hash"] if journal else ZERO,
        items=output,
    )
    return {"manifest": content, "sha256": sha256(canonical(content))}


def save_manifest(conn: Connection, svc: "Mailboxes", case: str, document: Secret) -> str:
    mid = uuid.uuid4().hex
    conn.execute(
        manifests.insert().values(
            id=mid,
            collection=case,
            created=time.time(),
            digest=document["sha256"],
            payload=svc.vault.seal("evidence_manifest", f"{case}:{mid}", document),
        )
    )
    return mid


def package(
    conn: Connection,
    svc: "Mailboxes",
    scope: RowMapping,
    actor: str,
    reason: str,
) -> tuple[bytes | None, str]:
    case = scope["id"]
    valid, _ = custody(conn, svc, case)
    if not valid:
        record_alert(conn, svc, case, "custody_failure", actor)
        return None, "custody_integrity_error"
    rows = rows_for(conn, case)
    if not rows or any(row["restricted"] is not False for row in rows):
        return None, "evidence_export_restricted"
    files = {}
    for row in rows:
        check, data = verify(conn, svc, row, actor, "pre_export")
        if data is None:
            return None, f"evidence_{check['status']}"
        files[export_path(dict(row))] = data
    eid = uuid.uuid4().hex
    append(
        conn,
        svc,
        case,
        "EVIDENCE_EXPORTED",
        actor,
        reason=reason,
        details={"export": eid, "ids": [row["id"] for row in rows], "format": "zip"},
    )
    valid, journal = custody(conn, svc, case)
    if not valid:
        raise Unavailable("custody_integrity_error", 409)
    document = manifest(conn, svc, scope, journal)
    mid = save_manifest(conn, svc, case, document)
    files.update(
        {
            "manifests/evidence.json": canonical(document),
            "custody/events.json": canonical(journal),
            "timeline/events.json": canonical(timeline(conn, svc, case, scope["mailbox"], journal)),
            "README.md": (
                b"TRACEON forensic export. Handle the acquired content as untrusted data.\n"
            ),
        }
    )
    index = dict(
        version="traceon-package-1",
        export=eid,
        files={
            name: {"size": len(data), "sha256": sha256(data)}
            for name, data in sorted(files.items())
        },
    )
    files["manifest.json"] = canonical(index)
    if sum(map(len, files.values())) > MAX_PACKAGE - 16384:
        raise Unavailable("evidence_export_size_limit", 409)
    output = io.BytesIO()
    with ZipFile(output, "w", compression=ZIP_STORED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(name, data)
    with ZipFile(output, "r") as archive:
        verify_package(archive)
    raw = output.getvalue()
    digest = sha256(raw)
    conn.execute(
        exports.insert().values(
            id=eid,
            collection=case,
            created=time.time(),
            digest=digest,
            payload=svc.vault.seal(
                "evidence_export",
                eid,
                dict(
                    actor=actor,
                    purpose=reason,
                    manifest=mid,
                    sha256=digest,
                    size=len(raw),
                    ids=[row["id"] for row in rows],
                ),
            ),
        )
    )
    return raw, eid
