"""Owner-scoped Phase 14 operations using the existing mailbox session."""

import time
from typing import Literal
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import Field, field_validator
from sqlalchemy import Connection, select, update
from sqlalchemy.engine import RowMapping
from starlette.concurrency import run_in_threadpool

from app.connectors.contract import Acquired, Secret, Unavailable
from app.connectors.routes import ConnectionId, Input, acting
from app.core.auth import require_dev_api_token

from .integrity import MAX_OBJECT, canonical, sha256
from .presentation import manifest, package, save_manifest, timeline
from .schema import collections, controls, manifests, preferences
from .store import (
    DAY,
    append,
    create,
    custody,
    meta,
    now_iso,
    preserve,
    record_alert,
    rows_for,
    scoped,
    verify,
)

router = APIRouter(
    prefix="/api/v1/mailboxes/evidence",
    dependencies=[Depends(require_dev_api_token)],
)
ID = r"^[0-9a-f]{32}$"
EventType = Literal["review", "flag", "transfer"]


class Reason(Input):
    reason: str = Field(min_length=1, max_length=240)

    @field_validator("reason")
    @classmethod
    def printable(cls, value: str) -> str:
        if not value.strip() or not value.isprintable():
            raise ValueError("invalid_reason")
        return value.strip()


class New(Reason):
    test_account: Literal[True]


class SetMonitor(Input):
    test_account: Literal[True]
    collection: str | None = Field(default=None, pattern=ID)


class Review(Reason):
    action: EventType


class Policy(Reason):
    restricted: bool | None = None
    retain_days: int | None = Field(default=None, ge=1, le=3650)


class CaseState(Reason):
    status: Literal["open", "under_review", "closed"]


def binary(data: bytes, filename: str, media: str) -> Response:
    return Response(
        data,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-SHA256": sha256(data),
        },
    )


@router.get("/{cid}")
def list_collections(
    request: Request, cid: ConnectionId, after: str = Query("", pattern=r"^(?:[0-9a-f]{32})?$")
) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid)
        rows = list(
            conn.execute(
                select(collections)
                .where(
                    collections.c.mailbox == cid,
                    collections.c.id > after,
                )
                .order_by(collections.c.id)
                .limit(21)
            ).mappings()
        )
        configured = conn.execute(
            select(preferences.c.collection).where(
                preferences.c.mailbox == cid,
                preferences.c.generation == mailbox["generation"],
            )
        ).scalar_one_or_none()
        page = [
            dict(
                id=row["id"],
                status=row["status"],
                created=row["created"],
                **svc.vault.open(
                    "evidence_title",
                    row["id"],
                    row["title"],
                ),
            )
            for row in rows[:20]
        ]
    return dict(
        items=page,
        active_collection=configured,
        next_after=rows[19]["id"] if len(rows) > 20 else None,
    )


@router.post("/{cid}")
def new(request: Request, cid: ConnectionId, body: New) -> Secret:
    svc, owner = acting(request, mutate=True)
    return create(svc, owner, cid, body.reason)


@router.post("/{cid}/monitor")
def monitor(request: Request, cid: ConnectionId, body: SetMonitor) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        account = svc.connection(conn, owner, cid, locked=True)
        if body.collection:
            svc.check(account)
            case = scoped(conn, svc, cid, body.collection, owner.name)
            if case["status"] == "closed":
                raise Unavailable("collection_closed", 409)
            append(conn, svc, case["id"], "COLLECTION_MONITOR_ENABLED", owner.name)
        else:
            current = conn.execute(
                select(preferences.c.collection).where(
                    preferences.c.mailbox == cid,
                    preferences.c.generation == account["generation"],
                )
            ).scalar_one_or_none()
            if current:
                append(conn, svc, current, "COLLECTION_MONITOR_DISABLED", owner.name)
        values = dict(generation=account["generation"], collection=body.collection)
        stmt = svc.insert_unique(conn, preferences).values(mailbox=cid, **values)
        conn.execute(stmt.on_conflict_do_update(index_elements=["mailbox"], set_=values))
    return {"collection": body.collection}


@router.post("/{cid}/{case}/eml")
async def local_eml(request: Request, cid: ConnectionId, case: ConnectionId) -> Secret:
    if request.headers.get("content-type") != "message/rfc822":
        raise Unavailable("evidence_unsupported_media", 415)
    encoded_filename = request.headers.get("x-evidence-filename", "")
    if len(encoded_filename) > 768:
        raise Unavailable("evidence_filename_limit", 422)
    filename = unquote(encoded_filename)[:256] or None
    svc, owner = await run_in_threadpool(lambda: acting(request, mutate=True))
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_OBJECT:
            raise Unavailable("evidence_size_limit", 413)

    def commit() -> Secret:
        with svc.db.begin() as conn:
            svc.alive(conn, owner)
            return preserve(
                conn,
                svc,
                cid,
                case,
                owner.name,
                owner.name,
                Acquired(bytes(body), None, "local_eml"),
                now_iso(),
                filename=filename,
            )

    return await run_in_threadpool(commit)


@router.get("/{cid}/{case}")
def detail(
    request: Request,
    cid: ConnectionId,
    case: ConnectionId,
    offset: int = Query(0, ge=0, le=64),
    limit: int = Query(20, ge=1, le=50),
) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scope = scoped(conn, svc, cid, case, owner.name)
        valid, journal = custody(conn, svc, case)
        states: dict[str, str] = {}
        for item in journal:
            entry = item["entry"]
            if entry["kind"] == "EVIDENCE_VERIFIED":
                states[entry["evidence"]] = entry["details"]["status"]
        all_rows = rows_for(conn, case)
        if valid:
            append(conn, svc, case, "EVIDENCE_ACCESSED", owner.name, reason="collection_metadata")
        else:
            record_alert(conn, svc, case, "custody_failure", owner.name)
        return dict(
            id=case,
            status=scope["status"],
            custody_verified=valid,
            total=len(all_rows),
            totals={
                name: sum(states.get(row["id"], "unknown") == name for row in all_rows)
                for name in (
                    "verified",
                    "modified",
                    "missing",
                    "corrupted",
                    "verification_error",
                    "unknown",
                )
            },
            items=[
                {
                    key: row[key]
                    for key in (
                        "id",
                        "kind",
                        "size",
                        "digest",
                        "stored",
                        "acquisition",
                        "restricted",
                        "retain_until",
                    )
                }
                | {"integrity": states.get(row["id"], "unknown")}
                for row in all_rows[offset : offset + limit]
            ],
            next_offset=offset + limit if offset + limit < len(all_rows) else None,
        )


@router.post("/{cid}/{case}/status")
def set_status(request: Request, cid: ConnectionId, case: ConnectionId, body: CaseState) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        append(
            conn,
            svc,
            case,
            "COLLECTION_REVIEWED",
            owner.name,
            reason=body.reason,
            details={"status": body.status},
        )
        conn.execute(update(collections).where(collections.c.id == case).values(status=body.status))
    return {"status": body.status}


@router.get("/{cid}/{case}/timeline")
def get_timeline(
    request: Request,
    cid: ConnectionId,
    case: ConnectionId,
    kind: str | None = Query(None, pattern=r"^[A-Z_]{1,40}$"),
    evidence: str | None = Query(None, pattern=ID),
    start: float | None = Query(None, ge=0, le=4102444800),
    end: float | None = Query(None, ge=0, le=4102444800),
    descending: bool = False,
    offset: int = Query(0, ge=0, le=5000),
    limit: int = Query(30, ge=1, le=100),
) -> Secret:
    from .presentation import instant

    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        valid, journal = custody(conn, svc, case)
        if valid:
            append(conn, svc, case, "EVIDENCE_ACCESSED", owner.name, reason="timeline")
        else:
            record_alert(conn, svc, case, "custody_failure", owner.name)
        rows = timeline(conn, svc, case, cid, journal)
    low, high = instant(start), instant(end)
    filtered = [
        row
        for row in rows
        if (not kind or row["kind"] == kind)
        and (not evidence or row["evidence"] == evidence)
        and (not low or row["time"] and row["time"] >= low)
        and (not high or row["time"] and row["time"] <= high)
    ]
    if descending:
        known = [row for row in filtered if row["time"] is not None]
        filtered = known[::-1] + [row for row in filtered if row["time"] is None]
    return dict(
        items=filtered[offset : offset + limit],
        custody_verified=valid,
        next_offset=offset + limit if offset + limit < len(filtered) else None,
    )


@router.get("/{cid}/{case}/custody")
def chain(
    request: Request,
    cid: ConnectionId,
    case: ConnectionId,
    offset: int = Query(0, ge=0, le=2048),
    limit: int = Query(30, ge=1, le=100),
) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        valid, journal = custody(conn, svc, case)
        if valid:
            append(conn, svc, case, "EVIDENCE_ACCESSED", owner.name, reason="custody")
        else:
            record_alert(conn, svc, case, "custody_failure", owner.name)
    return dict(
        verified=valid,
        total=len(journal),
        items=journal[offset : offset + limit],
        next_offset=offset + limit if offset + limit < len(journal) else None,
    )


@router.post("/{cid}/{case}/manifest")
def new_manifest(request: Request, cid: ConnectionId, case: ConnectionId, body: Reason) -> Secret:
    svc, owner = acting(request, mutate=True)
    document = None
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scope = scoped(conn, svc, cid, case, owner.name)
        valid, journal = custody(conn, svc, case)
        if valid:
            document = manifest(conn, svc, scope, journal)
            mid = save_manifest(conn, svc, case, document)
            append(
                conn,
                svc,
                case,
                "MANIFEST_CREATED",
                owner.name,
                reason=body.reason,
                details={"id": mid, "sha256": document["sha256"]},
            )
        else:
            record_alert(conn, svc, case, "custody_failure", owner.name)
    if document is None:
        raise Unavailable("custody_integrity_error", 409)
    return dict(document, id=mid)


@router.get("/{cid}/{case}/manifest/{mid}")
def read_manifest(
    request: Request, cid: ConnectionId, case: ConnectionId, mid: ConnectionId
) -> Secret:
    svc, owner = acting(request, mutate=True)
    document = None
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        row = (
            conn.execute(
                select(manifests).where(
                    manifests.c.id == mid,
                    manifests.c.collection == case,
                )
            )
            .mappings()
            .first()
        )
        if row is None:
            raise Unavailable("manifest_not_found", 404)
        try:
            candidate = svc.vault.open("evidence_manifest", f"{case}:{mid}", row["payload"])
            content = candidate["manifest"]
            if (
                content["collection"] == case
                and sha256(canonical(content)) == row["digest"] == candidate["sha256"]
            ):
                current = {item["id"]: meta(svc, item) for item in rows_for(conn, case)}
                if all(
                    item["id"] in current
                    and current[item["id"]]["digest"] == item["sha256"]
                    and current[item["id"]]["size"] == item["size"]
                    for item in content["items"]
                ):
                    document = candidate
        except (Unavailable, KeyError, ValueError):
            pass
        if document is None:
            record_alert(conn, svc, case, "manifest_failure", owner.name)
        else:
            append(conn, svc, case, "EVIDENCE_ACCESSED", owner.name, reason="manifest")
    if document is None:
        raise Unavailable("manifest_integrity_error", 409)
    return dict(document, id=mid, verified=True)


@router.post("/{cid}/{case}/export")
def export(request: Request, cid: ConnectionId, case: ConnectionId, body: Reason) -> Response:
    svc, owner = acting(request, mutate=True, permission="export")
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scope = scoped(conn, svc, cid, case, owner.name)
        data, code = package(conn, svc, scope, owner.name, body.reason)
    if data is None:
        raise Unavailable(code, 409)
    return binary(data, f"traceon-{code}.zip", "application/zip")


def evidence_row(conn: Connection, case: str, oid: str) -> RowMapping:
    row = next((row for row in rows_for(conn, case) if row["id"] == oid), None)
    if row is None:
        raise Unavailable("evidence_not_found", 404)
    return row


@router.get("/{cid}/{case}/items/{oid}")
def item(request: Request, cid: ConnectionId, case: ConnectionId, oid: ConnectionId) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        row = evidence_row(conn, case, oid)
        data = meta(svc, row)
        valid, journal = custody(conn, svc, case)
        if valid:
            append(
                conn, svc, case, "EVIDENCE_ACCESSED", owner.name, evidence=oid, reason="metadata"
            )
        else:
            record_alert(conn, svc, case, "custody_failure", owner.name)
    return dict(
        metadata=data,
        restricted=row["restricted"],
        retain_until=row["retain_until"],
        custody_verified=valid,
        history=[entry for entry in journal if entry["entry"]["evidence"] == oid][-40:],
    )


def verify_items(
    request: Request,
    cid: str,
    case: str,
    body: Reason,
    oid: str | None = None,
) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        valid, _ = custody(conn, svc, case)
        if not valid:
            record_alert(conn, svc, case, "custody_failure", owner.name)
            return {"custody_verified": False, "items": []}
        rows = [evidence_row(conn, case, oid)] if oid else rows_for(conn, case)
        checks = [
            dict(id=row["id"], **verify(conn, svc, row, owner.name, body.reason)[0]) for row in rows
        ]
    return {"custody_verified": True, "items": checks}


@router.post("/{cid}/{case}/verify")
def verify_collection(
    request: Request, cid: ConnectionId, case: ConnectionId, body: Reason
) -> Secret:
    return verify_items(request, cid, case, body)


@router.post("/{cid}/{case}/items/{oid}/verify")
def verify_object(
    request: Request, cid: ConnectionId, case: ConnectionId, oid: ConnectionId, body: Reason
) -> Secret:
    return verify_items(request, cid, case, body, oid)


@router.post("/{cid}/{case}/items/{oid}/download")
def download(
    request: Request, cid: ConnectionId, case: ConnectionId, oid: ConnectionId, body: Reason
) -> Response:
    svc, owner = acting(request, mutate=True)
    data = None
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        row = evidence_row(conn, case, oid)
        if row["restricted"] is not False:
            raise Unavailable("evidence_download_restricted", 403)
        valid, _ = custody(conn, svc, case)
        if valid:
            _, data = verify(conn, svc, row, owner.name, "pre_download")
            if data is not None:
                append(
                    conn,
                    svc,
                    case,
                    "EVIDENCE_ACCESSED",
                    owner.name,
                    reason=body.reason,
                    evidence=oid,
                )
        else:
            record_alert(conn, svc, case, "custody_failure", owner.name)
    if data is None:
        raise Unavailable("evidence_download_integrity_error", 409)
    return binary(
        data, oid + (".eml" if row["kind"] == "eml" else ".bin"), "application/octet-stream"
    )


@router.post("/{cid}/{case}/items/{oid}/review")
def review(
    request: Request, cid: ConnectionId, case: ConnectionId, oid: ConnectionId, body: Review
) -> Secret:
    svc, owner = acting(request, mutate=True)
    event = {
        "review": "EVIDENCE_REVIEWED",
        "flag": "EVIDENCE_FLAGGED",
        "transfer": "EVIDENCE_TRANSFERRED",
    }[body.action]
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        evidence_row(conn, case, oid)
        entry = append(
            conn,
            svc,
            case,
            event,
            owner.name,
            reason=body.reason,
            evidence=oid,
            details={"analyst_attestation": True},
        )
    return {"id": entry["id"]}


@router.post("/{cid}/{case}/items/{oid}/policy")
def change_policy(
    request: Request, cid: ConnectionId, case: ConnectionId, oid: ConnectionId, body: Policy
) -> Secret:
    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        scoped(conn, svc, cid, case, owner.name)
        row = evidence_row(conn, case, oid)
        if row["retain_until"] is None or (body.restricted is None and body.retain_days is None):
            raise Unavailable("invalid_evidence_policy", 422)
        values: Secret = {}
        if body.restricted is not None:
            values["restricted"] = body.restricted
            append(
                conn,
                svc,
                case,
                "EVIDENCE_RESTRICTED",
                owner.name,
                reason=body.reason,
                details={"before": row["restricted"], "after": body.restricted},
                evidence=oid,
            )
        if body.retain_days is not None:
            retention = time.time() + body.retain_days * DAY
            values["retain_until"] = retention
            append(
                conn,
                svc,
                case,
                "EVIDENCE_RETENTION_UPDATED",
                owner.name,
                reason=body.reason,
                details={"before": row["retain_until"], "after": retention},
                evidence=oid,
            )
        conn.execute(update(controls).where(controls.c.id == oid).values(**values))
    return values
