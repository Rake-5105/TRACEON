"""Owner-scoped local intelligence review, hunting and export."""

import csv
import io
import time
from datetime import datetime
from typing import Literal, cast
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import Field
from sqlalchemy import exists, select

from app.connectors.contract import Secret
from app.connectors.routes import ConnectionId, ForensicConsent, Input, acting, reject
from app.connectors.schema import acquisitions, connections
from app.core.auth import require_dev_api_token
from app.intelligence.indicators import MAX_VALUE, Classification, Indicator, Kind, normalize
from app.intelligence.providers import FEEDS, Finding
from app.intelligence.schema import findings, preferences, revisions, schedule, sightings
from app.intelligence.store import (
    SHARED,
    assessment,
    configure,
    current,
    ingest,
    public_finding,
    record_audit,
)
from app.monitoring.schema import results

router = APIRouter(
    prefix="/api/v1/mailboxes/intelligence",
    dependencies=[Depends(require_dev_api_token)],
)
SourceName = Literal["local", "urlhaus", "abuseipdb"]
ID = r"^[0-9a-f]{32}$"


class IOC(Input):
    kind: Kind
    value: str = Field(min_length=1, max_length=MAX_VALUE)

    def indicator(self) -> Indicator:
        try:
            return normalize(self.kind, self.value)
        except (ValueError, UnicodeError):
            raise reject("invalid_indicator", 422) from None


class Add(IOC):
    classification: Classification
    reference: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$")
    ttl: int = Field(default=86400, ge=300, le=604800)


class Hunt(IOC):
    mailbox: str | None = Field(default=None, pattern=ID)
    source: SourceName | None = None
    classification: Classification | None = None
    acquired_from: datetime | None = None
    acquired_to: datetime | None = None
    verdict: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_]{1,32}$")
    reassessment: Literal["pending", "assessed", "unmatched"] | None = None
    after: int = Field(default=0, ge=0, lt=2**63 - 1)
    limit: int = Field(default=25, ge=1, le=100)


class Export(Input):
    format: Literal["json", "csv"] = "json"
    kind: Kind | None = None
    after: int = Field(default=0, ge=0, lt=2**63 - 1)
    limit: int = Field(default=50, ge=1, le=100)


class IndexHistory(Input):
    test_account: Literal[True]
    attachment_result: str | None = Field(default=None, pattern=ID)
    infrastructure_result: str | None = Field(default=None, pattern=ID)


@router.get("/status")
def status(request: Request) -> Secret:
    from app.intelligence.refresh import MAINTENANCE, sources

    svc, owner = acting(request)
    enabled = sources(request.app.state.settings)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        states = {
            row["source"]: dict(row)
            for row in conn.execute(
                select(
                    schedule.c.source,
                    schedule.c.status,
                    schedule.c.due,
                    schedule.c.last_success,
                    schedule.c.count,
                    schedule.c.failures,
                )
            ).mappings()
        }
    return {
        "providers": {
            name: states.get(name, {"status": "pending"})
            if name in enabled
            else {"status": "disabled"}
            for name in FEEDS
        },
        "reassessment": states.get(MAINTENANCE, {"status": "pending"}),
    }


@router.get("/consent/{cid}")
def get_consent(request: Request, cid: ConnectionId) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid)
        enabled = conn.execute(
            select(preferences.c.enabled).where(
                preferences.c.connection == cid,
                preferences.c.generation == mailbox["generation"],
            )
        ).scalar_one_or_none()
    return {"enabled": bool(enabled)}


@router.post("/consent/{cid}")
def set_consent(request: Request, cid: ConnectionId, body: ForensicConsent) -> Secret:
    svc, owner = acting(request, mutate=True)
    return configure(svc, owner, cid, body.enabled)


@router.post("/findings")
def add(request: Request, body: Add) -> Secret:
    svc, owner = acting(request, mutate=True)
    indicator = body.indicator()
    now = time.time()
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        changed = ingest(
            conn,
            svc,
            owner.name,
            "local",
            [Finding(indicator, body.classification, reference=body.reference)],
            now,
            body.ttl,
        )
        record_audit(conn, owner.name, "import", changed)
    return {"changed": changed}


@router.post("/lookup")
def lookup(request: Request, body: IOC) -> Secret:
    svc, owner = acting(request, mutate=True)
    indicator = body.indicator()
    key = svc.vault.intelligence_key(indicator.kind, indicator.value)
    now = time.time()
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        rows = current(conn, owner.name, indicator.kind, key)
        relevant = {"url": "urlhaus", "ip": "abuseipdb"}.get(indicator.kind)
        state = conn.execute(
            select(schedule.c.status).where(
                schedule.c.source == relevant,
            )
        ).scalar_one_or_none()
    settings = request.app.state.settings
    enabled = (relevant == "urlhaus" and settings.ti_urlhaus_enabled) or (
        relevant == "abuseipdb" and settings.ti_abuseipdb_enabled
    )
    return dict(
        kind=indicator.kind,
        **assessment(
            rows,
            now,
            unavailable=bool(enabled and state not in (None, "ready", "queued", "running")),
        ),
    )


@router.post("/hunt")
def hunt(request: Request, body: Hunt) -> Secret:
    from datetime import UTC

    svc, owner = acting(request, mutate=True)
    indicator = body.indicator()
    key = svc.vault.intelligence_key(indicator.kind, indicator.value)
    now = time.time()
    start, end = body.acquired_from, body.acquired_to
    if any(value is not None and value.tzinfo is None for value in (start, end)) or (
        start is not None and end is not None and start > end
    ):
        raise reject("invalid_time_range", 422)
    has_revision = exists(select(revisions.c.id).where(revisions.c.sighting == sightings.c.id))
    has_pending = exists(
        select(findings.c.id).where(
            findings.c.kind == sightings.c.kind,
            findings.c.key == sightings.c.key,
            findings.c.scope.in_((SHARED, owner.name)),
            findings.c.pending.is_(True),
            findings.c.cursor < sightings.c.id,
        )
    )
    query = (
        select(
            sightings.c.id,
            sightings.c.acquisition,
            sightings.c.kind,
            acquisitions.c.connection.label("mailbox"),
            acquisitions.c.acquired_at,
            acquisitions.c.provider_time,
            (sightings.c.pending | has_pending).label("pending"),
            has_revision.label("assessed"),
        )
        .join(acquisitions, acquisitions.c.id == sightings.c.acquisition)
        .join(
            connections,
            connections.c.id == acquisitions.c.connection,
        )
        .where(
            connections.c.owner == owner.name,
            sightings.c.kind == indicator.kind,
            sightings.c.key == key,
            sightings.c.id > body.after,
        )
    )
    if body.mailbox:
        query = query.where(acquisitions.c.connection == body.mailbox)
    if start is not None:
        query = query.where(acquisitions.c.acquired_at >= start.astimezone(UTC).isoformat())
    if end is not None:
        query = query.where(acquisitions.c.acquired_at <= end.astimezone(UTC).isoformat())
    if body.verdict:
        query = query.where(
            exists(
                select(results.c.state).where(
                    results.c.acquisition == sightings.c.acquisition,
                    results.c.state == body.verdict,
                )
            )
        )
    if body.reassessment == "pending":
        query = query.where(sightings.c.pending | has_pending)
    elif body.reassessment == "assessed":
        query = query.where(has_revision)
    elif body.reassessment == "unmatched":
        query = query.where(~has_revision, ~sightings.c.pending, ~has_pending)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        if body.mailbox:
            svc.connection(conn, owner, body.mailbox)
        matching_intel = current(conn, owner.name, indicator.kind, key)
        allowed = any(
            row["expires"] > now
            and (not body.source or row["source"] == body.source)
            and (not body.classification or row["classification"] == body.classification)
            for row in matching_intel
        )
        rows = []
        if allowed or not (body.source or body.classification):
            rows = list(
                conn.execute(
                    query.order_by(sightings.c.id).limit(body.limit + 1),
                ).mappings()
            )
        page = rows[: body.limit]
        record_audit(conn, owner.name, "hunt", len(page))
    return dict(
        matches=[dict(row) for row in page],
        assessment=assessment(matching_intel, now),
        next_after=page[-1]["id"] if len(rows) > body.limit else None,
    )


@router.get("/history/{aid}")
def history(
    request: Request,
    aid: ConnectionId,
    after: int = Query(0, ge=0, lt=2**63 - 1),
    limit: int = Query(25, ge=1, le=100),
) -> Secret:
    svc, owner = acting(request)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        authorized = conn.execute(
            select(acquisitions.c.id)
            .join(
                connections,
                connections.c.id == acquisitions.c.connection,
            )
            .where(acquisitions.c.id == aid, connections.c.owner == owner.name)
        ).scalar_one_or_none()
        if authorized is None:
            raise reject("acquisition_not_found", 404)
        rows = list(
            conn.execute(
                select(revisions, sightings.c.kind)
                .join(
                    sightings,
                    sightings.c.id == revisions.c.sighting,
                )
                .where(sightings.c.acquisition == aid, revisions.c.id > after)
                .order_by(revisions.c.id)
                .limit(limit + 1)
            ).mappings()
        )
        page = rows[:limit]
        record_audit(conn, owner.name, "history", len(page))
    return dict(
        revisions=[dict(row) for row in page],
        next_after=page[-1]["id"] if len(rows) > limit else None,
    )


@router.post("/history/{aid}/index")
def index_history(request: Request, aid: ConnectionId, body: IndexHistory) -> Secret:
    """Explicitly index bounded structured records when the original MIME is unavailable."""
    from app import attachments
    from app.infrastructure import store as infrastructure
    from app.infrastructure.schema import results as geo_results
    from app.intelligence.store import capture

    svc, owner = acting(request, mutate=True)
    if not (body.attachment_result or body.infrastructure_result):
        raise reject("historical_source_required", 422)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        cid = conn.execute(
            select(acquisitions.c.connection)
            .join(connections, connections.c.id == acquisitions.c.connection)
            .where(acquisitions.c.id == aid, connections.c.owner == owner.name)
        ).scalar_one_or_none()
        if cid is None:
            raise reject("acquisition_not_found", 404)
        mailbox = svc.connection(conn, owner, cid, locked=True)
        scan = None
        if rid := body.attachment_result:
            raw = conn.execute(
                select(attachments.results.c.payload).where(
                    attachments.results.c.id == rid,
                    attachments.results.c.acquisition == aid,
                )
            ).scalar_one_or_none()
            if raw is None:
                raise reject("historical_source_not_found", 404)
            scan = svc.vault.open("attachment_scan", f"{cid}:{rid}", raw)
        extra = []
        if rid := body.infrastructure_result:
            raw = conn.execute(
                select(geo_results.c.payload).where(
                    geo_results.c.id == rid,
                    geo_results.c.acquisition == aid,
                )
            ).scalar_one_or_none()
            if raw is None:
                raise reject("historical_source_not_found", 404)
            report = svc.vault.open("infrastructure", f"{cid}:{rid}", raw)
            if (
                mailbox["status"] != "connected"
                or report["generation"] != mailbox["generation"]
                or not (
                    report["manual"] or infrastructure.enabled(conn, cid, mailbox["generation"])
                )
            ):
                raise reject("historical_source_not_found", 404)
            for item in report["observations"][:64]:
                if item["role"] == "link_host" and item.get("domain"):
                    kind: Kind = "domain"
                    literal = item["domain"]
                elif item["eligible"] and item["role"] in ("link_host", "observed_ingress_peer"):
                    kind = "ip"
                    literal = item["address"]
                else:
                    continue
                try:
                    extra.append((normalize(kind, literal), f"infrastructure:{rid}:{item['id']}"))
                except (ValueError, UnicodeError):
                    continue
        response = capture(
            conn,
            svc,
            cid,
            mailbox["generation"],
            aid,
            (),
            scan,
            manual=True,
            extra=tuple(extra),
        )
        if response is None or response["status"] == "unavailable":
            raise reject("intelligence_index_unavailable", 503)
        record_audit(conn, owner.name, "historical_index", response["count"])
    return response


@router.post("/export")
def export(request: Request, body: Export) -> Response:
    svc, owner = acting(request, mutate=True, permission="export")
    now = time.time()
    query = select(findings).where(
        findings.c.scope == owner.name,
        findings.c.source == "local",
        findings.c.current.is_(True),
        findings.c.id > body.after,
    )
    if body.kind:
        query = query.where(findings.c.kind == body.kind)
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        rows = list(conn.execute(query.order_by(findings.c.id).limit(body.limit + 1)).mappings())
        page = []
        for row in rows[: body.limit]:
            binding = f"{owner.name}:local:{row['key']}"
            value = cast(str, svc.vault.open("ti_finding", binding, row["payload"])["normalized"])
            if row["kind"] == "url":
                value = (urlsplit(value).hostname or "").replace(".", "[.]")
            page.append(dict(kind=row["kind"], indicator=value, **public_finding(row, now)))
        record_audit(conn, owner.name, "export", len(page))
    next_after = page[-1]["id"] if len(rows) > body.limit else None
    header = {"Content-Disposition": f'attachment; filename="traceon-intel.{body.format}"'}
    if next_after is not None:
        header["X-Next-After"] = str(next_after)
    if body.format == "json":
        return JSONResponse(dict(findings=page, next_after=next_after), headers=header)
    output = io.StringIO(newline="")
    fields = [
        "kind",
        "indicator",
        "id",
        "source",
        "classification",
        "provider_score",
        "reference",
        "provider_observed_at",
        "first_observed_at",
        "looked_up_at",
        "expires_at",
        "stale",
        "reassessment_pending",
    ]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows(page)
    return Response(output.getvalue(), media_type="text/csv", headers=header)
