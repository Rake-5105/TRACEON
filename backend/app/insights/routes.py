"""Phase 13 owner APIs under the existing authenticated mailbox boundary."""

import time
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field, field_validator
from sqlalchemy import Connection, select, update
from sqlalchemy.engine import RowMapping

from app.connectors.contract import Secret, Unavailable
from app.connectors.routes import ConnectionId, Input, acting, reject
from app.connectors.schema import acquisitions
from app.core.auth import require_dev_api_token
from app.insights.schema import anomalies, edges, indicators, leads, members, preferences, reviews
from app.insights.schema import samples as evidence_samples
from app.intelligence.routes import IOC
from app.monitoring.schema import results

router = APIRouter(
    prefix="/api/v1/mailboxes/insights",
    dependencies=[Depends(require_dev_api_token)],
)
ID = r"^(?:[0-9a-f]{32})?$"
CampaignStatus = Literal["candidate", "under_review", "confirmed", "dismissed", "closed"]
AnomalyStatus = Literal["new", "under_review", "confirmed", "false_positive", "resolved"]
Severity = Literal["low", "medium", "high"]


class Consent(Input):
    test_account: Literal[True]
    campaigns: bool = False
    behavior: bool = False
    window_days: int = Field(default=30, ge=7, le=90)
    similarity: float = Field(default=0.65, ge=0.55, le=0.95, allow_inf_nan=False)
    rules: bool = True


class CampaignReview(Input):
    status: CampaignStatus


class AnomalyReview(Input):
    status: AnomalyStatus


class Note(Input):
    text: str = Field(min_length=1, max_length=500)

    @field_validator("text")
    @classmethod
    def plain(cls, value: str) -> str:
        value = value.strip()
        if not value or any(not ch.isprintable() for ch in value):
            raise ValueError("invalid_note")
        return value


class Search(IOC):
    after: str = Field(default="", pattern=ID)
    limit: int = Field(default=20, ge=1, le=50)


class HistoryIndex(Input):
    test_account: Literal[True]


@router.post("/{cid}/history/{aid}")
def history_index(
    request: Request, cid: ConnectionId, aid: ConnectionId, body: HistoryIndex
) -> Secret:
    from app.insights.store import index_history

    svc, owner = acting(request, mutate=True)
    return index_history(svc, owner, cid, aid)


def allowed(conn: Connection, svc, owner, cid: str, kind: str) -> RowMapping:  # type: ignore[no-untyped-def]
    svc.alive(conn, owner)
    mailbox = svc.connection(conn, owner, cid)
    config = (
        conn.execute(
            select(preferences).where(
                preferences.c.mailbox == cid,
                preferences.c.generation == mailbox["generation"],
            )
        )
        .mappings()
        .first()
    )
    if config is None or not config[kind] or mailbox["status"] != "connected":
        raise reject("insights_disabled", 404)
    return config


def page(rows: list[RowMapping], limit: int) -> Secret:
    return dict(
        items=[dict(row) for row in rows[:limit]],
        next_after=rows[limit - 1]["id"] if len(rows) > limit else None,
    )


@router.get("/{cid}/profile")
def profile(request: Request, cid: ConnectionId) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid)
        config = (
            conn.execute(
                select(preferences).where(
                    preferences.c.mailbox == cid,
                    preferences.c.generation == mailbox["generation"],
                )
            )
            .mappings()
            .first()
        )
        if config is None or mailbox["status"] != "connected":
            return dict(campaigns=False, behavior=False, status="disabled", baseline=None)
        baseline = (
            svc.vault.open("insight_profile", f"{cid}:{config['generation']}", config["profile"])
            if config["behavior"] and config["profile"]
            else None
        )
        return {
            name: config[name]
            for name in (
                "campaigns",
                "behavior",
                "status",
                "window_days",
                "similarity",
                "rules",
                "last_run",
            )
        } | {"baseline": baseline}


@router.post("/{cid}/consent")
def consent(request: Request, cid: ConnectionId, body: Consent) -> Secret:
    from app.insights.store import configure

    svc, owner = acting(request, mutate=True)
    configure(svc, owner, cid, body.model_dump(exclude={"test_account"}))
    return profile(request, cid)


@router.post("/{cid}/rebuild")
def rebuild(request: Request, cid: ConnectionId) -> Secret:
    from app.intelligence.store import record_audit

    svc, owner = acting(request, mutate=True)
    now = time.time()
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid, locked=True)
        svc.check(mailbox)
        changed = conn.execute(
            update(preferences)
            .where(
                preferences.c.mailbox == cid,
                preferences.c.generation == mailbox["generation"],
                preferences.c.campaigns | preferences.c.behavior,
                preferences.c.requested < now - 60,
            )
            .values(due=now, requested=now, status="queued")
        ).rowcount
        if changed != 1:
            raise Unavailable("insights_rebuild_unavailable", 429, retry=60)
        record_audit(conn, owner.name, "insight_rebuild", 1)
    return {"status": "queued"}


@router.get("/{cid}/campaigns")
def list_campaigns(
    request: Request,
    cid: ConnectionId,
    status: CampaignStatus | None = None,
    severity: Severity | None = None,
    active: bool = True,
    after: str = Query("", pattern=ID),
    limit: int = Query(20, ge=1, le=50),
) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        config = allowed(conn, svc, owner, cid, "campaigns")
        query = select(leads).where(
            leads.c.mailbox == cid, leads.c.generation == config["generation"], leads.c.id > after
        )
        if active:
            query = query.where(leads.c.active.is_(True))
        if status:
            query = query.where(leads.c.status == status)
        if severity:
            query = query.where(leads.c.severity == severity)
        return page(
            list(conn.execute(query.order_by(leads.c.id).limit(limit + 1)).mappings()), limit
        )


@router.post("/{cid}/campaign-search")
def search(request: Request, cid: ConnectionId, body: Search) -> Secret:
    svc, owner = acting(request, mutate=True)
    indicator = body.indicator()
    key = svc.vault.intelligence_key(indicator.kind, indicator.value)
    with svc.db.connect() as conn:
        config = allowed(conn, svc, owner, cid, "campaigns")
        query = (
            select(leads)
            .join(indicators, indicators.c.campaign == leads.c.id)
            .where(
                leads.c.mailbox == cid,
                leads.c.generation == config["generation"],
                leads.c.id > body.after,
                indicators.c.kind == indicator.kind,
                indicators.c.key == key,
            )
            .order_by(leads.c.id)
            .limit(body.limit + 1)
        )
        return page(list(conn.execute(query).mappings()), body.limit)


def get_campaign(conn: Connection, cid: str, rid: str, generation: int) -> RowMapping:
    row = (
        conn.execute(
            select(leads).where(
                leads.c.mailbox == cid,
                leads.c.id == rid,
                leads.c.generation == generation,
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        raise reject("campaign_not_found", 404)
    return row


@router.get("/{cid}/campaigns/{rid}")
def campaign(request: Request, cid: ConnectionId, rid: ConnectionId) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        config = allowed(conn, svc, owner, cid, "campaigns")
        generation = config["generation"]
        row = get_campaign(conn, cid, rid, generation)
        email_rows = list(
            conn.execute(
                select(acquisitions.c.id, acquisitions.c.acquired_at, evidence_samples.c.payload)
                .join(members, members.c.acquisition == acquisitions.c.id)
                .join(
                    evidence_samples,
                    (evidence_samples.c.acquisition == acquisitions.c.id)
                    & (evidence_samples.c.generation == generation),
                )
                .where(members.c.campaign == rid, acquisitions.c.connection == cid)
                .order_by(acquisitions.c.acquired_at, acquisitions.c.id)
                .limit(128)
            ).mappings()
        )
        predictions: dict[str, Secret] = {}
        for ml in conn.execute(
            select(
                results.c.acquisition,
                results.c.version,
                results.c.state,
                results.c.observations,
            )
            .where(results.c.acquisition.in_([item["id"] for item in email_rows]))
            .order_by(results.c.recorded_at, results.c.version)
        ):
            predictions[ml.acquisition] = dict(
                version=ml.version,
                state=ml.state,
                observations=ml.observations,
                research_only=True,
            )
        timeline = []
        identities = []
        anomaly_refs: dict[str, list[Secret]] = {}
        if config["behavior"]:
            for related in conn.execute(
                select(
                    anomalies.c.acquisition,
                    anomalies.c.id,
                    anomalies.c.category,
                    anomalies.c.status,
                )
                .where(
                    anomalies.c.mailbox == cid,
                    anomalies.c.generation == generation,
                    anomalies.c.acquisition.in_([item["id"] for item in email_rows]),
                )
                .limit(256)
            ).mappings():
                anomaly_refs.setdefault(related["acquisition"], []).append(dict(related))
        for item in email_rows:
            aid = item["id"]
            protected = svc.vault.open(
                "insight_sample", f"{cid}:{generation}:{aid}", item["payload"]
            )
            timeline.append(
                dict(
                    id=aid,
                    acquired_at=item["acquired_at"],
                    ml=predictions.get(aid),
                    anomalies=anomaly_refs.get(aid, []),
                    **protected["context"],
                )
            )
            features = protected["features"]
            for kind in ("sender", "domain", "reply"):
                if value := features[kind]:
                    identities.append(
                        (
                            aid,
                            kind,
                            svc.vault.intelligence_key(
                                f"graph:{cid}:{generation}:{kind}",
                                value,
                            )[:24],
                        )
                    )
            identities.extend((aid, "thread", token[:24]) for token in features["thread"][:2])
        links = []
        nodes = {entry["id"]: dict(id=entry["id"], kind="email") for entry in timeline}
        nodes[rid] = dict(id=rid, kind="campaign")
        associations = []
        for entry in timeline:
            associations.append(dict(source=entry["id"], target=rid, type="associated_with"))
        for aid, kind, key in identities:
            name = f"{kind}:{key}"
            if name not in nodes and len(nodes) < 192:
                nodes[name] = dict(id=name, kind=kind)
            if name in nodes and len(associations) < 480:
                associations.append(dict(source=aid, target=name, type=f"claimed_{kind}"))
        for edge in conn.execute(
            select(edges)
            .where(edges.c.campaign == rid)
            .order_by(edges.c.left_email, edges.c.right_email)
            .limit(200)
        ).mappings():
            a, b = edge["left_email"], edge["right_email"]
            if a not in nodes or b not in nodes:
                continue
            evidence = svc.vault.open("insight_edge", f"{rid}:{a}:{b}", edge["payload"])
            for match in evidence["matches"][:8]:
                name = f"{match['kind']}:{match['key'][:24]}"
                if len(nodes) < 192:
                    nodes[name] = dict(id=name, kind=match["kind"])
                if name in nodes and len(associations) < 480:
                    for aid in (a, b):
                        relationship = dict(source=aid, target=name, type="observed_indicator")
                        if relationship not in associations:
                            associations.append(relationship)
            visible = [dict(kind=m["kind"], findings=m["findings"]) for m in evidence["matches"]]
            links.append(
                dict(
                    source=a,
                    target=b,
                    **(evidence | {"matches": visible, "strong": len(evidence["strong"])}),
                )
            )
        notes = [
            dict(
                at=review["recorded"],
                kind=review["kind"],
                **svc.vault.open("insight_review", review["id"], review["payload"]),
            )
            for review in conn.execute(
                select(reviews)
                .where(
                    reviews.c.mailbox == cid,
                    reviews.c.target == rid,
                )
                .order_by(reviews.c.recorded.desc())
                .limit(30)
            ).mappings()
        ]
    return dict(
        campaign=dict(row),
        timeline=timeline,
        graph=dict(nodes=list(nodes.values()), links=links, associations=associations),
        reviews=notes,
    )


@router.get("/{cid}/anomalies")
def list_anomalies(
    request: Request,
    cid: ConnectionId,
    status: AnomalyStatus | None = None,
    after: str = Query("", pattern=ID),
    limit: int = Query(20, ge=1, le=50),
) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        config = allowed(conn, svc, owner, cid, "behavior")
        query = select(anomalies).where(
            anomalies.c.mailbox == cid,
            anomalies.c.generation == config["generation"],
            anomalies.c.id > after,
        )
        if status:
            query = query.where(anomalies.c.status == status)
        rows = list(conn.execute(query.order_by(anomalies.c.id).limit(limit + 1)).mappings())
        return dict(
            items=[
                dict(
                    id=row["id"],
                    status=row["status"],
                    detected=row["detected"],
                    **svc.vault.open("insight_anomaly", row["id"], row["payload"]),
                )
                for row in rows[:limit]
            ],
            next_after=rows[limit - 1]["id"] if len(rows) > limit else None,
        )


def review(
    request: Request,
    cid: str,
    rid: str,
    kind: Literal["campaign", "anomaly"],
    *,
    status: str | None = None,
    note: str | None = None,
) -> Secret:
    from app.intelligence.store import record_audit

    svc, owner = acting(request, mutate=True)
    with svc.db.begin() as conn:
        table = leads if kind == "campaign" else anomalies
        svc.alive(conn, owner)
        svc.connection(conn, owner, cid, locked=True)
        config = allowed(conn, svc, owner, cid, "campaigns" if kind == "campaign" else "behavior")
        where = (
            table.c.id == rid,
            table.c.mailbox == cid,
            table.c.generation == config["generation"],
        )
        old = conn.execute(
            select(table.c.status).where(*where).with_for_update()
        ).scalar_one_or_none()
        if old is None:
            raise reject("insight_not_found", 404)
        now = time.time()
        recent = (
            conn.execute(
                select(reviews.c.id)
                .where(
                    reviews.c.mailbox == cid,
                    reviews.c.target == rid,
                    reviews.c.recorded > now - 60,
                )
                .limit(10)
            )
            .scalars()
            .all()
        )
        if len(recent) >= 10:
            raise Unavailable("insight_review_rate_limit", 429, retry=60)
        if status is not None:
            conn.execute(update(table).where(*where).values(status=status))
        review_id = uuid.uuid4().hex
        sealed = svc.vault.seal(
            "insight_review", review_id, dict(before=old, status=status, note=note)
        )
        conn.execute(
            reviews.insert().values(
                id=review_id,
                mailbox=cid,
                actor=owner.name,
                target=rid,
                kind=kind,
                recorded=now,
                payload=sealed,
            )
        )
        record_audit(conn, owner.name, "insight_review", 1)
    return {"status": status or old}


@router.post("/{cid}/campaigns/{rid}/review")
def campaign_review(
    request: Request, cid: ConnectionId, rid: ConnectionId, body: CampaignReview
) -> Secret:
    return review(request, cid, rid, "campaign", status=body.status)


@router.post("/{cid}/campaigns/{rid}/notes")
def campaign_note(request: Request, cid: ConnectionId, rid: ConnectionId, body: Note) -> Secret:
    return review(request, cid, rid, "campaign", note=body.text)


@router.post("/{cid}/anomalies/{rid}/review")
def anomaly_review(
    request: Request, cid: ConnectionId, rid: ConnectionId, body: AnomalyReview
) -> Secret:
    return review(request, cid, rid, "anomaly", status=body.status)
