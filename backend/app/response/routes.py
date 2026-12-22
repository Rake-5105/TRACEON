"""Versioned local response over the existing owner session and CSRF checks."""

import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field, field_validator
from sqlalchemy import Connection, and_, insert, or_, select, update

from app.connectors.contract import Secret, Unavailable
from app.connectors.routes import ConnectionId, Input, acting
from app.connectors.schema import acquisitions
from app.core.auth import require_dev_api_token
from app.intelligence.indicators import normalize
from app.response import store
from app.response.recommend import evaluate
from app.response.schema import incidents, indicators, journal, quarantine, requests

if TYPE_CHECKING:
    from sqlalchemy.engine import RowMapping

    from app.connectors.store import Mailboxes, Owner

router = APIRouter(
    prefix="/api/v1/mailboxes/response", dependencies=[Depends(require_dev_api_token)]
)
Mode = Literal["monitoring", "recommendation", "approval", "dry_run"]
Action = Literal["quarantine", "restore"]
Decision = Literal["approve", "reject", "cancel", "execute"]
Kind = Literal["sender_address", "sender_domain", "url_host", "ip", "sha256"]
FeedbackValue = Literal[
    "confirmed_phishing", "confirmed_malicious", "benign", "spam", "false_positive", "uncertain"
]


class Reason(Input):
    reason: str = Field(min_length=1, max_length=240)

    @field_validator("reason")
    @classmethod
    def readable(cls, value: str) -> str:
        if not value.strip() or not value.isprintable():
            raise ValueError("invalid_reason")
        return value.strip()


class Policy(Input):
    mode: Mode
    separate_approver: bool = False
    risk_required: bool = False


class Proposal(Reason):
    action: Action
    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")


class Incident(Reason):
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal[
        "open", "investigating", "response_pending", "contained", "resolved", "false_positive"
    ]


class Feedback(Reason):
    classification: FeedbackValue


class Indicator(Reason):
    kind: Kind
    mode: Literal["allow", "block"]
    value: str = Field(min_length=1, max_length=254)
    expires_days: int | None = Field(default=None, ge=1, le=365)


class Enable(Reason):
    enabled: bool


@contextmanager
def scope(
    request: Request,
    cid: str,
    *,
    write: bool = False,
) -> Iterator[tuple["Mailboxes", "Owner", Connection, "RowMapping"]]:
    svc, owner = acting(request, mutate=write)
    with svc.db.begin() if write else svc.db.connect() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid, locked=write)
        yield svc, owner, conn, mailbox


def public_indicator(svc: "Mailboxes", row: "RowMapping") -> Secret:
    binding = f"{row['mailbox']}:{row['id']}"
    return {
        **{
            key: row[key]
            for key in (
                "id",
                "kind",
                "mode",
                "enabled",
                "expires",
                "actor",
                "created",
            )
        },
        "value": svc.vault.open("response_indicator", binding, row["value"])["value"],
        "reason": svc.vault.open("response_indicator_reason", binding, row["reason"])["reason"],
    }


def history_entry(svc: "Mailboxes", row: "RowMapping") -> Secret:
    return {
        **dict(row),
        "detail": svc.vault.open(
            "response_journal",
            f"{row['mailbox']}:{row['id']}",
            row["detail"],
        )
        if row["detail"]
        else None,
    }


@router.get("/{cid}/history")
def history(
    request: Request,
    cid: ConnectionId,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
    acquisition: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
) -> Secret:
    with scope(request, cid) as (svc, _, conn, _):
        predicate = journal.c.mailbox == cid
        if acquisition is not None:
            store.acquisition(conn, cid, acquisition)
            predicate &= journal.c.acquisition == acquisition
        if before is not None:
            anchor = conn.execute(
                select(journal.c.at).where(
                    predicate,
                    journal.c.id == before,
                )
            ).scalar_one_or_none()
            if anchor is None:
                raise Unavailable("response_history_anchor_not_found", 404)
            predicate &= or_(
                journal.c.at < anchor, and_(journal.c.at == anchor, journal.c.id < before)
            )
        rows = (
            conn.execute(
                select(journal)
                .where(predicate)
                .order_by(journal.c.at.desc(), journal.c.id.desc())
                .limit(limit + 1)
            )
            .mappings()
            .all()
        )
        return {
            "items": [history_entry(svc, row) for row in rows[:limit]],
            "next_before": rows[limit - 1]["id"] if len(rows) > limit else None,
        }


@router.get("/{cid}")
def summary(
    request: Request,
    cid: ConnectionId,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> Secret:
    with scope(request, cid) as (svc, owner, conn, _):
        acquired = conn.execute(
            select(acquisitions.c.id, acquisitions.c.acquired_at)
            .where(acquisitions.c.connection == cid)
            .order_by(acquisitions.c.acquired_at.desc(), acquisitions.c.id.desc())
            .limit(limit)
        ).mappings()
        queued = conn.execute(
            select(requests)
            .where(requests.c.mailbox == cid)
            .order_by(requests.c.created.desc(), requests.c.id.desc())
            .limit(limit)
        ).mappings()
        hold = conn.execute(
            select(
                quarantine.c.acquisition,
                quarantine.c.updated,
                quarantine.c.request,
                acquisitions.c.acquired_at,
            )
            .join(acquisitions, acquisitions.c.id == quarantine.c.acquisition)
            .where(quarantine.c.mailbox == cid, quarantine.c.active)
            .order_by(quarantine.c.updated.desc(), quarantine.c.acquisition.desc())
            .limit(limit)
        ).mappings()
        current_incidents = conn.execute(
            select(incidents)
            .where(incidents.c.mailbox == cid)
            .order_by(incidents.c.updated.desc())
            .limit(limit)
        ).mappings()
        entries = conn.execute(
            select(journal)
            .where(journal.c.mailbox == cid)
            .order_by(journal.c.at.desc(), journal.c.id.desc())
            .limit(limit)
        ).mappings()
        listed = conn.execute(
            select(indicators)
            .where(indicators.c.mailbox == cid)
            .order_by(indicators.c.created.desc())
            .limit(limit)
        ).mappings()
        return {
            "policy": store.policy(conn, cid),
            "provider_mutation": "unavailable",
            "role": svc.config.owner_roles.get(owner.name, "ADMIN"),
            "acquisitions": [dict(row) for row in acquired],
            "requests": [store.public_request(svc, row) for row in queued],
            "quarantine": [dict(row) for row in hold],
            "incidents": [dict(row) for row in current_incidents],
            "indicators": [public_indicator(svc, row) for row in listed],
            "history": [history_entry(svc, row) for row in entries],
        }


@router.get("/{cid}/recommendations/{aid}")
def recommendation(request: Request, cid: ConnectionId, aid: ConnectionId) -> Secret:
    with scope(request, cid) as (svc, _, conn, mailbox):
        store.acquisition(conn, cid, aid)
        return evaluate(conn, svc.vault, mailbox, aid, store.policy(conn, cid))


@router.get("/{cid}/preview/{aid}")
def preview(request: Request, cid: ConnectionId, aid: ConnectionId, action: Action) -> Secret:
    with scope(request, cid) as (svc, _, conn, mailbox):
        store.acquisition(conn, cid, aid)
        current = store.policy(conn, cid)
        advice = evaluate(conn, svc.vault, mailbox, aid, current)
        blocked = None
        try:
            store.gate(current, action, store.active(conn, aid), advice["risk"])
        except Unavailable as error:
            blocked = error.code
        if mailbox["status"] != "connected":
            blocked = "mailbox_disconnected"
        return {
            "action": action,
            "dry_run": True,
            "scope": "local_traceon",
            "changes_provider_mailbox": False,
            "provider_quarantine_available": False,
            "recommendation": advice,
            "permission": "write",
            "approval_required": True,
            "approval_seconds": store.APPROVAL_SECONDS,
            "blocked": blocked,
            "effect": (
                "Mark this acquisition quarantined in TRACEON."
                if action == "quarantine"
                else "Clear the local quarantine flag."
            ),
        }


@router.post("/{cid}/policy")
def modify_policy(request: Request, cid: ConnectionId, body: Policy) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, _):
        return store.set_policy(conn, svc, owner, cid, body.model_dump(), request.state.request_id)


@router.post("/{cid}/requests/{aid}")
def propose(request: Request, cid: ConnectionId, aid: ConnectionId, body: Proposal) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, mailbox):
        return store.propose(
            conn, svc, owner, mailbox, aid, body.model_dump(), request.state.request_id
        )


@router.post("/{cid}/requests/{rid}/{decision}")
def decide(
    request: Request, cid: ConnectionId, rid: ConnectionId, decision: Decision, body: Reason
) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, mailbox):
        return store.transition(
            conn, svc, owner, mailbox, rid, decision, body.reason, request.state.request_id
        )


@router.post("/{cid}/incidents/{aid}")
def save_incident(request: Request, cid: ConnectionId, aid: ConnectionId, body: Incident) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, _):
        return store.incident(
            conn, svc, owner, cid, aid, body.model_dump(), request.state.request_id
        )


@router.post("/{cid}/incidents/{aid}/related/{other}")
def link_incident(
    request: Request,
    cid: ConnectionId,
    aid: ConnectionId,
    other: ConnectionId,
    body: Reason,
) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, _):
        if aid == other:
            raise Unavailable("incident_relation_requires_distinct_acquisition", 422)
        if (
            conn.scalar(
                select(incidents.c.acquisition).where(
                    incidents.c.mailbox == cid,
                    incidents.c.acquisition == aid,
                )
            )
            is None
        ):
            raise Unavailable("incident_not_found", 404)
        store.acquisition(conn, cid, other)
        existing = conn.scalar(
            select(journal.c.id)
            .where(
                journal.c.mailbox == cid,
                journal.c.acquisition == aid,
                journal.c.target == other,
                journal.c.action == "incident_related_message",
            )
            .limit(1)
        )
        if existing is None:
            store.append(
                conn,
                svc,
                owner,
                cid,
                "incident_related_message",
                request.state.request_id,
                aid=aid,
                target=other,
                note={"reason": body.reason},
            )
        return {"acquisition": aid, "related": other}


@router.post("/{cid}/feedback/{aid}")
def feedback(request: Request, cid: ConnectionId, aid: ConnectionId, body: Feedback) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, mailbox):
        store.acquisition(conn, cid, aid)
        current = store.policy(conn, cid)
        advice = evaluate(conn, svc.vault, mailbox, aid, current)
        store.append(
            conn,
            svc,
            owner,
            cid,
            "analyst_feedback",
            request.state.request_id,
            aid=aid,
            note=body.model_dump(),
            current=current,
            model=advice["model_version"],
        )
        return {"acquisition": aid, "classification": body.classification, "saved": True}


def indicator_value(kind: Kind, value: str) -> tuple[str, str]:
    try:
        if kind == "sender_address":
            local, sep, domain = value.rpartition("@")
            if not sep or not re.fullmatch(r"[A-Za-z0-9_+.%-]{1,64}", local):
                raise ValueError
            return kind, local + "@" + normalize("domain", domain).value
        if kind in {"sender_domain", "url_host"}:
            return ("domain" if kind == "url_host" else kind), normalize("domain", value).value
        return kind, normalize("ip" if kind == "ip" else "sha256", value).value
    except (UnicodeError, ValueError):
        raise Unavailable("invalid_indicator", 422) from None


@router.post("/{cid}/indicators")
def add_indicator(request: Request, cid: ConnectionId, body: Indicator) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, _):
        key_kind, normalized = indicator_value(body.kind, body.value)
        lookup = svc.vault.intelligence_key(key_kind, normalized)
        found = conn.scalar(
            select(indicators.c.id).where(
                indicators.c.mailbox == cid,
                indicators.c.kind == body.kind,
                indicators.c.mode == body.mode,
                indicators.c.lookup == lookup,
            )
        )
        if found:
            raise Unavailable("indicator_already_listed", 409)
        iid, now = uuid4().hex, time.time()
        conn.execute(
            insert(indicators).values(
                id=iid,
                mailbox=cid,
                kind=body.kind,
                mode=body.mode,
                lookup=lookup,
                actor=owner.name,
                value=svc.vault.seal("response_indicator", f"{cid}:{iid}", {"value": normalized}),
                reason=svc.vault.seal(
                    "response_indicator_reason", f"{cid}:{iid}", {"reason": body.reason}
                ),
                created=now,
                enabled=True,
                expires=now + body.expires_days * 86400 if body.expires_days else None,
            )
        )
        store.append(conn, svc, owner, cid, "indicator_added", request.state.request_id, target=iid)
        return {"id": iid, "enabled": True}


@router.post("/{cid}/indicators/{iid}")
def set_indicator(request: Request, cid: ConnectionId, iid: ConnectionId, body: Enable) -> Secret:
    with scope(request, cid, write=True) as (svc, owner, conn, _):
        row = (
            conn.execute(
                select(indicators).where(indicators.c.mailbox == cid, indicators.c.id == iid)
            )
            .mappings()
            .first()
        )
        if row is None:
            raise Unavailable("indicator_not_found", 404)
        if body.enabled and row["expires"] is not None and row["expires"] <= time.time():
            raise Unavailable("indicator_expired", 409)
        conn.execute(update(indicators).where(indicators.c.id == iid).values(enabled=body.enabled))
        store.append(
            conn,
            svc,
            owner,
            cid,
            "indicator_changed",
            request.state.request_id,
            target=iid,
            note=body.model_dump(),
        )
        return {"id": iid, "enabled": body.enabled}
