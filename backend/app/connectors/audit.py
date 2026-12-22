"""Append-only operational events, separate from evidence custody."""

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated
from uuid import uuid4

from fastapi import Query, Request
from sqlalchemy import Column, DateTime, Index, Integer, String, Table, insert, select

from .contract import Secret
from .routes import acting, router
from .schema import schema

if TYPE_CHECKING:
    from .store import Mailboxes

audit_events = Table(
    "mailbox_security_audit",
    schema,
    Column("id", String(32), primary_key=True),
    Column("at", DateTime(timezone=True), nullable=False),
    Column("actor", String(64)),
    Column("action", String(16), nullable=False),
    Column("route", String(256), nullable=False),
    Column("status", Integer, nullable=False),
    Column("outcome", String(32), nullable=False),
    Column("request_id", String(96), nullable=False),
    Index("ix_mailbox_audit_actor_time", "actor", "at", "id"),
)


def record(
    svc: "Mailboxes",
    actor: str | None,
    action: str,
    route: str,
    status: int,
    outcome: str,
    request_id: str,
) -> str:
    event_id = uuid4().hex
    with svc.db.begin() as conn:
        conn.execute(
            insert(audit_events).values(
                id=event_id,
                at=datetime.now(UTC),
                actor=actor,
                action=action,
                route=route,
                status=status,
                outcome=outcome,
                request_id=request_id,
            )
        )
    return event_id


@router.get("/operations/audit")
def recent(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
) -> Secret:
    svc, owner = acting(request, permission="operate")
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        rows = conn.execute(
            select(audit_events)
            .where(audit_events.c.actor == owner.name)
            .order_by(
                audit_events.c.at.desc(),
                audit_events.c.id.desc(),
            )
            .limit(limit)
        ).mappings()
        return {"items": [dict(row, at=row["at"].isoformat()) for row in rows]}


@router.get("/operations/status")
def operations_status(request: Request) -> Secret:
    from app.api.routes import check_dependencies

    svc, _ = acting(request, permission="operate")
    return {
        "dependencies": {
            name: "available" if available else "unavailable"
            for name, available in check_dependencies(request).items()
        },
        "providers": {
            name: "configured" if name in svc.adapters else "not_configured"
            for name in ("gmail", "graph", "imap")
        },
        "research": "experimental" if svc.analyse is not None else "unavailable",
        "active_live_streams": request.app.state.active_mailbox_streams,
    }
