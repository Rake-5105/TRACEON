"""Committed mailbox activity and counts scoped through the authenticated owner."""

import time
from typing import cast

from sqlalchemy import func, select

from app.connectors.accounts import profiles
from app.connectors.contract import Secret
from app.connectors.schema import acquisitions, connections
from app.connectors.store import Mailboxes, Owner
from app.monitoring.schema import events, jobs, monitors, results
from app.monitoring.service import PENDING, VERDICTS, stamp

PAGE = 30


def overview(
    svc: Mailboxes,
    owner: Owner,
    mailbox: str | None,
    after: int | None = None,
    before: int | None = None,
    *,
    force: bool = True,
) -> Secret | None:
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        if mailbox is not None:
            svc.connection(conn, owner, mailbox)
        scope = connections.c.owner == owner.name
        if mailbox is not None:
            scope &= connections.c.id == mailbox
        filtered = select(connections.c.id).where(scope)
        feed = (
            select(
                events.c.id,
                events.c.connection,
                events.c.at,
                events.c.kind,
                events.c.state,
                events.c.detail,
                connections.c.provider,
                profiles.c.label,
            )
            .join(connections, connections.c.id == events.c.connection)
            .outerjoin(profiles, profiles.c.connection == events.c.connection)
            .where(scope)
        )
        if after is not None:
            feed = feed.where(events.c.id > after).order_by(events.c.id)
        else:
            if before is not None:
                feed = feed.where(events.c.id < before)
            feed = feed.order_by(events.c.id.desc())
        fetched = list(conn.execute(feed.limit(PAGE + 1)).mappings())
        if not fetched and not force:
            return None
        entries = fetched[:PAGE]
        if after is None:
            entries.reverse()

        pending = conn.execute(
            select(
                jobs.c.connection,
                func.count().label("quantity"),
                func.min(jobs.c.discovered_at).label("oldest"),
            )
            .where(jobs.c.state.in_(PENDING), jobs.c.connection.in_(filtered))
            .group_by(jobs.c.connection)
        ).mappings()
        backlog = {row["connection"]: row for row in pending}
        rows = (
            conn.execute(
                select(
                    connections.c.id,
                    connections.c.provider,
                    connections.c.status,
                    profiles.c.label,
                    monitors.c.enabled,
                    monitors.c.state,
                    monitors.c.transport,
                    monitors.c.last_sync,
                    monitors.c.heartbeat,
                    monitors.c.experimental,
                    monitors.c.gap,
                    monitors.c.failures,
                    monitors.c.baseline,
                )
                .outerjoin(profiles, profiles.c.connection == connections.c.id)
                .outerjoin(monitors, monitors.c.connection == connections.c.id)
                .where(scope)
                .order_by(connections.c.provider, connections.c.id)
            )
            .mappings()
            .all()
        )
        verdicts = conn.execute(
            select(results.c.state, func.count().label("quantity"))
            .join(
                acquisitions,
                acquisitions.c.id == results.c.acquisition,
            )
            .where(acquisitions.c.connection.in_(filtered))
            .group_by(results.c.state)
        ).mappings()
        totals = {row["state"]: cast(int, row["quantity"]) for row in verdicts}
        now = time.time()
        return {
            "scope": mailbox,
            "counts": {
                "connected": sum(row["status"] == "connected" for row in rows),
                "active": sum(
                    bool(row["enabled"]) and row["status"] == "connected" for row in rows
                ),
                "degraded": sum(bool(row["gap"]) or row["state"] == "degraded" for row in rows),
                "pending": sum(row["quantity"] for row in backlog.values()),
                "analysed": sum(n for state, n in totals.items() if state in VERDICTS),
                "flagged": totals.get("RESEARCH_FLAG", 0),
                "review_required": totals.get("REVIEW_REQUIRED", 0),
            },
            "mailboxes": [
                dict(
                    id=row["id"],
                    label=row["label"],
                    provider=row["provider"],
                    status=row["status"],
                    monitor=row["state"] or "disabled",
                    enabled=bool(row["enabled"]),
                    transport=row["transport"],
                    baseline=stamp(row["baseline"]),
                    last_sync=stamp(row["last_sync"]),
                    heartbeat=stamp(row["heartbeat"]),
                    experimental=bool(row["experimental"]),
                    coverage_gap=row["gap"],
                    sync_failures=row["failures"] or 0,
                    pending=backlog[row["id"]]["quantity"] if row["id"] in backlog else 0,
                    queue_age_seconds=round(max(0, now - backlog[row["id"]]["oldest"]), 2)
                    if row["id"] in backlog
                    else None,
                )
                for row in rows
            ],
            "events": [
                dict(
                    id=str(row["id"]),
                    mailbox=row["connection"],
                    label=row["label"],
                    provider=row["provider"],
                    at=stamp(row["at"]),
                    kind=row["kind"],
                    state=row["state"],
                    detail=row["detail"],
                )
                for row in entries
            ],
            "cursor": str(entries[-1]["id"]) if entries else str(after or 0),
            "older": str(entries[0]["id"]) if len(fetched) > PAGE and after is None else None,
            "more": after is not None and len(fetched) > PAGE,
        }
