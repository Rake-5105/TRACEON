"""Transactional discovery and a PostgreSQL-backed dispatch outbox."""

import time
import uuid
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from typing import cast

from sqlalchemy import Connection, delete, func, insert, select, text, update
from sqlalchemy.engine import RowMapping

from app.connectors.accounts import profiles
from app.connectors.contract import Secret, Unavailable
from app.connectors.private import digest
from app.connectors.schema import connections
from app.connectors.store import Mailboxes, Owner
from app.monitoring.discovery import Page, discover, interval
from app.monitoring.schema import events, jobs, monitors, results, subscriptions

TRANSPORT = {"gmail": "gmail_history", "graph": "graph_delta", "imap": "imap_poll"}
PENDING = ("pending", "queued", "running")
MAX_ATTEMPTS = 5
MAX_PENDING = 4000
WORK_LEASE = 90
ACTIVE_LOCK = -(2**62)
DISPATCH_LOCK = ACTIVE_LOCK + 1
EVENT_LOCK = ACTIVE_LOCK + 2
SYNC_LEASE = 60
RESEARCH_VERSION = "weak-v1"
VERDICTS = {"RESEARCH_FLAG", "BELOW_RESEARCH_THRESHOLD", "REVIEW_REQUIRED", "INSUFFICIENT_EVIDENCE"}
ADVISORIES = {"RESEARCH_FLAG", "REVIEW_REQUIRED"}


def identifier() -> str:
    return uuid.uuid4().hex


def stamp(value: float | None) -> str | None:
    return datetime.fromtimestamp(value, UTC).isoformat() if value is not None else None


def serialize(conn: Connection, key: int) -> None:
    if conn.dialect.name == "postgresql":
        conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})


def event(conn: Connection, cid: str, kind: str, state: str, **detail: object) -> None:
    # A global replay ID must be allocated in commit order across mailboxes.
    serialize(conn, EVENT_LOCK)
    conn.execute(
        insert(events).values(
            connection=cid,
            kind=kind,
            state=state,
            at=time.time(),
            detail=detail,
        )
    )


def stop_connection(conn: Connection, cid: str, state: str) -> None:
    changed = conn.execute(
        update(monitors)
        .where(monitors.c.connection == cid)
        .values(
            enabled=False,
            state=state,
            sync_token=None,
            sync_until=0,
        )
    ).rowcount
    if changed:
        conn.execute(delete(subscriptions).where(subscriptions.c.connection == cid))
        conn.execute(
            update(jobs)
            .where(jobs.c.connection == cid, jobs.c.state.in_(PENDING))
            .values(state="cancelled", error=state, lease=None, leased_until=0)
        )
        event(conn, cid, "monitor", state)


def reauthorize_monitor(
    conn: Connection,
    svc: Mailboxes,
    owner: str,
    cid: str,
    generation: int,
) -> None:
    prior = monitor_row(conn, cid, lock=True)
    if prior is None:
        return
    old_binding = svc.binding(owner, cid, prior["generation"])
    new_binding = svc.binding(owner, cid, generation)
    protected: Secret = {}
    for field in ("cursor", "continuation"):
        if prior[field] is not None:
            raw = svc.vault.open(field, old_binding, prior[field])
            protected[field] = svc.vault.seal(field, new_binding, raw)
    if prior["baseline"] is not None and prior["cursor"] is None:
        # Pre-Phase-08 disconnects could clear the checkpoint while leaving old dates.
        protected.update(
            baseline=None, last_sync=None, continuation=None, gap="previous_checkpoint_unavailable"
        )
    elif prior["error"] == "recovery_limit_reached":
        protected["continuation"] = None
    conn.execute(
        update(monitors)
        .where(monitors.c.connection == cid)
        .values(
            **protected,
            generation=generation,
            enabled=False,
            state="paused",
            sync_token=None,
            sync_until=0,
            heartbeat=None,
            next_sync=time.time(),
            failures=0,
            error=None,
        )
    )
    conn.execute(
        update(jobs)
        .where(
            jobs.c.connection == cid,
            jobs.c.generation == prior["generation"],
            jobs.c.state.in_((*PENDING, "cancelled")),
        )
        .values(
            generation=generation,
            state="pending",
            lease=None,
            leased_until=0,
            available_at=time.time(),
            error=None,
        )
    )
    conn.execute(delete(subscriptions).where(subscriptions.c.connection == cid))


def work_scope(conn: Connection, cid: str, generation: int) -> RowMapping:
    row = (
        conn.execute(select(connections).where(connections.c.id == cid).with_for_update())
        .mappings()
        .first()
    )
    if row is None:
        raise Unavailable("mailbox_not_found", 404)
    Mailboxes.check(row, generation)
    return row


def monitor_row(conn: Connection, cid: str, *, lock: bool = False) -> RowMapping | None:
    query = select(monitors).where(monitors.c.connection == cid)
    return conn.execute(query.with_for_update() if lock else query).mappings().first()


def running(conn: Connection, cid: str, generation: int) -> RowMapping:
    row = monitor_row(conn, cid, lock=True)
    if row is None or not row["enabled"] or row["generation"] != generation:
        raise Unavailable("monitor_inactive", 409)
    return row


def delay(attempts: int, error: Unavailable) -> float:
    return interval(max(error.retry or 0, min(2 ** min(attempts, 8), 300)))


class Monitoring:
    def __init__(self, svc: Mailboxes, polling: int = 15):
        self.svc = svc
        self.db = svc.db
        self.polling = polling

    def control(self, owner: Owner, cid: str, action: str, experimental: bool = False) -> None:
        with self.db.begin() as conn:
            self.svc.alive(conn, owner)
            if action in ("start", "resume"):
                serialize(conn, ACTIVE_LOCK)
            mailbox = self.svc.connection(conn, owner, cid, locked=True)
            self.svc.check(mailbox)
            state = monitor_row(conn, cid, lock=True)
            now = time.time()
            if action == "start":
                if state and state["generation"] == mailbox["generation"]:
                    raise Unavailable("monitor_already_started", 409)
                if experimental and not self.svc.config.research_enabled:
                    raise Unavailable("research_not_enabled", 409)
                self.check_cap(conn)
                values = dict(
                    generation=mailbox["generation"],
                    enabled=True,
                    experimental=experimental,
                    state="initialising",
                    transport=TRANSPORT[mailbox["provider"]],
                    next_sync=now,
                    cursor=None,
                    continuation=None,
                    baseline=None,
                    last_sync=None,
                    heartbeat=None,
                    gap="previous_checkpoint_unavailable" if state else None,
                    error=None,
                    failures=0,
                    sync_token=None,
                    sync_until=0,
                )
                if state is None:
                    conn.execute(insert(monitors).values(connection=cid, **values))
                else:
                    conn.execute(
                        update(monitors).where(monitors.c.connection == cid).values(**values)
                    )
                event(conn, cid, "monitor", "initialising")
                return
            if state is None or state["generation"] != mailbox["generation"]:
                raise Unavailable("monitor_not_started", 409)
            if action == "pause":
                if state["state"] == "paused":
                    return
                conn.execute(
                    update(monitors)
                    .where(monitors.c.connection == cid)
                    .values(
                        enabled=False,
                        state="paused",
                        sync_token=None,
                        sync_until=0,
                    )
                )
                conn.execute(
                    update(jobs)
                    .where(
                        jobs.c.connection == cid,
                        jobs.c.state.in_(("queued", "running")),
                    )
                    .values(state="pending", available_at=now, lease=None, leased_until=0)
                )
                event(conn, cid, "monitor", "paused")
            elif action == "resume":
                if state["state"] != "paused":
                    raise Unavailable("monitor_not_paused", 409)
                self.check_cap(conn)
                conn.execute(
                    update(monitors)
                    .where(monitors.c.connection == cid)
                    .values(
                        enabled=True,
                        state="reconnecting",
                        next_sync=now,
                    )
                )
                event(conn, cid, "monitor", "reconnecting")

    def check_cap(self, conn: Connection) -> None:
        count = conn.execute(
            select(func.count()).select_from(monitors).where(monitors.c.enabled)
        ).scalar_one()
        if count >= self.svc.config.max_active_monitors:
            raise Unavailable("monitor_limit_reached", 409)

    def view(self, owner: Owner, cid: str, after: int | None = None) -> Secret:
        with self.db.connect() as conn:
            mailbox = self.svc.connection(conn, owner, cid)
            row = monitor_row(conn, cid)
            if (
                mailbox["status"] == "connected"
                and row
                and (row["generation"] != mailbox["generation"])
            ):
                row = None
            predicate = (events.c.connection == cid) & (events.c.kind != "account")
            if after is None:
                query = select(events).where(predicate).order_by(events.c.id.desc()).limit(20)
            else:
                query = select(events).where(predicate, events.c.id > after)
                query = query.order_by(events.c.id).limit(100)
            changes = list(conn.execute(query).mappings())
            if after is None:
                changes.reverse()
            counts = dict(
                discovered=0, pending=0, acquired=0, analysed=0, review=0, flagged=0, failed=0
            )
            if row:
                grouped = conn.execute(
                    select(
                        jobs.c.state,
                        func.count(),
                    )
                    .where(jobs.c.connection == cid)
                    .group_by(jobs.c.state)
                )
                for state, raw_count in grouped:
                    count = cast(int, raw_count)
                    counts["discovered"] += count
                    if state in PENDING:
                        counts["pending"] += count
                    elif state in ("failed", "unavailable"):
                        counts["failed"] += count
                    else:
                        counts["acquired"] += count if state == "acquired" else 0
                distinct_results = conn.execute(
                    select(
                        results.c.state,
                        func.count(),
                    )
                    .join_from(results, jobs, jobs.c.acquisition == results.c.acquisition)
                    .where(jobs.c.connection == cid, jobs.c.error.is_(None))
                    .group_by(results.c.state)
                    .with_only_columns(
                        results.c.state, func.count(func.distinct(results.c.acquisition))
                    )
                )
                for state, raw_count in distinct_results:
                    count = cast(int, raw_count)
                    if state in VERDICTS:
                        counts["analysed"] += count
                    if state in ("REVIEW_REQUIRED", "INSUFFICIENT_EVIDENCE"):
                        counts["review"] += count
                    if state == "RESEARCH_FLAG":
                        counts["flagged"] += count
            return dict(
                state=row["state"]
                if row and mailbox["status"] == "connected"
                else ("disabled" if mailbox["status"] == "connected" else mailbox["status"]),
                enabled=bool(row and row["enabled"] and mailbox["status"] == "connected"),
                experimental=bool(row and row["experimental"]),
                transport=row["transport"] if row else TRANSPORT[mailbox["provider"]],
                baseline=stamp(row["baseline"]) if row else None,
                last_sync=stamp(row["last_sync"]) if row else None,
                heartbeat=stamp(row["heartbeat"]) if row else None,
                next_sync=stamp(row["next_sync"])
                if row and row["enabled"] and (row["error"] != "recovery_limit_reached")
                else None,
                coverage_gap=row["gap"] if row else None,
                error=row["error"] if row else None,
                counts=counts,
                events=[
                    dict(
                        id=str(x["id"]),
                        kind=x["kind"],
                        state=x["state"],
                        at=stamp(x["at"]),
                        detail=x["detail"],
                    )
                    for x in changes
                ],
                cursor=str(changes[-1]["id"]) if changes else str(after or 0),
                more=after is not None and len(changes) == 100,
            )

    def stream_view(self, owner: Owner, cid: str, after: int, initial: bool) -> Secret | None:
        with self.db.connect() as conn:
            self.svc.connection(conn, owner, cid)
            available = conn.execute(
                select(events.c.id)
                .where(
                    events.c.connection == cid,
                    events.c.id > after,
                    events.c.kind != "account",
                )
                .limit(1)
            ).scalar_one_or_none()
        return self.view(owner, cid, after) if initial or available is not None else None

    def claim_sync(self) -> Secret | None:
        now = time.time()
        with self.db.begin() as conn:
            row = (
                conn.execute(
                    select(
                        monitors,
                        connections.c.owner,
                    )
                    .join(connections, connections.c.id == monitors.c.connection)
                    .where(
                        monitors.c.enabled,
                        monitors.c.error.is_distinct_from("recovery_limit_reached"),
                        monitors.c.next_sync <= now,
                        monitors.c.sync_until <= now,
                        connections.c.status == "connected",
                        connections.c.generation == monitors.c.generation,
                    )
                    .order_by(
                        monitors.c.next_sync,
                        monitors.c.heartbeat.nulls_first(),
                        monitors.c.connection,
                    )
                    .limit(1)
                    .with_for_update(of=monitors, skip_locked=True)
                )
                .mappings()
                .first()
            )
            if row is None:
                return None
            cid, generation = row["connection"], row["generation"]
            pending = conn.execute(
                select(func.count())
                .select_from(jobs)
                .where(
                    jobs.c.connection == cid,
                    jobs.c.generation == generation,
                    jobs.c.state.in_(PENDING),
                )
            ).scalar_one()
            if pending >= MAX_PENDING:
                conn.execute(
                    update(monitors)
                    .where(monitors.c.connection == cid)
                    .values(
                        next_sync=now + self.polling,
                        heartbeat=now,
                        state="throttled",
                        error="monitor_backpressure",
                    )
                )
                return None
            lease = identifier()
            conn.execute(
                update(monitors)
                .where(monitors.c.connection == cid)
                .values(
                    sync_token=lease,
                    sync_until=now + SYNC_LEASE,
                    heartbeat=now,
                )
            )
            return dict(row, sync_token=lease)

    def sync(self) -> bool:
        current = self.claim_sync()
        if current is None:
            return False
        cid, generation, owner = current["connection"], current["generation"], current["owner"]
        binding = self.svc.binding(owner, cid, generation)

        def guard(conn: Connection, mailbox: RowMapping) -> None:
            self.svc.check(mailbox, generation)
            state = monitor_row(conn, cid)
            if not state or not state["enabled"] or state["sync_token"] != current["sync_token"]:
                raise Unavailable("monitor_inactive", 409)

        try:
            adapter, secret, _ = self.svc.credentials(owner, cid, guard)
            with self.db.connect() as conn:
                mailbox = (
                    conn.execute(
                        select(connections).where(
                            connections.c.id == cid,
                            connections.c.owner == owner,
                        )
                    )
                    .mappings()
                    .one()
                )
                guard(conn, mailbox)
            vault = self.svc.vault
            cursor = vault.open("cursor", binding, current["cursor"]) if current["cursor"] else None
            more = (
                vault.open("continuation", binding, current["continuation"])
                if current["continuation"]
                else None
            )
            # Allow a small bounded overlap during degraded recovery for clock skew.
            baseline = current["baseline"] or time.time()
            since = max(baseline, (current["last_sync"] or baseline) - 300)
            page = discover(adapter, secret, cursor, more, since)
            self.commit_page(current, page, binding)
        except Unavailable as error:
            self.sync_error(current, error)
        return True

    def commit_page(self, current: Secret, page: Page, binding: str) -> None:
        cid, generation = current["connection"], current["generation"]
        now = time.time()
        with self.db.begin() as conn:
            work_scope(conn, cid, generation)
            row = running(conn, cid, generation)
            if row["sync_token"] != current["sync_token"]:
                raise Unavailable("monitor_inactive", 409)
            sequence = row["sequence"] + int(row["continuation"] is None)
            for reference in {item.key: item for item in page.messages}.values():
                jid = identifier()
                conn.execute(
                    self.svc.insert_unique(conn, jobs)
                    .values(
                        id=jid,
                        connection=cid,
                        generation=generation,
                        page=sequence,
                        message_key=digest(reference.key),
                        discovered_at=now,
                        reference=self.svc.vault.seal("monitor_reference", jid, asdict(reference)),
                        state="pending",
                        available_at=now,
                    )
                    .on_conflict_do_nothing(
                        index_elements=["connection", "generation", "page", "message_key"],
                    )
                )
            more = page.more
            gap = page.gap or row["gap"]
            state = (
                "degraded"
                if gap
                else ("initialising" if row["baseline"] is None and more is not None else "active")
            )
            values = dict(
                continuation=(
                    self.svc.vault.seal("continuation", binding, more) if more is not None else None
                ),
                sequence=sequence,
                sync_token=None,
                sync_until=0,
                state=state,
                next_sync=now + interval(0 if more is not None else self.polling),
                heartbeat=now,
                failures=0,
                gap=gap,
                error=None,
            )
            if page.cursor is not None:
                values["cursor"] = self.svc.vault.seal("cursor", binding, page.cursor)
            if more is None:
                values.update(last_sync=now, baseline=row["baseline"] or now)
            conn.execute(update(monitors).where(monitors.c.connection == cid).values(**values))
            if state != row["state"] or page.messages or page.gap:
                event(conn, cid, "discovery", state, discovered=len(page.messages), gap=gap)

    def sync_error(self, current: Secret, error: Unavailable) -> None:
        cid, generation = current["connection"], current["generation"]
        if error.code in {"monitor_inactive", "mailbox_disconnected", "mailbox_not_found"}:
            return
        if error.code in {"reauthorization_required", "provider_permission_denied"}:
            self.svc.invalidate(current["owner"], cid, generation, error)
            return
        now = time.time()
        with self.db.begin() as conn:
            row = monitor_row(conn, cid, lock=True)
            if row is None or row["sync_token"] != current["sync_token"]:
                return
            failures = row["failures"] + 1
            terminal = error.code == "recovery_limit_reached"
            state = "degraded" if terminal else ("throttled" if error.retry else "reconnecting")
            conn.execute(
                update(monitors)
                .where(monitors.c.connection == cid)
                .values(
                    state=state,
                    failures=failures,
                    sync_token=None,
                    sync_until=0,
                    heartbeat=now,
                    next_sync=now + delay(failures, error),
                    error=error.code,
                    gap=error.code if terminal else row["gap"],
                )
            )
            if row["state"] != state or row["error"] != error.code:
                event(conn, cid, "monitor", state, reason=error.code)

    def dispatch(self, publish: Callable[[str, str], None]) -> bool:
        now = time.time()
        with self.db.begin() as conn:
            serialize(conn, DISPATCH_LOCK)
            active = select(monitors.c.connection).where(monitors.c.enabled)
            active_count = conn.execute(
                select(func.count()).select_from(active.subquery())
            ).scalar_one()
            if not active_count:
                return False
            in_flight = conn.execute(
                select(jobs.c.connection, func.count())
                .where(
                    jobs.c.connection.in_(active),
                    jobs.c.state.in_(("queued", "running")),
                    jobs.c.leased_until > now,
                )
                .group_by(jobs.c.connection)
            ).all()
            if sum(int(item[1]) for item in in_flight) >= 4:
                return False
            limit = 1 if active_count > 1 else 4
            saturated = [item[0] for item in in_flight if int(item[1]) >= limit]
            row = (
                conn.execute(
                    select(jobs)
                    .join(monitors, monitors.c.connection == jobs.c.connection)
                    .join(connections, connections.c.id == jobs.c.connection)
                    .outerjoin(profiles, profiles.c.connection == jobs.c.connection)
                    .where(
                        monitors.c.enabled,
                        monitors.c.generation == jobs.c.generation,
                        connections.c.status == "connected",
                        connections.c.generation == jobs.c.generation,
                        jobs.c.state.in_(PENDING),
                        jobs.c.available_at <= now,
                        jobs.c.leased_until <= now,
                        jobs.c.attempts < MAX_ATTEMPTS,
                        jobs.c.connection.not_in(saturated),
                    )
                    .order_by(profiles.c.dispatch_at.nulls_first(), jobs.c.discovered_at, jobs.c.id)
                    .limit(1)
                    .with_for_update(of=jobs, skip_locked=True)
                )
                .mappings()
                .first()
            )
            if row is None:
                return False
            jid = row["id"]
            lease = identifier()
            conn.execute(
                update(jobs)
                .where(jobs.c.id == jid)
                .values(
                    state="queued",
                    lease=lease,
                    leased_until=now + WORK_LEASE,
                )
            )
            conn.execute(
                update(profiles)
                .where(profiles.c.connection == row["connection"])
                .values(dispatch_at=now)
            )
        try:
            publish(jid, lease)
        except Exception:
            # The outcome can be unknown. Only release our unchanged queue lease.
            with self.db.begin() as conn:
                failures = row["publish_failures"] + 1
                conn.execute(
                    update(jobs)
                    .where(
                        jobs.c.id == jid,
                        jobs.c.lease == lease,
                        jobs.c.state == "queued",
                    )
                    .values(
                        state="pending",
                        lease=None,
                        leased_until=0,
                        publish_failures=failures,
                        available_at=time.time()
                        + delay(failures, Unavailable("broker_unavailable")),
                        error="broker_unavailable",
                    )
                )
            return False
        return True

    def expire_abandoned(self) -> None:
        with self.db.connect() as conn:
            exhausted = (
                conn.execute(
                    select(jobs.c.id, jobs.c.connection, jobs.c.generation)
                    .where(
                        jobs.c.state.in_(PENDING),
                        jobs.c.attempts >= MAX_ATTEMPTS,
                        jobs.c.leased_until <= time.time(),
                    )
                    .limit(20)
                )
                .mappings()
                .all()
            )
        for job in exhausted:
            jid, cid, generation = job["id"], job["connection"], job["generation"]
            with self.db.begin() as conn:
                try:
                    work_scope(conn, cid, generation)
                    running(conn, cid, generation)
                except Unavailable:
                    continue
                changed = conn.execute(
                    update(jobs)
                    .where(
                        jobs.c.id == jid,
                        jobs.c.state.in_(PENDING),
                        jobs.c.leased_until <= time.time(),
                    )
                    .values(state="failed", error="attempts_exhausted", lease=None)
                ).rowcount
                if changed:
                    event(conn, cid, "processing", "failed", reason="attempts_exhausted")
