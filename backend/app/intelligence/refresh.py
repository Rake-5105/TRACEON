"""Recovery and provider-specific scheduling on the existing monitor queue."""

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field

from sqlalchemy import Connection, select, update

from app.connectors.store import Mailboxes
from app.core.config import Settings
from app.intelligence.providers import FEEDS, FeedError, Finding
from app.intelligence.schema import schedule
from app.intelligence.store import SHARED, ingest, reconcile

TASK = "app.workers.intelligence_tick"
MAINTENANCE = "reassessment"
LEASE = 150
LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class Source:
    key: str = field(repr=False)
    interval: int
    ttl: int


def sources(settings: Settings) -> dict[str, Source]:
    configured = {}
    if settings.ti_urlhaus_enabled:
        configured["urlhaus"] = Source(
            settings.ti_urlhaus_key.get_secret_value(),
            settings.ti_urlhaus_interval,
            settings.ti_cache_seconds,
        )
    if settings.ti_abuseipdb_enabled:
        configured["abuseipdb"] = Source(
            settings.ti_abuseipdb_key.get_secret_value(),
            settings.ti_abuseipdb_interval,
            settings.ti_cache_seconds,
        )
    return configured


def claim(conn: Connection, source: str, now: float, *, cooldown: int = 0) -> str | None:
    stmt = Mailboxes.insert_unique(conn, schedule).values(source=source, due=now)
    conn.execute(stmt.on_conflict_do_nothing(index_elements=["source"]))
    token = uuid.uuid4().hex
    return conn.execute(
        update(schedule)
        .where(
            schedule.c.source == source,
            schedule.c.due <= now,
            schedule.c.lease_until <= now,
        )
        .values(lease=token, lease_until=now + LEASE, status="queued", due=now + cooldown)
        .returning(schedule.c.lease)
    ).scalar_one_or_none()


def dispatch(svc: Mailboxes, publish: Callable[[str], None]) -> None:
    now = time.time()
    with svc.db.begin() as conn:
        token = claim(conn, MAINTENANCE, now)
    if token is None:
        return
    try:
        publish(token)
    except Exception:
        with svc.db.begin() as conn:
            conn.execute(
                update(schedule)
                .where(
                    schedule.c.source == MAINTENANCE,
                    schedule.c.lease == token,
                    schedule.c.status == "queued",
                )
                .values(lease=None, lease_until=0, due=now + 15, status="publish_failed")
            )
        LOGGER.warning("intelligence_publish_failed")


def begin(svc: Mailboxes, source: str, token: str, now: float) -> bool:
    with svc.db.begin() as conn:
        return (
            conn.execute(
                update(schedule)
                .where(
                    schedule.c.source == source,
                    schedule.c.lease == token,
                    schedule.c.lease_until > now,
                    schedule.c.status == "queued",
                )
                .values(status="running", lease_until=now + LEASE)
            ).rowcount
            == 1
        )


def refresh(svc: Mailboxes, name: str, config: Source) -> None:
    now = time.time()
    feed = FEEDS[name]
    with svc.db.begin() as conn:
        token = claim(conn, name, now, cooldown=feed.minimum_interval)
    if token is None or not begin(svc, name, token, now):
        return
    found: list[Finding] = []
    error = None
    try:
        found = feed.fetch(config.key, now)
    except FeedError as exc:
        error = exc
    with svc.db.begin() as conn:
        checked_at = time.time()
        active = (
            conn.execute(
                select(schedule)
                .where(
                    schedule.c.source == name,
                    schedule.c.lease == token,
                    schedule.c.lease_until > checked_at,
                )
                .with_for_update()
            )
            .mappings()
            .first()
        )
        if active is None:
            return
        if error is None:
            ingest(conn, svc, SHARED, name, found, checked_at, config.ttl)
            values = dict(
                status="ready",
                failures=0,
                last_success=checked_at,
                count=len(found),
                due=checked_at + config.interval,
            )
        else:
            failures = min(active["failures"] + 1, 16)
            delay = max(feed.minimum_interval, min(86400, 300 * 2**failures), error.retry)
            values = dict(status=error.code, failures=failures, due=checked_at + delay)
        conn.execute(
            update(schedule)
            .where(schedule.c.source == name)
            .values(
                lease=None,
                lease_until=0,
                **values,
            )
        )


def run(svc: Mailboxes, settings: Settings, token: str) -> None:
    if not begin(svc, MAINTENANCE, token, time.time()):
        return
    status = "ready"
    try:
        for _ in range(4):
            if not reconcile(svc, time.time()):
                break
        try:
            from app.insights.store import refresh as refresh_insight

            for _ in range(2):
                if not refresh_insight(svc, time.time()):
                    break
        except Exception:
            LOGGER.warning("insight_dispatch_unavailable")
        for name, config in sources(settings).items():
            try:
                refresh(svc, name, config)
            except Exception:
                status = "retrying"
                LOGGER.warning("intelligence_refresh_interrupted")
    except Exception:
        status = "retrying"
        LOGGER.warning("intelligence_reassessment_interrupted")
    with svc.db.begin() as conn:
        failures = schedule.c.failures + 1 if status == "retrying" else 0
        conn.execute(
            update(schedule)
            .where(
                schedule.c.source == MAINTENANCE,
                schedule.c.lease == token,
            )
            .values(
                status=status,
                lease=None,
                lease_until=0,
                failures=failures,
                due=time.time() + (30 if status == "retrying" else 10),
            )
        )
