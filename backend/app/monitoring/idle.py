"""IMAP IDLE acts only as a wake-up signal for committed UID reconciliation."""

import logging
import select as socket_select
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from ssl import SSLSocket
from threading import Event
from typing import cast

from sqlalchemy import select, text, update
from sqlalchemy.engine import Connection, RowMapping

from app.connectors.contract import Unavailable
from app.connectors.imap import Imap, ReadOnlyTLS
from app.connectors.schema import connections
from app.monitoring.notifications import record_hint
from app.monitoring.schema import monitors
from app.monitoring.service import Monitoring, monitor_row, work_scope

logger = logging.getLogger(__name__)
IDLE_SECONDS = 25 * 60


def idle_wait(
    client: ReadOnlyTLS,
    stopped: Callable[[], bool],
    hint: Callable[[], None],
    seconds: int = IDLE_SECONDS,
) -> bool:
    """Use the RFC IDLE exchange on Python 3.12's existing bounded TLS connection."""
    if "IDLE" not in client.capabilities:
        return False
    deadline = time.monotonic() + seconds
    client.deadline = deadline + 10
    sock = cast(SSLSocket, client.sock)
    tag = client._new_tag()
    client.send(tag + b" IDLE\r\n")
    if client._get_response() is not None:
        raise Unavailable("imap_idle_unavailable", 503)
    try:
        while time.monotonic() < deadline and not stopped():
            if sock.pending() or socket_select.select([sock], [], [], 1)[0]:
                response = client._get_response()
                if not isinstance(response, bytes) or tag not in client.tagged_commands:
                    raise Unavailable("imap_idle_unavailable", 503)
                if response.startswith(b"* ") and response.rstrip().endswith(
                    (b" EXISTS", b" EXPUNGE", b" RECENT")
                ):
                    hint()
    finally:
        client.send(b"DONE\r\n")
        status, _ = client._command_complete("IDLE", tag)
        if status != "OK":
            raise Unavailable("imap_idle_unavailable", 503)
    return True


def watch_imap(monitor: Monitoring, stop: Event) -> None:
    svc = monitor.svc
    running: dict[str, Future[bool]] = {}
    retry: dict[str, float] = {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        while not stop.is_set():
            try:
                for cid in list(running):
                    future = running[cid]
                    if future.done():
                        retry[cid] = time.monotonic() + (1 if future.result() else monitor.polling)
                        del running[cid]
                if len(running) < 2:
                    with svc.db.connect() as conn:
                        rows = (
                            conn.execute(
                                select(
                                    monitors.c.connection,
                                    monitors.c.generation,
                                    connections.c.owner,
                                )
                                .join(connections, connections.c.id == monitors.c.connection)
                                .where(
                                    monitors.c.enabled,
                                    monitors.c.baseline.is_not(None),
                                    connections.c.provider == "imap",
                                    connections.c.status == "connected",
                                    connections.c.generation == monitors.c.generation,
                                )
                                .order_by(monitors.c.connection)
                            )
                            .mappings()
                            .all()
                        )
                    for row in rows:
                        cid = row["connection"]
                        if cid not in running and retry.get(cid, 0) <= time.monotonic():
                            running[cid] = pool.submit(
                                observe_single,
                                monitor,
                                stop,
                                cid,
                                row["generation"],
                                row["owner"],
                            )
                        if len(running) == 2:
                            break
            except Exception:
                logger.warning("monitor_imap_schedule_retry")
            stop.wait(2)


def observe_single(monitor: Monitoring, stop: Event, cid: str, generation: int, owner: str) -> bool:
    svc = monitor.svc
    key = 2**61 + int(cid[:15], 16)
    try:
        with svc.db.connect() as lease:
            if not lease.execute(
                text("SELECT pg_try_advisory_lock(:key)"),
                {"key": key},
            ).scalar_one():
                return False
            lease.commit()
            try:
                return _observe(monitor, stop, cid, generation, owner)
            finally:
                lease.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": key})
                lease.commit()
                with svc.db.begin() as conn:
                    conn.execute(
                        update(monitors)
                        .where(
                            monitors.c.connection == cid,
                            monitors.c.generation == generation,
                            monitors.c.transport == "imap_idle",
                        )
                        .values(transport="imap_poll")
                    )
    except Exception:
        logger.warning("monitor_imap_idle_retry")
        return False


def _observe(
    monitor: Monitoring,
    stop: Event,
    cid: str,
    generation: int,
    owner: str,
) -> bool:
    svc = monitor.svc

    def guard(conn: Connection, mailbox: RowMapping) -> None:
        svc.check(mailbox, generation)
        row = monitor_row(conn, cid)
        if not row or not row["enabled"] or row["generation"] != generation:
            raise Unavailable("monitor_inactive", 409)

    def stopped() -> bool:
        if stop.is_set():
            return True
        with svc.db.connect() as conn:
            state = monitor_row(conn, cid)
            return not state or not state["enabled"] or state["generation"] != generation

    def mark(hinted: bool) -> None:
        with svc.db.begin() as conn:
            work_scope(conn, cid, generation)
            state = monitor_row(conn, cid, lock=True)
            if state and state["enabled"] and state["generation"] == generation:
                values = {"transport": "imap_idle"}
                if hinted and state["state"] not in {"throttled", "reconnecting"}:
                    record_hint(
                        svc,
                        conn,
                        cid,
                        generation,
                        f"idle:{time.time_ns()}",
                        {"change": "uid_scan_requested"},
                    )
                conn.execute(update(monitors).where(monitors.c.connection == cid).values(**values))

    adapter, secret, _ = svc.credentials(owner, cid, guard)
    if not isinstance(adapter, Imap) or stopped():
        return False
    with adapter.open(secret["profile"], 256 * 1024) as (client, _, _):
        client = cast(ReadOnlyTLS, client)
        if "IDLE" not in client.capabilities:
            return False
        mark(False)
        return idle_wait(client, stopped, lambda: mark(True))
