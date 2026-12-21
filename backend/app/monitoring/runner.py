"""Separate monitor process and lazy per-process Linux worker runtime."""

import logging
import os
import signal
from functools import lru_cache
from pathlib import Path
from threading import Event, Thread
from time import monotonic

from app.connectors.analysis import local_analyser
from app.connectors.private import read_private
from app.connectors.runtime import quiet_provider_logs
from app.connectors.store import Mailboxes
from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.db.connections import create_database_engine
from app.monitoring.service import Monitoring

TASK = "app.workers.monitor_message"
logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def worker_service() -> Mailboxes:
    settings = get_settings()
    if settings.app_env != "development" or not settings.mailbox_private_dir:
        raise RuntimeError("monitor_private_settings_required")
    quiet_provider_logs()
    project = Path(__file__).resolve().parents[3]
    config, vault, adapters = read_private(Path(settings.mailbox_private_dir), project)
    analyse = local_analyser(project) if config.research_enabled else None
    if research_python := os.environ.get("PHASE07_RESEARCH_PYTHON"):
        from app.monitoring.research_runtime import research_analyser

        analyse = (
            research_analyser(project, Path(research_python)) if config.research_enabled else None
        )
    return Mailboxes(create_database_engine(settings), config, vault, adapters, analyse)


def main() -> None:
    from app.workers.celery_app import celery_app

    configure_logging(get_settings().log_level)
    polling = int(os.environ.get("MONITOR_POLL_SECONDS", "15"))
    if not 5 <= polling <= 300:
        raise SystemExit("MONITOR_POLL_SECONDS must be between 5 and 300.")
    try:
        service = worker_service()
    except (OSError, ValueError, RuntimeError):
        raise SystemExit("Protected monitoring settings unavailable.") from None
    from app.intelligence.refresh import TASK as intelligence_task
    from app.intelligence.refresh import dispatch as dispatch_intelligence
    from app.monitoring.idle import watch_imap
    from app.monitoring.notifications import watch_notifications

    monitor = Monitoring(service, polling)
    stop = Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_args: stop.set())

    def publish(jid: str, lease: str) -> None:
        celery_app.send_task(
            TASK,
            args=(jid, lease),
            queue="mailbox-monitor",
            retry=False,
            ignore_result=True,
        )

    def relay() -> None:
        next_intelligence = 0.0
        while not stop.is_set():
            try:
                monitor.expire_abandoned()
                for _ in range(4):
                    if stop.is_set() or not monitor.dispatch(publish):
                        break
            except Exception:
                logger.warning("monitor_dispatch_retry")
            if monotonic() >= next_intelligence and not stop.is_set():
                next_intelligence = monotonic() + 10
                try:
                    dispatch_intelligence(service, lambda token: celery_app.send_task(
                        intelligence_task, args=(token,), queue="mailbox-monitor",
                        retry=False, expires=90, ignore_result=True,
                    ))
                except Exception:
                    logger.warning("intelligence_dispatch_retry")
            stop.wait(1)

    thread = Thread(target=relay, name="mailbox-outbox", daemon=True)
    thread.start()
    idle = Thread(target=watch_imap, args=(monitor, stop), name="mailbox-imap-idle", daemon=True)
    idle.start()
    hints = Thread(
        target=watch_notifications,
        args=(monitor, stop, Path(get_settings().mailbox_private_dir)),
        name="mailbox-provider-hints",
        daemon=True,
    )
    hints.start()

    def reconcile() -> None:
        while not stop.is_set():
            try:
                monitor.sync()
            except Exception:
                logger.warning("monitor_sync_retry")
            stop.wait(1)

    lanes = [Thread(target=reconcile, name=f"mailbox-sync-{i}", daemon=True) for i in range(2)]
    for lane in lanes:
        lane.start()
    logger.info("mailbox_monitor_started")
    try:
        stop.wait()
    finally:
        stop.set()
        thread.join(timeout=10)
        idle.join(timeout=10)
        hints.join(timeout=10)
        for lane in lanes:
            lane.join(timeout=20)
        service.db.dispose()
        logger.info("mailbox_monitor_stopped")


if __name__ == "__main__":
    main()
