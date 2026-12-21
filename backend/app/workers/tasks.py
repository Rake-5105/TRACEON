"""Harmless diagnostic task for verifying real broker/worker execution."""

import logging
import re
import socket
from typing import Any

from celery import Task

from app.core.logging_config import correlation_id_var
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, name="app.workers.diagnostic_echo")
def diagnostic_echo(self: Task, message: str) -> dict[str, Any]:
    """Echo a short harmless string from the actual Celery worker."""

    if not isinstance(message, str) or not 1 <= len(message) <= 200:
        raise ValueError("message must be a string of 1 to 200 characters")
    task_id = str(self.request.id or "")
    token = correlation_id_var.set(task_id or "-")
    try:
        logger.info("diagnostic_task_completed")
        return {
            "task_id": task_id,
            "status": "completed",
            "message": message,
            "worker": socket.gethostname(),
        }
    finally:
        correlation_id_var.reset(token)


@celery_app.task(
    name="app.workers.intelligence_tick", ignore_result=True, acks_late=True,
    reject_on_worker_lost=True, soft_time_limit=110, time_limit=125,
)
def intelligence_tick(token: str) -> None:
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
        return
    try:
        from app.core.config import get_settings
        from app.intelligence.refresh import run
        from app.monitoring.runner import worker_service

        run(worker_service(), get_settings(), token)
    except Exception:
        logger.warning("intelligence_delivery_interrupted")


@celery_app.task(
    bind=True, name="app.workers.monitor_message", ignore_result=True,
    acks_late=True, reject_on_worker_lost=True, soft_time_limit=55, time_limit=65,
)
def monitor_message(self: Task, jid: str, lease: str) -> None:
    if not all(isinstance(x, str) and re.fullmatch(r"[0-9a-f]{32}", x) for x in (jid, lease)):
        return
    token = correlation_id_var.set(str(self.request.id or "-"))
    try:
        from app.connectors.contract import Unavailable
        from app.monitoring.processing import Processor
        from app.monitoring.runner import worker_service

        try:
            Processor(worker_service()).process(jid, lease)
        except Unavailable:
            logger.info("monitor_delivery_no_longer_authorized")
    except Exception:
        # A retained lease and attempts counter recover work; avoid exception details.
        logger.warning("monitor_delivery_interrupted")
    finally:
        correlation_id_var.reset(token)
