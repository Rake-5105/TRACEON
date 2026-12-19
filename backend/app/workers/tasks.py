"""Harmless diagnostic task for verifying real broker/worker execution."""

import logging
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
