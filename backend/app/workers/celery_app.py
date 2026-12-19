"""Celery configuration for the Linux-container worker."""

import os

from celery import Celery

celery_app = Celery(
    "email_threat_platform",
    broker=os.environ["CELERY_BROKER_URL"],
    backend=os.environ["CELERY_RESULT_BACKEND"],
    include=["app.workers.tasks"],
)
celery_app.conf.update(
    accept_content=["json"],
    task_serializer="json",
    result_serializer="json",
    task_time_limit=20,
    task_soft_time_limit=15,
    task_default_retry_delay=2,
    task_max_retries=3,
    task_publish_retry=True,
    task_publish_retry_policy={
        "max_retries": 3,
        "interval_start": 0.2,
        "interval_step": 0.2,
        "interval_max": 1.0,
    },
    worker_prefetch_multiplier=1,
    result_expires=300,
    broker_connection_timeout=3,
    broker_connection_retry_on_startup=True,
)
