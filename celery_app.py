"""Celery application used to execute scheduled collector scans."""

import os

from celery import Celery


celery_app = Celery(
    "horus_collector",
    broker=os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0"),
    backend=os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1"),
    include=["tasks"],
)

celery_app.conf.update(
    accept_content=["json"],
    enable_utc=True,
    result_expires=86400,
    result_serializer="json",
    task_serializer="json",
    timezone="UTC",
)
