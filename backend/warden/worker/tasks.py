"""Background tasks.

Production: Celery workers fed by Redis (docker compose).
Development (WARDEN_EAGER=1, default): same functions run in a background
thread of the API process, so no Redis is needed on a laptop.
"""
from __future__ import annotations

import logging
import threading

from celery import Celery

from warden.config import settings
from warden.db import session_scope

log = logging.getLogger("warden.tasks")

celery_app = Celery("warden", broker=settings.redis_url, backend=None)
celery_app.conf.update(task_acks_late=True, worker_prefetch_multiplier=1, task_track_started=True)


def _extract_scope(version_id: int) -> None:
    from warden.scope.service import run_extraction
    with session_scope() as s:
        run_extraction(s, version_id)


def _run_scan(run_id: int) -> None:
    from warden.core.runner import run_scan
    with session_scope() as s:
        run_scan(s, run_id)


def _classify_endpoints(engagement_id: int) -> None:
    from warden.appmodel.service import classify_with_ai
    with session_scope() as s:
        classify_with_ai(s, engagement_id)


@celery_app.task(name="warden.classify_endpoints")
def classify_endpoints_task(engagement_id: int) -> None:
    _classify_endpoints(engagement_id)


@celery_app.task(name="warden.extract_scope")
def extract_scope_task(version_id: int) -> None:
    _extract_scope(version_id)


@celery_app.task(name="warden.run_scan")
def run_scan_task(run_id: int) -> None:
    _run_scan(run_id)


def dispatch(name: str, arg: int) -> None:
    fn, task = {"extract_scope": (_extract_scope, extract_scope_task),
                "run_scan": (_run_scan, run_scan_task),
                "classify_endpoints": (_classify_endpoints, classify_endpoints_task)}[name]
    if settings.eager_tasks:
        def target():
            try:
                fn(arg)
            except Exception:
                log.exception("task %s(%s) failed", name, arg)
        threading.Thread(target=target, daemon=True, name=f"{name}-{arg}").start()
    else:
        task.delay(arg)
