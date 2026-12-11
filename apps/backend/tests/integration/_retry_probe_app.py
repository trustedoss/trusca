# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Celery app module loaded by the worker subprocess in
``test_worker_retry_context.py``. Not a test module.

The real application, with each retrying task's body replaced by one that
fails in the way that task retries on. The decorators, the autoretry wrapper,
the base task class and the worker's tracer are all the real ones. Everything
observed is written to the Redis list named by ``RETRY_PROBE_KEY``.
"""

from __future__ import annotations

import json
import os
from contextlib import nullcontext
from typing import Any

import redis
from celery.signals import after_task_publish, task_failure, worker_ready

from integrations.ticket_webhook import TicketWebhookDeliveryError
from notifications import NotificationDeliveryError
from tasks import audit_export, backup, notify, ticket_webhook, webhook_capacity_retry
from tasks.celery_app import celery_app

PROBE_TASK = "tests.retry_probe"


def _record(event: str, **fields: Any) -> None:
    client = redis.Redis.from_url(os.environ["REDIS_URL"])
    try:
        client.rpush(os.environ["RETRY_PROBE_KEY"], json.dumps({"event": event, **fields}))
    finally:
        client.close()


def _seen(task: Any) -> None:
    request = task.request
    _record(
        "run",
        task=task.name,
        id=request.id,
        retries=request.retries,
        called_directly=request.called_directly,
    )


# autoretry_for=(Exception,) on purpose: it would also catch the Docker API
# refusal if that were ever raised inside the autoretry wrapper.
@celery_app.task(  # type: ignore[misc]
    name=PROBE_TASK,
    bind=True,
    autoretry_for=(Exception,),
    max_retries=2,
    retry_kwargs={"countdown": 0},
)
def retry_probe_task(self: Any) -> None:
    _seen(self)
    raise ValueError("always fails")


def _failing_body(task: Any, error: type[Exception]) -> Any:
    def _body(*_args: Any, **_kwargs: Any) -> None:
        _seen(task)
        raise error("probe failure")

    return _body


notify._run_notification = _failing_body(  # type: ignore[assignment]
    notify.send_notification_task, NotificationDeliveryError
)
backup._run_backup = _failing_body(backup.run_backup_task, backup.BackupTaskError)  # type: ignore[assignment]
ticket_webhook._run = _failing_body(  # type: ignore[assignment]
    ticket_webhook.post_ticket_event_task, TicketWebhookDeliveryError
)
audit_export._run = _failing_body(  # type: ignore[assignment]
    audit_export.export_audit_log_task, audit_export.AuditExportDeliveryError
)


def _still_blocked(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
    _seen(webhook_capacity_retry.webhook_capacity_retry_task)
    return {"outcome": "still_blocked", "reason": "probe"}


webhook_capacity_retry._process_capacity_retry = _still_blocked  # type: ignore[assignment]
webhook_capacity_retry.sync_session_scope = nullcontext  # type: ignore[attr-defined,assignment]


@after_task_publish.connect  # type: ignore[misc]
def _on_publish(headers: dict[str, Any] | None = None, **_: Any) -> None:
    # Fires in whichever process published; here that is the worker, retrying.
    headers = headers or {}
    _record(
        "published",
        task=headers.get("task"),
        id=headers.get("id"),
        retries=headers.get("retries"),
    )


@task_failure.connect  # type: ignore[misc]
def _on_failure(sender: Any = None, task_id: str | None = None, **kwargs: Any) -> None:
    _record(
        "failed",
        task=getattr(sender, "name", None),
        id=task_id,
        error=type(kwargs.get("exception")).__name__,
    )


@worker_ready.connect  # type: ignore[misc]
def _on_ready(**_: Any) -> None:
    _record("ready")
