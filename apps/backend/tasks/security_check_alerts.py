# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_alerts``: daily Celery beat, default queue.

Reads what is due (:mod:`services.security_check_alerts`) and enqueues one
in-app notification per admin. Nothing here writes to the database.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import structlog

from core.db import build_engine, build_session_factory
from services.security_check_alerts import KIND, Alert, due_alerts
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_check_alerts")

TASK_NAME = "trustedoss.security_check_alerts"


async def _collect() -> list[Alert]:
    # The upload authorization these checks reuse is async. The engine lives
    # and dies with this event loop.
    engine = build_engine()
    try:
        async with build_session_factory(engine)() as session:
            return await due_alerts(session, datetime.now(tz=UTC))
    finally:
        await engine.dispose()


def _enqueue(alerts: list[Alert]) -> int:
    from tasks.notify import send_notification_task

    enqueued = 0
    for alert in alerts:
        try:
            send_notification_task.delay(
                KIND,
                {"project_id": str(alert.project_id)},
                [],  # channels: in-app only
                [],
                user_id=str(alert.user_id),
                in_app_title=alert.title,
                in_app_body=alert.body,
                in_app_link=f"/projects/{alert.project_id}?tab=devsecops",
                in_app_target_table=alert.target_table,
                in_app_target_id=str(alert.target_id),
                in_app_message_key=alert.message_key,
                in_app_params=alert.params,
            )
            enqueued += 1
        except Exception as exc:  # noqa: BLE001 - the next daily run asks again
            log.warning("security_check.alerts.dispatch_failed", error_type=type(exc).__name__)
    return enqueued


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def security_check_alerts_task() -> dict[str, Any]:
    alerts = asyncio.run(_collect())
    summary = {"due": len(alerts), "enqueued": _enqueue(alerts)}
    log.info("security_check.alerts.done", **summary)
    return summary


__all__ = ["TASK_NAME", "security_check_alerts_task"]
