# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_retention`` (Celery beat, security check queue).

On that queue because it removes the cleaned copies, and only the security
check worker mounts them. The same worker processes uploads one at a time, so a
pass stops after :data:`BUDGET_SECONDS` and the next one carries on.
"""

from __future__ import annotations

from typing import Any

import structlog
from celery.exceptions import SoftTimeLimitExceeded

from services.security_check_retention import run_retention
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_check_retention")

TASK_NAME = "trustedoss.security_check_retention"
BUDGET_SECONDS = 300.0


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def security_check_retention_task() -> dict[str, Any]:
    summary = run_retention(budget_seconds=BUDGET_SECONDS, reraise=(SoftTimeLimitExceeded,))
    log.info("security_check.retention.done", **summary.as_dict())
    if summary.failed_checks:
        raise RuntimeError(f"security check retention failed for {summary.failed_checks} checks")
    return summary.as_dict()


__all__ = ["BUDGET_SECONDS", "TASK_NAME", "security_check_retention_task"]
