# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""``trustedoss.security_check_ingest``: normalize one uploaded SARIF run.

Runs on the queue ``trustedoss.security_check`` (decision D1-20), so a large
document neither waits behind hour-long scans nor holds up the short tasks of
the default queue. Time limits are set in ``tasks.celery_app``.

This module decides what a failure means; the work is in
:mod:`services.security_check_ingest_service`.

* The document is at fault (the normalizer refused it, or the soft time limit
  passed): the run fails at once. Resending the same bytes is answered with
  the failed run.
* The original is missing or damaged: the run fails at once, as a server-side
  cause, so the same upload may be sent again.
* Anything else (storage, database, a defect here): the run stays
  ``processing`` and the reclaim task sends it again. On the last permitted
  attempt it fails with the matching server-side code.
* The worker disappears (out of memory, hard time limit, kill): nothing here
  runs. Redelivery or the reclaim task brings the run back, and the attempt
  cap ends it as ``attempts_exhausted``.

``ignore_result``: nothing reads the return value, and publishing then does not
touch the result backend, so an upload request waits on the broker alone.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy.exc import SQLAlchemyError

from core.config import security_check_ingest_max_attempts
from integrations.sarif import SarifError
from services import security_check_ingest_service as ingest
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_check_ingest")

TASK_NAME = "trustedoss.security_check_ingest"


def _server_failure_code(exc: BaseException) -> str:
    if isinstance(exc, SQLAlchemyError):
        return "database_error"
    if isinstance(exc, OSError):
        return "storage_error"
    return "internal_error"


def _sqlstate(exc: BaseException) -> str | None:
    code = getattr(getattr(exc, "orig", None), "pgcode", None)
    return str(code) if code else None


def run_ingest(run_id: uuid.UUID) -> dict[str, Any]:
    """The task body, callable without a broker."""
    claim = ingest.claim_run(run_id)
    if claim.outcome != "claimed":
        log.info("security_check.ingest.not_claimed", run_id=str(run_id), outcome=claim.outcome)
        return {"run_id": str(run_id), "status": claim.outcome}

    def failed(code: str, **details: Any) -> dict[str, Any]:
        if not ingest.fail_run(run_id, code, **details):
            # Already finished: for example the soft limit passed while the
            # original of a completed run was being removed.
            return {"run_id": str(run_id), "status": "already_terminal"}
        return {"run_id": str(run_id), "status": "failed", "failure_code": code}

    try:
        status = ingest.process_claimed_run(run_id)
    except SoftTimeLimitExceeded:
        return failed("processing_time_limit")
    except SarifError as exc:
        # ``exc.message`` is written to be stored and shown (it quotes nothing
        # from the document except tool names).
        return failed("document_invalid", message=exc.message, normalizer_error=exc.code)
    except ingest.OriginalMissing:
        return failed("original_missing")
    except ingest.OriginalCorrupt:
        return failed("original_corrupt")
    except Exception as exc:  # noqa: BLE001 - classified below
        error_type = type(exc).__name__
        log.error(
            "security_check.ingest.attempt_failed",
            run_id=str(run_id),
            attempt=claim.attempt,
            error_type=error_type,
            sqlstate=_sqlstate(exc),
        )
        if claim.attempt >= security_check_ingest_max_attempts():
            return failed(_server_failure_code(exc))
        # Raised so the task history shows a failed attempt. The cause is cut
        # off: its message can quote the document.
        raise ingest.AttemptFailed(f"security check ingest attempt failed: {error_type}") from None
    return {"run_id": str(run_id), "status": status}


@celery_app.task(name=TASK_NAME, ignore_result=True)  # type: ignore[misc]
def security_check_ingest_task(run_id: str) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(security_check_run_id=run_id)
    try:
        return run_ingest(uuid.UUID(run_id))
    finally:
        structlog.contextvars.unbind_contextvars("security_check_run_id")


__all__ = ["TASK_NAME", "run_ingest", "security_check_ingest_task"]
