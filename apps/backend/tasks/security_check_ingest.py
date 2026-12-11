# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_ingest``: normalize one uploaded SARIF run.

Runs on the queue ``trustedoss.security_check`` (decision D1-20), so a large
document neither waits behind hour-long scans nor holds up the short tasks of
the default queue. Time limits are set in ``tasks.celery_app``.

This module decides what a failure means; the work is in
:mod:`services.security_check_ingest_service`.

* The document is at fault (the normalizer or the cleaned copy refused it,
  for example over a limit, or the soft time limit passed): the run fails at
  once. Resending the same bytes is answered with the failed run.
* The original is missing or damaged: the run fails at once, as a server-side
  cause, so the same upload may be sent again.
* Anything else (storage, database, a defect here, including one the
  normalizer or the cleaned copy reports as ``internal_error``): the run stays
  ``processing`` and the reclaim task sends it again. On the last permitted
  attempt it fails with the matching server-side code. Resending such a run
  queues it again with a fresh set of attempts, at the price of an upload.
* The worker disappears (out of memory, hard time limit, kill): nothing here
  runs. Redelivery or the reclaim task brings the run back, and the attempt
  cap ends it as ``attempts_exhausted``.

``ignore_result``: nothing reads the return value, and publishing then does not
touch the result backend, so an upload request waits on the broker alone.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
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


@dataclass(frozen=True)
class _Failure:
    """What to record. Plain values: no exception object leaves the handler."""

    code: str
    message: str | None = None
    normalizer_error: str | None = None


@dataclass(frozen=True)
class _Retryable:
    """A fault of the server: worth another attempt while any is left."""

    code: str
    error_type: str
    sqlstate: str | None


def _process(run_id: uuid.UUID) -> str | _Failure | _Retryable:
    """The processing transaction, its outcome as a value.

    Every ``except`` only describes what happened. Acting on it here would
    chain the caught error, whose message can quote the document, onto any
    error the action raised.
    """
    try:
        return ingest.process_claimed_run(run_id)
    except SoftTimeLimitExceeded:
        return _Failure("processing_time_limit")
    except SarifError as exc:
        if exc.code == "internal_error":
            # The normalizer or the cleaned copy met something it did not
            # expect: a defect of ours until shown otherwise, so it gets the
            # server's treatment.
            return _Retryable("internal_error", "SarifError", None)
        # ``exc.message`` is written to be stored and shown (it quotes nothing
        # from the document except tool names).
        return _Failure("document_invalid", exc.message, exc.code)
    except ingest.OriginalMissing:
        return _Failure("original_missing")
    except ingest.OriginalCorrupt:
        return _Failure("original_corrupt")
    except Exception as exc:  # noqa: BLE001 - classified by kind
        return _Retryable(_server_failure_code(exc), type(exc).__name__, _sqlstate(exc))


def _attempt(run_id: uuid.UUID) -> dict[str, Any]:
    claim = ingest.claim_run(run_id)
    if claim.outcome != "claimed":
        log.info("security_check.ingest.not_claimed", run_id=str(run_id), outcome=claim.outcome)
        return {"run_id": str(run_id), "status": claim.outcome}

    outcome = _process(run_id)
    if isinstance(outcome, str):
        return {"run_id": str(run_id), "status": outcome}
    if isinstance(outcome, _Retryable):
        log.error(
            "security_check.ingest.attempt_failed",
            run_id=str(run_id),
            attempt=claim.attempt,
            error_type=outcome.error_type,
            sqlstate=outcome.sqlstate,
        )
        if claim.attempt < security_check_ingest_max_attempts():
            # Raised so the task history shows a failed attempt.
            raise ingest.AttemptFailed(
                f"security check ingest attempt failed: {outcome.error_type}"
            )
        outcome = _Failure(outcome.code)
    if not ingest.fail_run(
        run_id,
        outcome.code,
        message=outcome.message,
        normalizer_error=outcome.normalizer_error,
    ):
        # Already finished: for example the soft limit passed while the
        # original of a completed run was being removed.
        return {"run_id": str(run_id), "status": "already_terminal"}
    return {"run_id": str(run_id), "status": "failed", "failure_code": outcome.code}


def run_ingest(run_id: uuid.UUID) -> dict[str, Any]:
    """The task body, callable without a broker.

    The only exception that leaves it is ``AttemptFailed`` (of the ingest
    service), carrying an exception type and nothing else. Celery logs and stores what a
    task raises, and a database error's message holds the statement's
    parameters, which are document content.
    """
    try:
        return _attempt(run_id)
    except ingest.AttemptFailed:
        raise
    except Exception as exc:  # noqa: BLE001 - reduced to its type
        error_type = type(exc).__name__
        sqlstate = _sqlstate(exc)
    # Outside the handler, so the new exception has no context to print.
    log.error(
        "security_check.ingest.task_error",
        run_id=str(run_id),
        error_type=error_type,
        sqlstate=sqlstate,
    )
    raise ingest.AttemptFailed(f"security check ingest failed: {error_type}")


@celery_app.task(name=TASK_NAME, ignore_result=True)  # type: ignore[misc]
def security_check_ingest_task(run_id: str) -> dict[str, Any]:
    structlog.contextvars.bind_contextvars(security_check_run_id=run_id)
    try:
        return run_ingest(uuid.UUID(run_id))
    finally:
        structlog.contextvars.unbind_contextvars("security_check_run_id")


__all__ = ["TASK_NAME", "run_ingest", "security_check_ingest_task"]
