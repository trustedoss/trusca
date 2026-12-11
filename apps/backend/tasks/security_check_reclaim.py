# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_reclaim`` (Celery beat, security check queue).

Two jobs (plan, processing flow 5).

**Send lost runs again.** A run is a candidate when it has been ``queued``
since its row last changed for longer than
``SECURITY_CHECK_INGEST_STALE_MINUTES``, or ``processing`` since it was picked
up for twice the hard time limit. Age alone cannot tell a lost message from a
long backlog, so only a run whose ``ingest_task_id`` the broker does not hold
is sent again. When the broker cannot be read nothing is sent. This task never
fails a run: the processing task enforces the attempt cap.

**Remove files nobody needs.** In ``incoming/`` (originals that
may hold secrets): files without a run row, once old enough that no upload can
still be writing them; originals of finished runs, left by a crash between the
commit and the delete; unfinished temporary files. Cleaned copies are removed,
after a day, when no completed run points at them. ``workspace_cleaner`` skips
directories that are not scan ids, so nothing else looks in here. The file
pass does not depend on the broker.

A file of an existing run is removed only while holding that run's row lock,
taken without waiting: whoever holds it may be writing the file.
"""

from __future__ import annotations

import os
import stat
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import ColumnElement, and_, func, or_, select

from core.config import (
    security_check_cleaned_orphan_min_age_seconds,
    security_check_ingest_hard_time_limit_seconds,
    security_check_ingest_stale_minutes,
    security_check_orphan_min_age_seconds,
)
from core.db import sync_session_scope
from models import SecurityCheckRun
from services import security_check_files as files
from services.security_check_ingest_service import PENDING_STATUSES, TERMINAL_STATUSES
from tasks import enqueue_security_check_ingest
from tasks._broker_inventory import broker_known_task_ids
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.security_check_reclaim")

TASK_NAME = "trustedoss.security_check_reclaim"

#: Runs sent again in one pass; the next pass takes the rest.
_MAX_RESENT_PER_PASS = 200
_LOOKUP_CHUNK = 500


# ---------------------------------------------------------------------------
# Lost messages
# ---------------------------------------------------------------------------


def _stale() -> ColumnElement[bool]:
    """Both ages are judged by the database's clock, which wrote the columns."""
    queued_for = timedelta(minutes=security_check_ingest_stale_minutes())
    processing_for = timedelta(seconds=2 * security_check_ingest_hard_time_limit_seconds())
    return and_(
        SecurityCheckRun.source == "sarif_upload",
        # Matches the partial index on pending runs.
        SecurityCheckRun.processing_status.in_(PENDING_STATUSES),
        or_(
            and_(
                SecurityCheckRun.processing_status == "queued",
                SecurityCheckRun.updated_at < func.now() - queued_for,
            ),
            and_(
                SecurityCheckRun.processing_status == "processing",
                SecurityCheckRun.processing_started_at < func.now() - processing_for,
            ),
        ),
    )


def _claim_for_resend(run_id: uuid.UUID, lost_task_id: str | None) -> str | None:
    """Give a still-stale run a new task id and commit. None if it moved on.

    The id is committed before the message is sent: if sending fails, the
    broker does not know the id and a later pass tries again.
    """
    with sync_session_scope() as session:
        run = session.execute(
            select(SecurityCheckRun)
            .where(SecurityCheckRun.id == run_id, _stale())
            .with_for_update(skip_locked=True)
        ).scalar_one_or_none()
        if run is None or run.ingest_task_id != lost_task_id:
            session.rollback()
            return None
        task_id = str(uuid.uuid4())
        run.ingest_task_id = task_id
        session.commit()
        return task_id


def resend_lost_runs() -> list[str]:
    """Ids of the runs sent again."""
    with sync_session_scope() as session:
        candidates = [
            (row.id, row.ingest_task_id)
            for row in session.execute(
                select(SecurityCheckRun.id, SecurityCheckRun.ingest_task_id)
                .where(_stale())
                .order_by(SecurityCheckRun.received_at)
            )
        ]
    if not candidates:
        return []
    # Read after the rows: a message published in between is then in it.
    known = broker_known_task_ids()
    if known is None:
        log.info("security_check.reclaim.skipped", reason="broker_unreadable")
        return []
    # Filtered before the cap: a long backlog of waiting runs must not keep a
    # lost one behind it out of reach.
    lost = [(run_id, task_id) for run_id, task_id in candidates if task_id not in known]
    resent: list[str] = []
    for run_id, lost_task_id in lost[:_MAX_RESENT_PER_PASS]:
        task_id = _claim_for_resend(run_id, lost_task_id)
        if task_id is None:
            continue
        if not enqueue_security_check_ingest(run_id, task_id):
            # The broker refuses; trying the others would only wait on it.
            break
        resent.append(str(run_id))
        log.warning(
            "security_check.reclaim.resent",
            run_id=str(run_id),
            lost_task_id=lost_task_id,
            task_id=task_id,
        )
    return resent


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Candidate:
    path: Path
    run_id: uuid.UUID
    temporary: bool
    age: float


def _candidates(directory: Path, now: float) -> Iterator[_Candidate]:
    """Regular files with a name we write. Anything else is left alone."""
    try:
        entries = list(os.scandir(directory))
    except FileNotFoundError:
        return
    for entry in entries:
        parsed = files.parse_file_name(entry.name)
        if parsed is None:
            continue
        try:
            status = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISREG(status.st_mode):
            continue
        yield _Candidate(Path(entry.path), parsed[0], parsed[1], now - status.st_mtime)


@dataclass(frozen=True)
class _RunState:
    project_id: uuid.UUID
    status: str
    document_path: str | None


def _states(run_ids: list[uuid.UUID]) -> dict[uuid.UUID, _RunState]:
    found: dict[uuid.UUID, _RunState] = {}
    with sync_session_scope() as session:
        for start in range(0, len(run_ids), _LOOKUP_CHUNK):
            rows = session.execute(
                select(
                    SecurityCheckRun.id,
                    SecurityCheckRun.project_id,
                    SecurityCheckRun.processing_status,
                    SecurityCheckRun.document_path,
                ).where(SecurityCheckRun.id.in_(run_ids[start : start + _LOOKUP_CHUNK]))
            )
            for row in rows:
                found[row.id] = _RunState(row.project_id, row.processing_status, row.document_path)
    return found


def _unlink(path: Path) -> bool:
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError as exc:
        log.error(
            "security_check.reclaim.not_removed",
            file=path.name,
            error_type=type(exc).__name__,
        )
        return False
    return True


def _remove_under_lock(candidate: _Candidate, still_unneeded: Any) -> bool:
    """Lock the run without waiting, judge it again, then unlink."""
    with sync_session_scope() as session:
        run = session.execute(
            select(SecurityCheckRun)
            .where(SecurityCheckRun.id == candidate.run_id)
            .with_for_update(skip_locked=True)
        ).scalar_one_or_none()
        removed = run is not None and still_unneeded(run) and _unlink(candidate.path)
        session.rollback()
        return removed


def sweep_incoming() -> int:
    """Files removed from ``incoming/``."""
    found = list(_candidates(files.incoming_directory(), time.time()))
    if not found:
        return 0
    minimum_age = security_check_orphan_min_age_seconds()
    states = _states(list({c.run_id for c in found}))
    removed = 0
    for candidate in found:
        state = states.get(candidate.run_id)
        if candidate.temporary:
            # Never the document itself. Old enough that its writer is gone.
            removed += candidate.age >= minimum_age and _unlink(candidate.path)
        elif state is None:
            # No visible row. A young file may belong to an upload whose row
            # is not committed yet.
            removed += candidate.age >= minimum_age and _unlink(candidate.path)
        elif state.status in TERMINAL_STATUSES:
            # At any age: the row lock excludes a resubmission writing it.
            removed += _remove_under_lock(
                candidate, lambda run: run.processing_status in TERMINAL_STATUSES
            )
    return removed


def sweep_cleaned_copies() -> int:
    """Cleaned copies removed because no run keeps them."""
    root = files.security_check_directory()
    try:
        directories = [
            Path(entry.path)
            for entry in os.scandir(root)
            if entry.is_dir(follow_symlinks=False) and _is_uuid(entry.name)
        ]
    except FileNotFoundError:
        return 0
    minimum_age = security_check_cleaned_orphan_min_age_seconds()
    temporary_age = security_check_orphan_min_age_seconds()
    removed = 0
    now = time.time()
    for directory in directories:
        project_id = uuid.UUID(directory.name)
        found = list(_candidates(directory, now))
        states = _states(list({c.run_id for c in found}))
        for candidate in found:
            if candidate.temporary:
                removed += candidate.age >= temporary_age and _unlink(candidate.path)
                continue
            if candidate.age < minimum_age:
                continue
            state = states.get(candidate.run_id)
            if state is None or state.project_id != project_id:
                removed += _unlink(candidate.path)
                continue
            relative = files.cleaned_document_relative_path(project_id, candidate.run_id)
            if _unneeded_copy(state.status, state.document_path, relative):
                removed += _remove_under_lock(
                    candidate,
                    lambda run, relative=relative: _unneeded_copy(
                        run.processing_status, run.document_path, relative
                    ),
                )
    return removed


def _unneeded_copy(status: str, document_path: str | None, relative: str) -> bool:
    if status in PENDING_STATUSES:
        return False
    return status != "completed" or document_path != relative


def _is_uuid(name: str) -> bool:
    try:
        return str(uuid.UUID(name)) == name
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Task
# ---------------------------------------------------------------------------


@celery_app.task(name=TASK_NAME)  # type: ignore[misc]
def security_check_reclaim_task() -> dict[str, Any]:
    """Each pass is independent: one failing must not stop the others."""
    summary: dict[str, Any] = {}
    errors: list[str] = []
    root = files.security_check_directory()
    if not root.is_dir():
        # Every sweep below would find nothing and report success.
        log.error("security_check.reclaim.storage_missing", path=str(root))
    passes = (
        ("resent", resend_lost_runs),
        ("removed_incoming", sweep_incoming),
        ("removed_cleaned", sweep_cleaned_copies),
    )
    for name, run_pass in passes:
        try:
            summary[name] = run_pass()
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(name)
            log.error(
                "security_check.reclaim.pass_failed",
                pass_name=name,
                error_type=type(exc).__name__,
            )
    log.info(
        "security_check.reclaim.done",
        resent=len(summary.get("resent", [])),
        removed_incoming=summary.get("removed_incoming"),
        removed_cleaned=summary.get("removed_cleaned"),
        failed_passes=errors,
    )
    if errors:
        raise RuntimeError(f"security check reclaim passes failed: {', '.join(errors)}")
    return summary


__all__ = [
    "TASK_NAME",
    "resend_lost_runs",
    "security_check_reclaim_task",
    "sweep_cleaned_copies",
    "sweep_incoming",
]
