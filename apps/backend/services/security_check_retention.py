# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Retention of security check data. Sync SQLAlchemy, for the Celery worker.

Four steps per ``(project_id, check_type)``, each in batches:

1. Results and cleaned copies of old upload runs. A run keeps them while it is
   among the newest ``SECURITY_CHECK_RESULT_KEEP_RUNS`` completed runs of its
   verdict unit and ref, or younger than
   ``SECURITY_CHECK_RESULT_RETENTION_DAYS``. The run row stays.
2. Finished run rows older than ``SECURITY_CHECK_RUN_RETENTION_DAYS``,
   including the portal's own scan records whose scan is gone. The newest scan
   record of a project and check is kept: whether a check has ever been scanned
   by the portal decides which source it is judged from (D1-3).
3. Findings no occurrence points at: one no baseline run has seen after the
   result window (secret findings excepted), one a baseline run has seen after
   the run window.
4. Rule rows nothing points at.

Steps 1 and 2 leave alone the runs
:func:`services.security_check_units.select_current` keeps for an active verdict
unit, whatever their age; their results then protect the findings and rules.

Each batch is one transaction holding the same ``(project_id, check_type)``
lock as ingestion, and decides what is protected inside it. Files are removed
after the commit; one left behind by a crash is removed by the reclaim task,
because no run points at it any more.

Upload rejection buckets older than two days are removed as well.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import and_, delete, exists, func, not_, or_, select, union, update
from sqlalchemy.orm import Session

from core.config import (
    security_check_result_keep_runs,
    security_check_result_retention_days,
    security_check_run_retention_days,
)
from core.db import sync_session_scope
from models import (
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityCheckUploadRejection,
    SecurityFinding,
)
from services import security_check_files as files
from services.security_check_ingest_service import TERMINAL_STATUSES, acquire_judgment_lock
from services.security_check_units import (
    BaselineRun,
    UnitSelection,
    is_active,
    removable,
    select_current,
)

log = structlog.get_logger("security_check.retention")

#: Runs, and findings or rule rows, handled by one transaction.
RUN_BATCH = 50
ROW_BATCH = 2000
#: Refusals are shown for 24 hours.
REJECTION_KEEP_HOURS = 48


class StorageMissing(Exception):
    """The storage root is not there, so a file cannot be removed with its row."""


@dataclass
class Summary:
    runs_pruned: int = 0
    runs_deleted: int = 0
    findings_deleted: int = 0
    rules_deleted: int = 0
    rejections_deleted: int = 0
    #: True when the time budget ran out; the next pass continues.
    unfinished: bool = False
    failed_checks: int = 0

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _active_units(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> list[tuple[list[BaselineRun], UnitSelection]]:
    run = SecurityCheckRun
    rows = session.execute(
        select(
            run.tool_family,
            run.scan_target,
            run.id,
            run.received_at,
            run.executed_at,
            run.commit_sha,
        ).where(
            run.project_id == project_id,
            run.check_type == check_type,
            run.baseline_eligible.is_(True),
        )
    )
    units: dict[tuple[str | None, str], list[BaselineRun]] = {}
    for family, target, run_id, received_at, executed_at, commit_sha in rows:
        units.setdefault((family, target), []).append(
            BaselineRun(run_id, received_at, executed_at, commit_sha)
        )
    selected = [(runs, select_current(runs)) for runs in units.values()]
    return [(runs, selection) for runs, selection in selected if is_active(selection, now)]


def protected_run_ids(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> set[uuid.UUID]:
    """Runs no step may touch: what each active verdict unit stands on."""
    protected: set[uuid.UUID] = set()
    for _, selection in _active_units(session, project_id, check_type, now):
        protected |= selection.keep
    return protected


def _require_storage(paths: list[str | None]) -> None:
    if any(paths) and not files.security_check_directory().is_dir():
        raise StorageMissing()


def prune_run_content(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> list[uuid.UUID]:
    """Step 1, one batch: the runs whose results and copy were removed."""
    run = SecurityCheckRun
    ranked = (
        select(
            run.id,
            run.received_at,
            run.document_path,
            func.row_number()
            .over(
                partition_by=(run.tool_family, run.scan_target, run.ref),
                order_by=(run.received_at.desc(), run.id.desc()),
            )
            .label("newness"),
        )
        .where(
            run.project_id == project_id,
            run.check_type == check_type,
            run.source == "sarif_upload",
            run.processing_status == "completed",
        )
        .subquery()
    )
    has_results = exists(
        select(SecurityCheckResult.id).where(SecurityCheckResult.run_id == ranked.c.id)
    )
    candidates = select(ranked.c.id).where(
        ranked.c.newness > security_check_result_keep_runs(),
        ranked.c.received_at < now - timedelta(days=security_check_result_retention_days()),
        or_(ranked.c.document_path.is_not(None), has_results),
    )
    protected = protected_run_ids(session, project_id, check_type, now)
    wanted = [i for i in session.execute(candidates).scalars() if i not in protected]
    if not wanted:
        return []
    locked = session.execute(
        select(run.id, run.document_path)
        .where(run.id.in_(wanted[:RUN_BATCH]), run.processing_status == "completed")
        .with_for_update(skip_locked=True)
    ).all()
    ids = [row.id for row in locked]
    if not ids:
        return []
    _require_storage([row.document_path for row in locked])
    session.execute(delete(SecurityCheckResult).where(SecurityCheckResult.run_id.in_(ids)))
    session.execute(
        update(run)
        .where(run.id.in_(ids))
        .values(document_path=None, cleaned_document_sha256=None),
        execution_options={"synchronize_session": False},
    )
    return ids


def _state_run_ids(session: Session, project_id: uuid.UUID, check_type: str) -> set[uuid.UUID]:
    """Rows the state of a check is read from: the newest success of each source
    and the newest finished run. Without them a long silent check would read as
    never run, or a failed one as passing."""
    run = SecurityCheckRun
    of_check = (run.project_id == project_id, run.check_type == check_type)
    newest = (run.received_at.desc(), run.id.desc())
    successes = (
        select(run.id)
        .where(
            *of_check,
            run.processing_status == "completed",
            run.tool_execution_failed.is_(False),
        )
        .distinct(run.source)
        .order_by(run.source, *newest)
    )
    attempt = (
        select(run.id)
        .where(*of_check, run.processing_status.in_(TERMINAL_STATUSES))
        .order_by(*newest)
        .limit(1)
    )
    return set(session.execute(successes).scalars()) | set(session.execute(attempt).scalars())


def delete_old_runs(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> list[uuid.UUID]:
    """Step 2, one batch: the run rows removed."""
    run = SecurityCheckRun
    units = _active_units(session, project_id, check_type, now)
    keep = _state_run_ids(session, project_id, check_type)
    for _, selection in units:
        keep |= selection.keep
    while True:
        statement = (
            select(run.id, run.document_path)
            .where(
                run.project_id == project_id,
                run.check_type == check_type,
                run.processing_status.in_(TERMINAL_STATUSES),
                run.received_at < now - timedelta(days=security_check_run_retention_days()),
            )
            .order_by(run.received_at, run.id)
            .limit(RUN_BATCH)
            # A failed run being sent again is locked by the upload; leave it.
            .with_for_update(skip_locked=True)
        )
        if keep:
            statement = statement.where(run.id.not_in(keep))
        locked = session.execute(statement).all()
        if not locked:
            return []
        ids = [row.id for row in locked]
        # A row that is not a protected one may still be what keeps the current
        # run current.
        for runs, _ in units:
            of_unit = {r.id for r in runs} & set(ids)
            if not of_unit:
                continue
            needed = of_unit - removable(runs, of_unit)
            keep |= needed
            ids = [i for i in ids if i not in needed]
        # A batch of nothing but needed rows must not hide the ones after it.
        if ids:
            break
    removed = set(ids)
    _require_storage([row.document_path for row in locked if row.id in removed])
    session.execute(
        delete(run).where(run.id.in_(ids)), execution_options={"synchronize_session": False}
    )
    return ids


def delete_old_findings(
    session: Session, project_id: uuid.UUID, check_type: str, now: datetime
) -> int:
    """Step 3, one batch. A finding with an occurrence left is never removed."""
    finding = SecurityFinding
    referenced = exists(
        select(SecurityCheckResult.id).where(SecurityCheckResult.finding_id == finding.id)
    )
    never_baseline = and_(
        finding.first_seen_baseline_at.is_(None),
        finding.last_seen_at < now - timedelta(days=security_check_result_retention_days()),
        # A secret seen only on a pull request was still exposed.
        finding.check_type != "secret_detection",
        finding.secret_category.is_(False),
    )
    long_gone = and_(
        finding.first_seen_baseline_at.is_not(None),
        finding.last_seen_at < now - timedelta(days=security_check_run_retention_days()),
    )
    batch = (
        select(finding.id)
        .where(
            finding.project_id == project_id,
            finding.check_type == check_type,
            or_(never_baseline, long_gone),
            not_(referenced),
        )
        .limit(ROW_BATCH)
    )
    removed = session.execute(
        delete(finding).where(finding.id.in_(batch)).returning(finding.id),
        execution_options={"synchronize_session": False},
    )
    return len(removed.all())


def delete_unused_rules(session: Session, project_id: uuid.UUID, check_type: str) -> int:
    """Step 4, one batch. The caller holds the lock ingestion writes rules under."""
    rule = SecurityCheckRule
    result = SecurityCheckResult
    batch = (
        select(rule.id)
        .where(
            rule.project_id == project_id,
            rule.check_type == check_type,
            not_(exists(select(result.id).where(result.rule_info_id == rule.id))),
            not_(exists(select(result.id).where(result.message_rule_id == rule.id))),
        )
        .limit(ROW_BATCH)
    )
    removed = session.execute(
        delete(rule).where(rule.id.in_(batch)).returning(rule.id),
        execution_options={"synchronize_session": False},
    )
    return len(removed.all())


def _locked_batch(
    project_id: uuid.UUID, check_type: str, step: Callable[[Session, datetime], Any]
) -> Any:
    with sync_session_scope() as session:
        acquire_judgment_lock(session, project_id, check_type)
        now = session.execute(select(func.now())).scalar_one()
        outcome = step(session, now)
        session.commit()
        return outcome


def _prune_check(
    project_id: uuid.UUID,
    check_type: str,
    summary: Summary,
    out_of_time: Callable[[], bool],
) -> None:
    def content(session: Session, now: datetime) -> list[uuid.UUID]:
        return prune_run_content(session, project_id, check_type, now)

    def runs(session: Session, now: datetime) -> list[uuid.UUID]:
        return delete_old_runs(session, project_id, check_type, now)

    def findings(session: Session, now: datetime) -> int:
        return delete_old_findings(session, project_id, check_type, now)

    def rules(session: Session, _now: datetime) -> int:
        return delete_unused_rules(session, project_id, check_type)

    for run_step, field in ((content, "runs_pruned"), (runs, "runs_deleted")):
        while True:
            if out_of_time():
                summary.unfinished = True
                return
            ids = _locked_batch(project_id, check_type, run_step)
            if not ids:
                break
            for run_id in ids:
                files.remove_cleaned_copy(project_id, run_id)
            setattr(summary, field, getattr(summary, field) + len(ids))
    for row_step, field in ((findings, "findings_deleted"), (rules, "rules_deleted")):
        while True:
            if out_of_time():
                summary.unfinished = True
                return
            count = _locked_batch(project_id, check_type, row_step)
            setattr(summary, field, getattr(summary, field) + count)
            if count < ROW_BATCH:
                break


def _checks() -> list[tuple[uuid.UUID, str]]:
    """Every ``(project_id, check_type)`` holding anything."""
    tables: tuple[Any, ...] = (SecurityCheckRun, SecurityFinding, SecurityCheckRule)
    statement = union(*(select(t.project_id, t.check_type) for t in tables))
    with sync_session_scope() as session:
        return sorted((row[0], row[1]) for row in session.execute(statement))


def delete_old_rejections() -> int:
    table = SecurityCheckUploadRejection
    with sync_session_scope() as session:
        removed = session.execute(
            delete(table)
            .where(table.bucket_start < func.now() - timedelta(hours=REJECTION_KEEP_HOURS))
            .returning(table.id),
            execution_options={"synchronize_session": False},
        )
        count = len(removed.all())
        session.commit()
        return count


def run_retention(
    *, budget_seconds: float, reraise: tuple[type[BaseException], ...] = ()
) -> Summary:
    """One pass. A project that fails is logged and the others still run.

    ``reraise`` names exceptions that must end the pass (the task time limit).
    """
    summary = Summary()
    deadline = time.monotonic() + budget_seconds

    def out_of_time() -> bool:
        return time.monotonic() >= deadline

    summary.rejections_deleted = delete_old_rejections()
    for project_id, check_type in _checks():
        if out_of_time():
            summary.unfinished = True
            break
        try:
            _prune_check(project_id, check_type, summary, out_of_time)
        except reraise:
            raise
        except Exception as exc:  # noqa: BLE001 - counted and reported
            summary.failed_checks += 1
            log.error(
                "security_check.retention.failed",
                project_id=str(project_id),
                check_type=check_type,
                error_type=type(exc).__name__,
            )
    return summary


__all__ = [
    "REJECTION_KEEP_HOURS",
    "ROW_BATCH",
    "RUN_BATCH",
    "StorageMissing",
    "Summary",
    "delete_old_findings",
    "delete_old_rejections",
    "delete_old_runs",
    "delete_unused_rules",
    "protected_run_ids",
    "prune_run_content",
    "run_retention",
]
