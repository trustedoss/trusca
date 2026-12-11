# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Process one uploaded run: ``queued`` to ``completed`` or ``failed``.

Sync SQLAlchemy, for the Celery worker. Two transactions (plan, processing
flow 3):

1. :func:`claim_run` locks the row (``FOR UPDATE SKIP LOCKED``), counts the
   attempt and commits. The count is committed before any work, so a worker
   that dies still leaves it behind and redelivery stops at the cap.
2. :func:`process_claimed_run` locks the row again and, in that one
   transaction, reads the original, normalizes it, writes the cleaned copy,
   upserts findings and occurrences, decides eligibility, writes one
   ``audit_logs`` row and commits ``completed``.

The ``(project_id, check_type)`` advisory lock is taken after the document
work and before the first write to the finding layer. Parsing needs no
serialization, and a long wait for the lock would otherwise be counted against
the task's soft time limit and read as a slow document.

Redelivery changes nothing: a terminal run is left alone, and a run processed
again replaces its occurrences and counts itself once.

Files. The unprocessed original is deleted only after the terminal status is
committed, and only while holding the row lock again
(:func:`discard_original`), because a resubmission of a failed run writes a new
original under that lock. Whatever a crash leaves behind is removed by
``tasks.security_check_reclaim``.

``tool_suppressed`` on the occurrences of a ``truncated`` run does not mean
every occurrence was suppressed: the storage cap can drop some of them. Nothing
here derives anything from it.

The audit listener is not installed on worker sessions, so the audit row is
written explicitly. Nothing here logs an exception message: normalizer,
filesystem and database errors can quote document content.
"""

from __future__ import annotations

import gzip
import hashlib
import uuid
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import (
    ColumnElement,
    and_,
    case,
    delete,
    exists,
    func,
    literal,
    literal_column,
    select,
    text,
    tuple_,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased

from core.config import (
    security_check_document_max_bytes,
    security_check_ingest_lock_timeout_seconds,
    security_check_ingest_max_attempts,
    security_check_rules_max,
)
from core.db import sync_session_scope
from integrations.sarif import (
    REASON_PROCESSING_FAILED,
    NormalizedDocument,
    NormalizedResult,
    NormalizerLimits,
    SarifError,
    normalize_sarif,
)
from integrations.sarif.cleaned import NO_DOCUMENT_CHECK_TYPES, write_cleaned_sarif
from models import (
    AuditLog,
    Project,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityFinding,
)
from models.security_check_vocab import BASELINE_INELIGIBLE_API_REASONS
from services import security_check_files as files

log = structlog.get_logger("security_check.ingest")

#: Findings and occurrences are written this many at a time.
BATCH_SIZE = 1000

PENDING_STATUSES: tuple[str, ...] = ("queued", "processing")
TERMINAL_STATUSES: tuple[str, ...] = ("completed", "failed")

AUDIT_REQUEST_ID = "security_check_ingest"

#: First key of the two-integer advisory lock ("SCHK"). The second is a hash of
#: the project and check type. Retention and judgment steps that write the
#: finding layer must take the same lock.
ADVISORY_LOCK_CLASS = 0x5343484B

#: ``processing_error`` for the causes that have no document-specific message.
FAILURE_MESSAGES: dict[str, str] = {
    "original_missing": (
        "The unprocessed upload is no longer stored (it is left out of backups). "
        "Upload the result again."
    ),
    "original_corrupt": "The stored upload is damaged. Upload the result again.",
    "storage_error": "The server could not read or write its storage. Upload the result again.",
    "database_error": "The server's database failed during processing. Upload the result again.",
    "attempts_exhausted": (
        "Processing was interrupted too many times and was given up. Upload the result again."
    ),
    "internal_error": "The server failed to process the result. Upload it again later.",
    "processing_time_limit": "Processing the document took longer than the time limit.",
}

#: Finding columns that describe the identity and never change.
_FINDING_IDENTITY = ("fingerprint",)


class OriginalMissing(Exception):
    """The unprocessed original is not there."""


class OriginalCorrupt(Exception):
    """The stored bytes are not the ones the API accepted."""


class AttemptFailed(Exception):
    """One attempt failed for a reason worth another try.

    Carries the exception type only: the message of the original could quote
    the document, and Celery logs what a task raises.
    """


@dataclass(frozen=True)
class Claim:
    """What :func:`claim_run` decided."""

    #: ``claimed``, ``busy_or_missing``, ``already_terminal``, ``exhausted``,
    #: ``not_an_upload``.
    outcome: str
    attempt: int = 0


# ---------------------------------------------------------------------------
# Row locking and files
# ---------------------------------------------------------------------------


def _locked_run(
    session: Session, run_id: uuid.UUID, *, skip_locked: bool
) -> SecurityCheckRun | None:
    return session.execute(
        select(SecurityCheckRun)
        .where(SecurityCheckRun.id == run_id)
        .with_for_update(skip_locked=skip_locked)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def _set_lock_timeout(session: Session) -> None:
    milliseconds = security_check_ingest_lock_timeout_seconds() * 1000
    session.execute(
        select(func.set_config("lock_timeout", f"{milliseconds}ms", True))
    )


def discard_original(run_id: uuid.UUID) -> bool:
    """Delete the original of a run that needs it no more. Never raises.

    The row is locked first and its status read again: a resubmission may have
    queued the run and written a new original since the caller committed.
    """
    try:
        with sync_session_scope() as session:
            _set_lock_timeout(session)
            run = _locked_run(session, run_id, skip_locked=False)
            if run is not None and run.processing_status not in TERMINAL_STATUSES:
                session.rollback()
                return False
            files.remove_original(run_id)
            session.rollback()
            return True
    except (OSError, SQLAlchemyError) as exc:
        # The reclaim task tries again.
        log.error(
            "security_check.ingest.original_not_removed",
            run_id=str(run_id),
            error_type=type(exc).__name__,
        )
        return False


def read_original(run: SecurityCheckRun) -> bytes:
    """The decompressed document, checked against what the API recorded.

    Reads at most one byte more than the recorded size, so a replaced file
    cannot decompress without bound. ``OSError`` other than a missing file
    passes through: the storage may answer next time.
    """
    expected = run.document_bytes
    if expected is None or run.document_sha256 is None:
        raise OriginalCorrupt()
    try:
        with (
            files.open_stored_file(files.incoming_document_path(run.id)) as stored,
            gzip.GzipFile(fileobj=stored, mode="rb") as handle,
        ):
            data = handle.read(expected + 1)
    except FileNotFoundError:
        raise OriginalMissing() from None
    except (files.UnsafeStoredFile, gzip.BadGzipFile, EOFError, zlib.error):
        # ``BadGzipFile`` is an ``OSError``: it must be caught here.
        raise OriginalCorrupt() from None
    if len(data) != expected or hashlib.sha256(data).hexdigest() != run.document_sha256:
        raise OriginalCorrupt()
    return data


def _update_run(session: Session, run: SecurityCheckRun, **values: Any) -> None:
    """Write a locked run and reload it.

    A Core statement, so a worker write behaves the same in a process where the
    API's audit listener is installed (it would record a second row, and could
    not serialize ``func.now()``). The audit row is written explicitly.
    """
    session.execute(
        update(SecurityCheckRun).where(SecurityCheckRun.id == run.id).values(**values),
        execution_options={"synchronize_session": False},
    )
    session.refresh(run)


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def _add_audit(
    session: Session,
    run: SecurityCheckRun,
    *,
    previous_status: str,
    normalizer_error: str | None = None,
) -> None:
    team_id = session.execute(
        select(Project.team_id).where(Project.id == run.project_id)
    ).scalar_one_or_none()
    diff: dict[str, Any] = {
        "reason": "security_check_run_processed",
        "project_id": str(run.project_id),
        "check_type": run.check_type,
        "previous_status": previous_status,
        "new_status": run.processing_status,
        "processing_failure_code": run.processing_failure_code,
        "normalizer_error_code": normalizer_error,
        "processing_attempts": run.processing_attempts,
        "baseline_eligible": run.baseline_eligible,
        "baseline_ineligible_reasons": list(run.baseline_ineligible_reasons),
        "document_sha256": run.document_sha256,
        "result_count": run.result_count,
        "results_stored": run.results_stored,
        "truncated": run.truncated,
        "critical_count": run.critical_count,
        "high_count": run.high_count,
        "medium_count": run.medium_count,
        "low_count": run.low_count,
        "info_count": run.info_count,
        "unknown_count": run.unknown_count,
        "task_id": run.ingest_task_id,
    }
    session.add(
        AuditLog(
            action="update",
            target_table="security_check_runs",
            target_id=str(run.id),
            actor_user_id=None,  # the worker, not the uploader
            team_id=team_id,
            request_id=AUDIT_REQUEST_ID,
            diff=diff,
        )
    )


# ---------------------------------------------------------------------------
# Failing a run
# ---------------------------------------------------------------------------


def _mark_failed(
    session: Session,
    run: SecurityCheckRun,
    code: str,
    message: str,
    *,
    normalizer_error: str | None = None,
) -> None:
    """Set ``failed`` on a locked pending run. The caller commits.

    The reason codes decided on arrival stay; ``processing_failed`` is added.
    """
    previous = run.processing_status
    api_reasons = [
        code_ for code_ in run.baseline_ineligible_reasons
        if code_ in BASELINE_INELIGIBLE_API_REASONS
    ]
    _update_run(
        session,
        run,
        processing_status="failed",
        processing_failure_code=code,
        processing_error=message,
        baseline_eligible=False,
        baseline_ineligible_reasons=[*api_reasons, REASON_PROCESSING_FAILED],
        document_path=None,
        cleaned_document_sha256=None,
    )
    # A failed run keeps no evidence. Under the row lock, like every removal.
    files.remove_cleaned_copy(run.project_id, run.id)
    _add_audit(session, run, previous_status=previous, normalizer_error=normalizer_error)


def fail_run(
    run_id: uuid.UUID,
    code: str,
    *,
    message: str | None = None,
    normalizer_error: str | None = None,
) -> bool:
    """Fail a pending run in a transaction of its own. False if it is not
    pending any more (somebody else finished it)."""
    with sync_session_scope() as session:
        _set_lock_timeout(session)
        run = _locked_run(session, run_id, skip_locked=False)
        if run is None or run.processing_status not in PENDING_STATUSES:
            session.rollback()
            return False
        _mark_failed(
            session,
            run,
            code,
            message or FAILURE_MESSAGES[code],
            normalizer_error=normalizer_error,
        )
        session.commit()
    log.warning(
        "security_check.ingest.failed",
        run_id=str(run_id),
        failure_code=code,
        normalizer_error=normalizer_error,
    )
    discard_original(run_id)
    return True


# ---------------------------------------------------------------------------
# Transaction 1: claim
# ---------------------------------------------------------------------------


def claim_run(run_id: uuid.UUID) -> Claim:
    """Count an attempt and mark the run ``processing``. Commits."""
    with sync_session_scope() as session:
        run = _locked_run(session, run_id, skip_locked=True)
        if run is None:
            # Another worker holds it, or the run was deleted with its project.
            return Claim("busy_or_missing")
        if run.source != "sarif_upload":
            session.rollback()
            return Claim("not_an_upload")
        if run.processing_status in TERMINAL_STATUSES:
            # Redelivered after the commit, perhaps because the worker died
            # before deleting the original. The row lock is held.
            try:
                files.remove_original(run.id)
            except OSError as exc:
                log.error(
                    "security_check.ingest.original_not_removed",
                    run_id=str(run_id),
                    error_type=type(exc).__name__,
                )
            session.rollback()
            return Claim("already_terminal")
        if run.processing_attempts >= security_check_ingest_max_attempts():
            attempts = run.processing_attempts
            _mark_failed(
                session, run, "attempts_exhausted", FAILURE_MESSAGES["attempts_exhausted"]
            )
            session.commit()
            outcome = Claim("exhausted", attempts)
        else:
            attempts = run.processing_attempts + 1
            _update_run(
                session,
                run,
                processing_attempts=attempts,
                processing_status="processing",
                processing_started_at=func.now(),
            )
            session.commit()
            return Claim("claimed", attempts)
    log.warning("security_check.ingest.attempts_exhausted", run_id=str(run_id))
    discard_original(run_id)
    return outcome


# ---------------------------------------------------------------------------
# Transaction 2: process
# ---------------------------------------------------------------------------


def acquire_judgment_lock(session: Session, project_id: uuid.UUID, check_type: str) -> None:
    """The ``(project_id, check_type)`` lock, held until the transaction ends."""
    _set_lock_timeout(session)
    session.execute(
        text("SELECT pg_advisory_xact_lock(:class_id, hashtext(:key))"),
        {"class_id": ADVISORY_LOCK_CLASS, "key": f"{project_id}:{check_type}"},
    )


def _limits() -> NormalizerLimits:
    return NormalizerLimits(
        max_document_bytes=security_check_document_max_bytes(),
        max_rule_ids=security_check_rules_max(),
    )


def _write_cleaned_copy(run: SecurityCheckRun, data: bytes) -> tuple[str | None, str | None]:
    """``(document_path, cleaned_document_sha256)``, both None for gates keeping
    no copy."""
    if run.check_type in NO_DOCUMENT_CHECK_TYPES:
        return None, None
    destination = files.cleaned_document_path(run.project_id, run.id)
    digest = hashlib.sha256()
    with files.atomic_gzip_file(destination, digest) as out:
        write_cleaned_sarif(data, out, check_type=run.check_type, limits=_limits())
    return (
        files.cleaned_document_relative_path(run.project_id, run.id),
        digest.hexdigest(),
    )


def _newer_than_stored(
    run: SecurityCheckRun, order_time: datetime, stored_run: Any, stored_at: Any
) -> ColumnElement[bool]:
    """Whether ``run`` has a larger order key than the observation stored.

    The order key is ``(e, received_at, run_id)``, ``e`` being ``executed_at``
    when present and not in the future, else ``received_at`` (contract 5.3).
    When the stored run's row has been pruned only its time is left.
    """
    other = aliased(SecurityCheckRun)
    other_time = case(
        (
            and_(other.executed_at.is_not(None), other.executed_at <= other.received_at),
            other.executed_at,
        ),
        else_=other.received_at,
    )
    this_key = tuple_(
        literal(order_time, other.received_at.type),
        literal(run.received_at, other.received_at.type),
        literal(run.id, other.id.type),
    )
    # The row being updated, named literally: inside ``ON CONFLICT DO UPDATE``
    # SQLAlchemy sees no enclosing FROM to correlate with, and a column object
    # would add ``security_findings`` to the subquery's own FROM, which then
    # asks about every finding in the table.
    outer_run: ColumnElement[Any] = literal_column(
        f"{stored_run.table.name}.{stored_run.name}", type_=other.id.type
    )
    larger_exists = exists(
        select(literal(1))
        .select_from(other)
        .where(
            other.id == outer_run,
            tuple_(other_time, other.received_at, other.id) > this_key,
        )
    )
    return case(
        (stored_run.is_(None), stored_at <= literal(run.received_at, other.received_at.type)),
        else_=~larger_exists,
    )


def order_key_time(run: SecurityCheckRun) -> datetime:
    if run.executed_at is not None and run.executed_at <= run.received_at:
        return run.executed_at
    return run.received_at


def _finding_upsert(run: SecurityCheckRun, columns: Sequence[str]) -> Any:
    """One ``INSERT ... ON CONFLICT DO UPDATE`` for a batch of findings.

    Every ``SET`` expression reads the row as it was before this statement.
    """
    table = SecurityFinding.__table__
    statement = pg_insert(SecurityFinding)
    new = statement.excluded
    current = table.c
    order_time = order_key_time(run)

    def keep_or_take(condition: ColumnElement[bool], name: str) -> Any:
        return case((condition, new[name]), else_=current[name])

    latest = _newer_than_stored(run, order_time, current.last_seen_run_id, current.last_seen_at)
    latest_baseline = case(
        (new.last_seen_baseline_at.is_(None), literal(False)),
        (current.last_seen_baseline_at.is_(None), literal(True)),
        else_=_newer_than_stored(
            run, order_time, current.last_seen_baseline_run_id, current.last_seen_baseline_at
        ),
    )
    assignments: dict[str, Any] = {
        name: keep_or_take(latest, name)
        for name in (*columns, "last_seen_at", "last_seen_run_id")
        if name not in _FINDING_IDENTITY
    }
    for name in ("last_seen_baseline_at", "last_seen_baseline_run_id"):
        assignments[name] = keep_or_take(latest_baseline, name)
    # First observation: the earliest time the server received it, which a
    # reported ``executed_at`` cannot move. ``least`` ignores NULL.
    assignments["first_seen_run_id"] = keep_or_take(
        new.first_seen_at < current.first_seen_at, "first_seen_run_id"
    )
    assignments["first_seen_at"] = func.least(current.first_seen_at, new.first_seen_at)
    assignments["first_seen_baseline_at"] = func.least(
        current.first_seen_baseline_at, new.first_seen_baseline_at
    )
    assignments["seen_run_count"] = current.seen_run_count + 1
    assignments["updated_at"] = func.now()
    return statement.on_conflict_do_update(
        constraint="uq_security_findings_identity", set_=assignments
    ).returning(current.id, current.fingerprint)


def store_rules(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    results: Sequence[NormalizedResult],
) -> dict[str, uuid.UUID]:
    """Insert the rule rows not stored yet; ``content_sha256`` to id for all.

    The caller holds the judgment lock, so no other writer of this project and
    gate can insert or remove one between the two statements.
    """
    wanted = {item.content_sha256: item for result in results for item in result.rule_texts}
    hashes = list(wanted)
    ids: dict[str, uuid.UUID] = {}
    for start in range(0, len(hashes), BATCH_SIZE):
        batch = hashes[start : start + BATCH_SIZE]
        session.execute(
            pg_insert(SecurityCheckRule).on_conflict_do_nothing(
                constraint="uq_security_check_rules_content"
            ),
            [
                {
                    "id": uuid.uuid4(),
                    "project_id": project_id,
                    "check_type": check_type,
                    "content_sha256": key,
                    "description": wanted[key].description,
                    "help_uri": wanted[key].help_uri,
                    "tags": list(wanted[key].tags),
                }
                for key in batch
            ],
        )
        found = session.execute(
            select(SecurityCheckRule.content_sha256, SecurityCheckRule.id).where(
                SecurityCheckRule.project_id == project_id,
                SecurityCheckRule.check_type == check_type,
                SecurityCheckRule.content_sha256.in_(batch),
            )
        )
        ids.update({key: rule_id for key, rule_id in found})
    return ids


def persist_results(
    session: Session,
    run: SecurityCheckRun,
    results: Sequence[NormalizedResult],
    *,
    eligible: bool,
) -> None:
    """Replace this run's occurrences and fold them into the finding layer.

    The caller holds the judgment lock. A finding that already counted this run
    (it is being processed again) does not count it twice.
    """
    counted_before = set(
        session.execute(
            delete(SecurityCheckResult)
            .where(SecurityCheckResult.run_id == run.id)
            .returning(SecurityCheckResult.finding_id)
        ).scalars()
    )
    counted_again: list[uuid.UUID] = []
    scope = {"project_id": run.project_id, "check_type": run.check_type}
    rule_ids = store_rules(session, run.project_id, run.check_type, results)
    for start in range(0, len(results), BATCH_SIZE):
        batch = results[start : start + BATCH_SIZE]
        finding_rows: list[dict[str, Any]] = []
        for result in batch:
            row = result.finding_columns()
            columns = tuple(row)
            row.update(
                scope,
                id=uuid.uuid4(),
                first_seen_at=run.received_at,
                first_seen_run_id=run.id,
                first_seen_baseline_at=run.received_at if eligible else None,
                last_seen_at=run.received_at,
                last_seen_run_id=run.id,
                last_seen_baseline_at=run.received_at if eligible else None,
                last_seen_baseline_run_id=run.id if eligible else None,
                seen_run_count=1,
            )
            finding_rows.append(row)
        finding_ids: dict[str, uuid.UUID] = {
            fingerprint: finding_id
            for finding_id, fingerprint in session.execute(
                _finding_upsert(run, columns), finding_rows
            ).all()
        }
        counted_again.extend(i for i in finding_ids.values() if i in counted_before)
        session.execute(
            pg_insert(SecurityCheckResult),
            [
                {
                    **result.result_columns(),
                    **scope,
                    "run_id": run.id,
                    "finding_id": finding_ids[result.fingerprint],
                    "rule_info_id": (
                        rule_ids[result.rule_info.content_sha256] if result.rule_info else None
                    ),
                    "message_rule_id": (
                        rule_ids[result.message_info.content_sha256]
                        if result.message_info
                        else None
                    ),
                }
                for result in batch
            ],
        )
    for start in range(0, len(counted_again), BATCH_SIZE):
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id.in_(counted_again[start : start + BATCH_SIZE]))
            .values(seen_run_count=SecurityFinding.seen_run_count - 1),
            execution_options={"synchronize_session": False},
        )


def _complete(
    session: Session,
    run: SecurityCheckRun,
    document: NormalizedDocument,
    document_path: str | None,
    cleaned_document_sha256: str | None,
) -> None:
    api_reasons = [
        code for code in run.baseline_ineligible_reasons
        if code in BASELINE_INELIGIBLE_API_REASONS
    ]
    reasons = list(dict.fromkeys([*api_reasons, *document.ineligible_reasons]))
    eligible = not reasons

    acquire_judgment_lock(session, run.project_id, run.check_type)
    persist_results(session, run, document.results, eligible=eligible)

    previous = run.processing_status
    # With the dictionary the normalizer built: a plain ``None`` in a JSONB
    # attribute would be stored as the JSON value ``null``.
    _update_run(
        session,
        run,
        **document.run.run_columns(),
        processing_status="completed",
        processing_error=None,
        processing_failure_code=None,
        baseline_eligible=eligible,
        baseline_ineligible_reasons=reasons,
        document_path=document_path,
        cleaned_document_sha256=cleaned_document_sha256,
    )
    _add_audit(session, run, previous_status=previous)
    session.commit()
    log.info(
        "security_check.ingest.completed",
        run_id=str(run.id),
        project_id=str(run.project_id),
        check_type=run.check_type,
        result_count=run.result_count,
        results_stored=run.results_stored,
        baseline_eligible=eligible,
        warnings=dict(document.warnings),
    )


def process_claimed_run(run_id: uuid.UUID) -> str:
    """Transaction 2. Returns ``completed`` or ``skipped``.

    Raises :class:`OriginalMissing`, :class:`OriginalCorrupt`,
    :class:`~integrations.sarif.SarifError` or whatever else went wrong; in
    every such case the transaction has been rolled back.
    """
    with sync_session_scope() as session:
        run = _locked_run(session, run_id, skip_locked=True)
        if run is None or run.processing_status != "processing":
            session.rollback()
            return "skipped"
        data = read_original(run)
        document = normalize_sarif(data, check_type=run.check_type, limits=_limits())
        document_path, cleaned_sha256 = _write_cleaned_copy(run, data)
        # The text of a large document is not needed while rows are written.
        del data
        _complete(session, run, document, document_path, cleaned_sha256)
    discard_original(run_id)
    return "completed"


__all__ = [
    "ADVISORY_LOCK_CLASS",
    "AUDIT_REQUEST_ID",
    "BATCH_SIZE",
    "FAILURE_MESSAGES",
    "AttemptFailed",
    "Claim",
    "OriginalCorrupt",
    "OriginalMissing",
    "SarifError",
    "acquire_judgment_lock",
    "claim_run",
    "discard_original",
    "fail_run",
    "order_key_time",
    "persist_results",
    "process_claimed_run",
    "read_original",
    "store_rules",
]
