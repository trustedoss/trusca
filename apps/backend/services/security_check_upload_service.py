# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Accept a parsed SARIF upload: rate limit, run row, document on disk.

Order inside :func:`accept_upload` (upload contract 3.2 and 3.3):

  1. project still there, and not archived (409);
  2. same ``run_key`` from the same uploader: a different document is 409. The
     same document returns the first run, unless that run failed because of the
     server, in which case it is queued again (:func:`_resubmit`). Otherwise
     the project's backlog cap (503);
  3. baseline designation and the API-stage reason codes;
  4. INSERT the ``queued`` run row, THEN write the document, THEN commit.

Row first, file second: only a request that won the unique ``run_key`` index
writes a file. A failed write rolls the row back. A failed commit removes the
file.

Where the document goes, for the normalizer:
``{storage root}/incoming/{run_id}.sarif.gz``. It is the
decompressed bytes of the upload, unmodified, recompressed as one gzip member,
so ``sha256(gunzip(file)) == run.document_sha256``. It may contain secrets and
a UTF-8 BOM. A ``.{run_id}.sarif.gz.tmp`` beside it is a write that never
finished. The row is committed with the id of the processing task to be sent;
the caller publishes it after this returns (``tasks.enqueue_security_check_ingest``).
"""

from __future__ import annotations

import asyncio
import math
import time
import uuid
from dataclasses import dataclass

import structlog
from limits import parse as parse_limit
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.config import (
    security_check_evidence_reserve,
    security_check_max_pending_runs_per_project,
    security_check_storage_root,
    security_check_upload_rate_limit,
)
from core.ratelimit import limiter
from models import Project, SecurityCheckRun
from models.security_check_vocab import (
    BASELINE_INELIGIBLE_API_REASONS,
    BASELINE_INELIGIBLE_REASON_VALUES,
    PROCESSING_FAILURE_SERVER_CODES,
)
from services.scan_service import ScanDiskFull, check_disk_guard
from services.security_check_access import (
    KeyGrant,
    UploadAccess,
    Uploader,
    assess_baseline,
    is_baseline_key,
    principal_key,
)
from services.security_check_errors import (
    UploadBacklogFull,
    UploadDiskFull,
    UploadProjectArchived,
    UploadProjectNotFound,
    UploadRateLimited,
    UploadRunKeyConflict,
    UploadStorageUnavailable,
)
from services.security_check_files import (
    atomic_file,
    incoming_directory,
    incoming_document_path,
    remove_quietly,
)
from services.security_check_multipart import ParsedUpload

log = structlog.get_logger("security_check.upload")

_RATE_SCOPE = "security_check_upload"
_REJECTION_429_SCOPE = "security_check_upload_429_record"
_RUN_KEY_INDEX = "uq_security_check_runs_run_key_principal"
_PENDING_STATUSES = ("queued", "processing")


@dataclass(frozen=True)
class UploadOutcome:
    run: SecurityCheckRun
    #: True: an earlier run with the same ``run_key`` and document, left as it
    #: was (HTTP 200). False: queued by this request, new or again (HTTP 202),
    #: and the caller has to publish ``run.ingest_task_id``.
    replayed: bool
    ignored_fields: tuple[str, ...]


# ---------------------------------------------------------------------------
# Rate limit (response order 5)
# ---------------------------------------------------------------------------


def _hit_rate_limit(key: str) -> int | None:
    """None when allowed, else the seconds to wait."""
    item = parse_limit(security_check_upload_rate_limit())
    if limiter.limiter.hit(item, _RATE_SCOPE, key):
        return None
    reset_at = limiter.limiter.get_window_stats(item, _RATE_SCOPE, key).reset_time
    return max(1, math.ceil(reset_at - time.time()))


async def enforce_upload_rate_limit(uploader: Uploader) -> None:
    """Check the budget directly, on the same storage as the other limits.

    Called by the handler right after authorization instead of through the
    ``@limiter.limit`` decorator, so that its place in the response order does
    not depend on how the library wraps a route. Like every limit here it
    fails open when Redis is unreachable.
    """
    if not limiter.enabled:
        return
    retry_after = await asyncio.to_thread(_hit_rate_limit, principal_key(uploader))
    if retry_after is not None:
        raise UploadRateLimited(retry_after)


async def should_record_rate_limit_rejection(uploader: Uploader) -> bool:
    """True once a minute per principal.

    A caller over its budget must not turn every refused request into a
    database write.
    """
    item = parse_limit("1/minute")
    return await asyncio.to_thread(
        limiter.limiter.hit, item, _REJECTION_429_SCOPE, principal_key(uploader)
    )


# ---------------------------------------------------------------------------
# Capacity
# ---------------------------------------------------------------------------


async def enforce_upload_disk_guard() -> None:
    """The guard scans use, plus the security check volume, before any body is
    read (503). The extra path is not added for scans: they write nothing there.
    """
    try:
        await check_disk_guard((security_check_storage_root(),))
    except ScanDiskFull as exc:
        raise UploadDiskFull() from exc


async def _enforce_backlog_cap(
    session: AsyncSession, project_id: uuid.UUID, key: KeyGrant | None
) -> None:
    """Refuse a NEW run when too many of the project's uploads still wait.

    Judged after the replay lookup, so resending an accepted upload still
    works. Concurrent requests can pass together, so the cap can be exceeded
    by at most the number of uploads in progress.
    """
    pending = (
        await session.execute(
            select(func.count())
            .select_from(SecurityCheckRun)
            .where(
                SecurityCheckRun.project_id == project_id,
                SecurityCheckRun.source == "sarif_upload",
                SecurityCheckRun.processing_status.in_(_PENDING_STATUSES),
            )
        )
    ).scalar_one()
    cap = security_check_max_pending_runs_per_project()
    if not await is_baseline_key(session, key=key, project_id=project_id):
        cap -= security_check_evidence_reserve(cap)
    if pending >= cap:
        log.warning("security_check.upload.backlog_full", project_id=str(project_id))
        raise UploadBacklogFull()


# ---------------------------------------------------------------------------
# Document storage
# ---------------------------------------------------------------------------


def _write_document(run_id: uuid.UUID, content: bytes | bytearray) -> None:
    """Write atomically: the final name never holds a partial document."""
    with atomic_file(incoming_document_path(run_id)) as handle:
        handle.write(content)


# ---------------------------------------------------------------------------
# Accept
# ---------------------------------------------------------------------------


async def _find_by_run_key(
    session: AsyncSession,
    project_id: uuid.UUID,
    check_type: str,
    run_key_principal: uuid.UUID,
    run_key: str,
) -> SecurityCheckRun | None:
    """This uploader's run under this key. Another uploader's is not visible
    here, so it can neither block this upload nor answer it."""
    return (
        await session.execute(
            select(SecurityCheckRun).where(
                SecurityCheckRun.project_id == project_id,
                SecurityCheckRun.check_type == check_type,
                SecurityCheckRun.run_key_principal == run_key_principal,
                SecurityCheckRun.run_key == run_key,
            )
        )
    ).scalar_one_or_none()


def _replay_or_conflict(existing: SecurityCheckRun, upload: ParsedUpload) -> UploadOutcome:
    if existing.document_sha256 != upload.document.sha256:
        raise UploadRunKeyConflict(existing.id)
    log.info("security_check.upload.replayed", run_id=str(existing.id))
    return UploadOutcome(run=existing, replayed=True, ignored_fields=upload.ignored_fields)


def _failed_by_the_server(run: SecurityCheckRun) -> bool:
    return (
        run.processing_status == "failed"
        and run.processing_failure_code in PROCESSING_FAILURE_SERVER_CODES
    )


def _resubmitted_reasons(stored: list[str], now: tuple[str, ...]) -> list[str]:
    """The reason codes of a run queued again.

    What was decided at first receipt stays, and what is true now is added. So
    the run can become baseline evidence only if its key was a valid baseline
    key then and still is.
    """
    first = {code for code in stored if code in BASELINE_INELIGIBLE_API_REASONS}
    both = first | set(now)
    return [code for code in BASELINE_INELIGIBLE_REASON_VALUES if code in both]


async def _reload_and_release(session: AsyncSession, run: SecurityCheckRun) -> None:
    """Read the committed row back, then end the transaction that reading
    opened: the caller publishes next, and may wait on the broker for seconds
    while the pool is small. The loaded attributes stay readable."""
    await session.refresh(run)
    await session.commit()


async def _resubmit(
    session: AsyncSession,
    access: UploadAccess,
    upload: ParsedUpload,
    project: Project,
    run_id: uuid.UUID,
) -> UploadOutcome | None:
    """Queue a run again that failed because of the server. Commits. ``None``
    when retention removed the run in the meantime.

    The run keeps its id, its metadata and ``received_at``: an old document
    must not move ahead in the order key. The fields of this request are not
    used, as with any resend (contract 3.3).

    The row lock makes concurrent resends take turns: the later one finds the
    run queued and gets it back as a replay. The original is written under the
    same lock, so the worker that removes the old one cannot remove this one.
    """
    run = (
        await session.execute(
            select(SecurityCheckRun)
            .where(SecurityCheckRun.id == run_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if run is None:
        return None
    if not _failed_by_the_server(run):
        await session.commit()  # releases the lock; nothing was changed
        return _replay_or_conflict(run, upload)

    await _enforce_backlog_cap(session, project.id, access.uploader.key)
    bind_audit_team(project.team_id)
    assessment = await assess_baseline(
        session,
        key=access.uploader.key,
        project=project,
        check_type=run.check_type,
        trigger=run.trigger,
    )
    stored_reasons = list(run.baseline_ineligible_reasons)
    designated_at_first = not {"jwt_upload", "not_designated_key"} & set(stored_reasons)
    previous_code = run.processing_failure_code

    run.baseline_designation_id = assessment.designation_id if designated_at_first else None
    run.baseline_ineligible_reasons = _resubmitted_reasons(stored_reasons, assessment.reasons)
    run.baseline_eligible = None
    run.processing_status = "queued"
    run.processing_attempts = 0
    run.processing_started_at = None
    run.processing_error = None
    run.processing_failure_code = None
    run.document_path = None
    run.cleaned_document_sha256 = None
    run.ingest_task_id = str(uuid.uuid4())
    await session.flush()

    try:
        await asyncio.to_thread(_write_document, run_id, upload.document.compressed)
    except OSError as exc:
        await session.rollback()
        log.error(
            "security_check.upload.write_failed",
            run_id=str(run_id),
            error_type=type(exc).__name__,
        )
        raise UploadStorageUnavailable() from exc
    # If the commit fails the file stays: the lock goes with the transaction,
    # so another request may own that path by now, and a commit that failed on
    # the way back may have succeeded. The reclaim task removes the original of
    # a run that is still failed.
    await session.commit()

    await _reload_and_release(session, run)
    log.info(
        "security_check.upload.resubmitted",
        run_id=str(run_id),
        project_id=str(run.project_id),
        previous_failure_code=previous_code,
    )
    return UploadOutcome(run=run, replayed=False, ignored_fields=upload.ignored_fields)


async def accept_upload(
    session: AsyncSession, access: UploadAccess, upload: ParsedUpload
) -> UploadOutcome:
    """Record the run and store its document. Commits.

    ``access`` must come from :func:`~services.security_check_access.authorize_upload`
    run after the body was read, so every permission refusal has already had
    its chance before the 409s below.
    """
    fields = upload.fields
    uploader = access.uploader
    project = (
        await session.execute(select(Project).where(Project.id == access.project_id))
    ).scalar_one_or_none()
    if project is None:
        raise UploadProjectNotFound()
    if project.archived_at is not None:
        raise UploadProjectArchived()

    # The API key, or the user of a JWT. Stored as its own column: the two
    # foreign key columns go NULL when their row is deleted.
    run_key_principal = uploader.key.id if uploader.key else uploader.user.id
    if fields.run_key is not None:
        existing = await _find_by_run_key(
            session, project.id, fields.check_type, run_key_principal, fields.run_key
        )
        if existing is not None:
            if existing.document_sha256 == upload.document.sha256 and _failed_by_the_server(
                existing
            ):
                resubmitted = await _resubmit(session, access, upload, project, existing.id)
                if resubmitted is not None:
                    return resubmitted
            else:
                return _replay_or_conflict(existing, upload)

    await _enforce_backlog_cap(session, project.id, access.uploader.key)

    # So the audit row of the INSERT carries the owning team.
    bind_audit_team(project.team_id)
    assessment = await assess_baseline(
        session,
        key=uploader.key,
        project=project,
        check_type=fields.check_type,
        trigger=fields.trigger,
    )

    # The transaction timestamp, which is also what a server default would
    # store. Read it so the future-time rule compares the database's clock
    # with itself.
    received_at = (await session.execute(select(func.now()))).scalar_one()
    executed_at = fields.executed_at
    if executed_at is not None and executed_at > received_at:
        executed_at = received_at

    run_id = uuid.uuid4()
    project_id = project.id
    # Columns the document fills (tool, rule listing, counts, eligibility)
    # stay NULL or defaulted until the normalizer processes the run.
    run = SecurityCheckRun(
        id=run_id,
        project_id=project_id,
        check_type=fields.check_type,
        source="sarif_upload",
        trigger=fields.trigger,
        scan_target=fields.scan_target,
        scan_target_raw=fields.scan_target_raw,
        ref=fields.ref,
        commit_sha=fields.commit_sha,
        ci_run_url=fields.ci_run_url,
        run_key=fields.run_key,
        run_key_principal=run_key_principal,
        reported_outcome=fields.reported_outcome,
        executed_at=executed_at,
        received_at=received_at,
        baseline_designation_id=assessment.designation_id,
        baseline_ineligible_reasons=list(assessment.reasons),
        processing_status="queued",
        ingest_task_id=str(uuid.uuid4()),
        document_sha256=upload.document.sha256,
        document_bytes=upload.document.size,
        uploaded_by_user_id=uploader.user.id,
        api_key_id=uploader.key.id if uploader.key else None,
    )
    session.add(run)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        # Another request inserted the same run_key first. The unique index
        # made this one wait for it, so its row is committed and visible.
        if fields.run_key is not None and _RUN_KEY_INDEX in str(exc.orig):
            winner = await _find_by_run_key(
                session, project_id, fields.check_type, run_key_principal, fields.run_key
            )
            if winner is not None:
                return _replay_or_conflict(winner, upload)
        raise

    try:
        await asyncio.to_thread(_write_document, run_id, upload.document.compressed)
    except OSError as exc:
        await session.rollback()
        log.error(
            "security_check.upload.write_failed",
            run_id=str(run_id),
            error_type=type(exc).__name__,
        )
        raise UploadStorageUnavailable() from exc

    try:
        await session.commit()
    except BaseException:
        # No row, so no file. BaseException covers a cancelled request.
        remove_quietly(incoming_document_path(run_id))
        await session.rollback()
        raise

    await _reload_and_release(session, run)
    log.info(
        "security_check.upload.accepted",
        run_id=str(run_id),
        project_id=str(project_id),
        check_type=fields.check_type,
        document_bytes=upload.document.size,
        api_key_id=str(uploader.key.id) if uploader.key else None,
    )
    return UploadOutcome(run=run, replayed=False, ignored_fields=upload.ignored_fields)


__all__ = [
    "UploadOutcome",
    "accept_upload",
    "enforce_upload_disk_guard",
    "enforce_upload_rate_limit",
    "incoming_directory",
    "incoming_document_path",
    "should_record_rate_limit_rejection",
]
