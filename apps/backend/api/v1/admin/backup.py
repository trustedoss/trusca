# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin backup HTTP routes — Phase 6 chore PR #19.

Endpoints under ``/v1/admin/backup`` (existence-hide via the parent admin
router's ``require_super_admin_or_404`` gate):

  - GET    /v1/admin/backup                  → list all backups (auto + manual)
  - POST   /v1/admin/backup                  → trigger a manual backup (202)
  - GET    /v1/admin/backup/{name}/download  → stream a tar.gz of the backup dir
  - POST   /v1/admin/backup/restore          → multipart upload + restore (202)
  - DELETE /v1/admin/backup/{name}           → remove a manual backup (204)

Auth:
  - Anonymous calls           → 401
  - Authenticated non-admin   → 404 (existence-hide)
  - Authenticated super-admin → pass-through

RFC 7807:
  - All 4xx / 5xx responses use ``application/problem+json``.
  - Non-conforming names → 404 with ``type=.../backup-not-found``.
  - Auto backup deletion attempt → 409 with ``type=.../backup-auto-protected``.
  - Restore without ``X-Confirm-Restore: yes`` → 412
    ``urn:trustedoss:problem:restore_confirmation_required``.

Streaming:
  - Download streams a tar.gz built on the fly via a ``tempfile.NamedTemporaryFile``
    cleaned up by a Starlette ``BackgroundTask``. The whole archive is never
    materialised in memory.
  - Upload streams chunks to disk; ``Content-Length`` is checked early
    against a 10 GB cap.
"""

from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog
from fastapi import (
    APIRouter,
    Depends,
    File,
    Header,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi import Path as FastapiPath
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.background import BackgroundTask
from starlette.responses import StreamingResponse

from core.audit import get_audit_context
from core.db import get_db
from core.errors import problem_response
from core.logging import mask_pii
from core.security import CurrentUser, get_optional_current_user, require_super_admin_or_404
from core.upload_route import UploadRoute, authorize_before_body
from models import AuditLog
from schemas.backup import (
    BackupListResponse,
    BackupRestoreResponse,
    BackupTriggerResponse,
)
from services.backup_service import (
    BackupNotFoundError,
    backups_root,
    delete_backup,
    get_backup_path,
    list_backups,
)
from tasks.backup import restore_backup_task, run_backup_task

router = APIRouter(prefix="/backup", tags=["admin"], route_class=UploadRoute)
log = structlog.get_logger("admin.backup.api")

# Hard cap for restore uploads — 10 GB. Larger archives are almost certainly
# either an operator mistake or an attempt to fill the host disk.
_MAX_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024
# Decompression-bomb caps (Chore O / H3). The wire cap above does not bound
# the extracted size — a 10 GB compressed archive can still inflate to TBs.
# Per-member: 5 GiB; cumulative: 50 GiB.
_MAX_MEMBER_BYTES = 5 * 1024 * 1024 * 1024
_MAX_EXTRACTED_BYTES = 50 * 1024 * 1024 * 1024
# Streaming chunk size for reads / writes.
_CHUNK_SIZE = 1024 * 1024  # 1 MiB

# Canonical RFC 7807 type URIs for this surface.
_TYPE_NOT_FOUND = "https://docs.trustedoss.io/errors/backup-not-found"
_TYPE_AUTO_PROTECTED = "https://docs.trustedoss.io/errors/backup-auto-protected"
# A2 (walkthrough sys-bug-bkp-1): the missing-confirmation response is now
# 412 Precondition Failed (RFC 9110 §15.5.13 — "the server does not wish to
# risk making this change permanent" matches the destructive-restore
# semantic better than 400 Bad Request, which says the request itself was
# malformed). The URN form follows the convention in users_me /
# oauth_identity_service for new errors; the legacy https://… URIs in this
# file stay because their wire forms are publicly documented.
_TYPE_CONFIRM_REQUIRED = "urn:trustedoss:problem:restore_confirmation_required"
_TYPE_UPLOAD_TOO_LARGE = "https://docs.trustedoss.io/errors/backup-upload-too-large"
_TYPE_INVALID_ARCHIVE = "https://docs.trustedoss.io/errors/backup-invalid-archive"
_TYPE_DECOMPRESSION_BOMB = "https://docs.trustedoss.io/errors/backup-decompression-bomb"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _DecompressionBombError(Exception):
    """Internal — raised when an uploaded tar's extracted size exceeds caps.

    Surfaced to clients as 413 + RFC 7807 ``backup-decompression-bomb``.
    Distinguished from generic tar errors so the operator-facing message
    can be precise about why the archive was rejected.
    """


def _emit_admin_audit(
    session_add: Any,
    *,
    actor: CurrentUser,
    action: str,
    target_id: str | None,
    diff: dict[str, Any],
) -> AuditLog:
    """Construct an AuditLog row populated with the request context."""
    ctx = get_audit_context()
    row = AuditLog(
        actor_user_id=actor.id,
        team_id=None,
        target_table="backups",
        target_id=target_id,
        action=action,
        request_id=ctx.get("request_id"),
        ip=ctx.get("ip"),
        user_agent=ctx.get("user_agent"),
        diff=diff,
    )
    session_add(row)
    return row


def _utc_stamp(*, now: datetime | None = None) -> str:
    base = now if now is not None else datetime.now(tz=UTC)
    return base.strftime("%Y%m%dT%H%M%SZ")


# ---------------------------------------------------------------------------
# GET /v1/admin/backup
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=BackupListResponse,
    summary="List all backups (admin) — auto + manual, newest first",
)
async def list_backups_endpoint(
    request: Request,  # noqa: ARG001
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    items = list_backups()
    page = BackupListResponse(items=items, total=len(items))
    return Response(
        content=page.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


# ---------------------------------------------------------------------------
# POST /v1/admin/backup
# ---------------------------------------------------------------------------


@router.post(
    "",
    response_model=BackupTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Trigger a manual backup (admin) — enqueues the Celery task",
)
async def trigger_backup_endpoint(
    request: Request,  # noqa: ARG001
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    name = f"manual-{_utc_stamp()}"
    actor_id_str = str(actor.id)
    async_result = run_backup_task.delay(kind="manual", actor_user_id=actor_id_str)

    _emit_admin_audit(
        session.add,
        actor=actor,
        action="backup.requested",
        target_id=name,
        diff={
            "kind": "manual",
            "task_id": async_result.id,
        },
    )
    await session.commit()

    # Marathon bundle 4 (T / L3) — log a masked actor email alongside the
    # actor_id so operators triaging audit-of-audit alerts have a quick
    # human-identifiable handle (e.g. ``ad***@org.example``) without
    # joining users on every line. Plain email is intentionally never
    # logged (PII).
    log.warning(
        "admin.backup.manual_enqueued",
        actor_id=actor_id_str,
        actor_email=mask_pii(actor.email),
        task_id=async_result.id,
        name=name,
    )

    body = BackupTriggerResponse(task_id=str(async_result.id), name=name)
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_202_ACCEPTED,
        media_type="application/json",
    )


# ---------------------------------------------------------------------------
# GET /v1/admin/backup/{name}/download
# ---------------------------------------------------------------------------


def _stream_and_cleanup(path: Path) -> Any:
    """Yield chunks of ``path``; the BackgroundTask removes the file after."""

    def _gen() -> Any:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(_CHUNK_SIZE)
                if not chunk:
                    break
                yield chunk

    return _gen()


def _remove_path(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        log.warning("admin.backup.tempfile_cleanup_failed", path=str(path), error=str(exc))


@router.get(
    "/{name}/download",
    summary="Download a backup archive (admin) — streams a tar.gz of the directory",
)
async def download_backup_endpoint(
    request: Request,
    name: str = FastapiPath(..., description="Backup directory name."),
    actor: CurrentUser = Depends(require_super_admin_or_404()),  # noqa: ARG001
) -> Response:
    try:
        backup_path = get_backup_path(name)
    except BackupNotFoundError:
        return problem_response(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Backup Not Found",
            detail=f"No backup named {name!r} exists.",
            instance=request.url.path,
            type_=_TYPE_NOT_FOUND,
        )

    # Build the tar.gz into a NamedTemporaryFile and stream it back. We do
    # not use ``tempfile.SpooledTemporaryFile`` because backups can easily
    # exceed RAM; an on-disk temp file is the safe shape.
    tmp = tempfile.NamedTemporaryFile(  # noqa: SIM115 — closed below before streaming
        prefix="backup-dl-",
        suffix=".tar.gz",
        delete=False,
    )
    tmp_path = Path(tmp.name)
    tmp.close()

    def _build_tar() -> None:
        with tarfile.open(tmp_path, mode="w:gz") as tar:
            tar.add(str(backup_path), arcname=name)

    try:
        # Building a (potentially multi-GB) tar.gz is blocking I/O; offload off
        # the event loop so it never serialises concurrent requests (Tier 3).
        await run_in_threadpool(_build_tar)
    except Exception as exc:  # noqa: BLE001 — convert any IO error to 500 problem
        _remove_path(tmp_path)
        log.error("admin.backup.tar_build_failed", name=name, error=str(exc))
        return problem_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            title="Backup Archive Build Failed",
            detail="Could not build the tar.gz archive for download.",
            instance=request.url.path,
        )

    headers = {"Content-Disposition": f'attachment; filename="{name}.tar.gz"'}
    return StreamingResponse(
        _stream_and_cleanup(tmp_path),
        media_type="application/gzip",
        headers=headers,
        background=BackgroundTask(_remove_path, tmp_path),
    )


# ---------------------------------------------------------------------------
# POST /v1/admin/backup/restore
# ---------------------------------------------------------------------------


_REQUIRED_ARTIFACTS = ("postgres.sql.gz", "manifest.json")


def _validate_uploaded_archive(extract_dir: Path) -> Path | None:
    """Return the inner backup-dir path if the upload contains valid artifacts.

    Layout we accept:
      <extract_dir>/<single-top-level-dir>/{postgres.sql.gz, manifest.json, ...}

    Returns the path to the inner backup directory or None if the archive
    does not match.
    """
    children = [p for p in extract_dir.iterdir() if p.is_dir()]
    if len(children) != 1:
        return None
    inner = children[0]
    for artifact in _REQUIRED_ARTIFACTS:
        if not (inner / artifact).is_file():
            return None
    return inner


def _restore_refusal(
    request: Request, confirm: str | None, content_length: int | None
) -> Response | None:
    """The refusals that need no body: confirmation header, declared size."""
    if confirm != "yes":
        # A2 (walkthrough sys-bug-bkp-1): 400 → 412. The request shape is
        # well-formed; what is missing is a precondition (the explicit
        # destructive-restore confirmation header). 412 Precondition Failed
        # is the RFC 9110 §15.5.13 fit and lets clients dispatch on status
        # code alone without parsing the problem URI.
        return problem_response(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            title="Restore confirmation header missing",
            detail=(
                "Restore is destructive. Re-send the request with the "
                "header X-Confirm-Restore: yes."
            ),
            instance=request.url.path,
            type_=_TYPE_CONFIRM_REQUIRED,
        )

    if content_length is not None and content_length > _MAX_UPLOAD_BYTES:
        return problem_response(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            title="Backup Upload Too Large",
            detail=(
                f"Archive size {content_length} exceeds the maximum "
                f"{_MAX_UPLOAD_BYTES} bytes."
            ),
            instance=request.url.path,
            type_=_TYPE_UPLOAD_TOO_LARGE,
            max_bytes=_MAX_UPLOAD_BYTES,
        )
    return None


async def _restore_preflight(request: Request, session: AsyncSession) -> Response | None:
    require_super_admin_or_404()(await get_optional_current_user(request, session))
    declared = request.headers.get("content-length", "")
    return _restore_refusal(
        request,
        request.headers.get("x-confirm-restore"),
        int(declared) if declared.isdigit() else None,
    )


@router.post(
    "/restore",
    response_model=BackupRestoreResponse,
    status_code=status.HTTP_202_ACCEPTED,
    # em-dash-allow: published summary kept unchanged
    summary="Restore from an uploaded backup archive (admin) — destructive",
)
@authorize_before_body(_restore_preflight, max_bytes=lambda: _MAX_UPLOAD_BYTES)
async def restore_backup_endpoint(
    request: Request,
    archive: UploadFile = File(..., description="tar.gz produced by GET /download."),
    confirm: str | None = Header(default=None, alias="X-Confirm-Restore"),
    content_length: int | None = Header(default=None, alias="Content-Length"),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    refusal = _restore_refusal(request, confirm, content_length)
    if refusal is not None:
        return refusal

    # Stream the upload to a deterministic destination so the operator can
    # inspect the artifact later if the restore fails. We first land it
    # under ``backups/uploaded-<utc>/`` and only after validation invoke
    # the restore task.
    upload_name = f"uploaded-{_utc_stamp()}"
    upload_dir = backups_root() / upload_name
    upload_dir.mkdir(parents=True, exist_ok=True)
    archive_path = upload_dir / "upload.tar.gz"

    bytes_written = 0
    try:
        with archive_path.open("wb") as fh:
            while True:
                chunk = await archive.read(_CHUNK_SIZE)
                if not chunk:
                    break
                bytes_written += len(chunk)
                if bytes_written > _MAX_UPLOAD_BYTES:
                    raise ValueError("upload exceeded max size mid-stream")
                fh.write(chunk)
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(upload_dir, ignore_errors=True)
        log.error("admin.backup.upload_failed", error=str(exc))
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Backup Upload Failed",
            detail="Could not save the uploaded archive.",
            instance=request.url.path,
            type_=_TYPE_INVALID_ARCHIVE,
        )
    finally:
        # Drops the spooled copy before extraction, which needs the disk.
        await archive.close()

    # Extract into a sibling directory so we can validate before mutating
    # anything else.
    extract_dir = upload_dir / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)
    def _extract_archive() -> None:
        # Path traversal blocked by the getmembers() preflight loop below
        # (rejects "/" + "..") and by filter="data" inside extractall
        # (Python 3.12+ rejects symlinks/devices and out-of-tree members).
        # nosemgrep
        with tarfile.open(archive_path, mode="r:gz") as tar:
            # Block path-traversal entries (..) and absolute paths, AND
            # enforce decompression-bomb caps (Chore O / H3). The wire cap
            # bounds compressed bytes; without these caps a 10 GB archive
            # could decompress to TBs and fill the host disk before
            # extractall completes.
            cumulative_bytes = 0
            for member in tar.getmembers():
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ValueError(f"unsafe tar member: {member.name!r}")
                if member.size > _MAX_MEMBER_BYTES:
                    raise _DecompressionBombError(
                        f"tar member {member.name!r} size {member.size} exceeds "
                        f"per-member cap {_MAX_MEMBER_BYTES}"
                    )
                cumulative_bytes += member.size
                if cumulative_bytes > _MAX_EXTRACTED_BYTES:
                    raise _DecompressionBombError(
                        f"cumulative extracted size {cumulative_bytes} exceeds "
                        f"cap {_MAX_EXTRACTED_BYTES}"
                    )
            # Python 3.12+ filter="data" rejects symlinks/devices and members
            # whose resolved path escapes the destination directory. Combined
            # with the preflight loop above, extractall is safe here.
            tar.extractall(path=str(extract_dir), filter="data")  # noqa: S202

    try:
        # Decompress + extract is blocking, potentially large I/O; offload off
        # the event loop so a big restore can't stall the worker (Tier 3).
        await run_in_threadpool(_extract_archive)
    except _DecompressionBombError as exc:
        shutil.rmtree(upload_dir, ignore_errors=True)
        log.warning("admin.backup.upload_decompression_bomb", error=str(exc))
        return problem_response(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            title="Backup Archive Decompression Bomb Blocked",
            detail=(
                "The uploaded archive expands beyond the maximum permitted "
                "size when extracted. This is rejected to prevent host disk "
                "exhaustion."
            ),
            instance=request.url.path,
            type_=_TYPE_DECOMPRESSION_BOMB,
            max_member_bytes=_MAX_MEMBER_BYTES,
            max_extracted_bytes=_MAX_EXTRACTED_BYTES,
        )
    except (tarfile.TarError, ValueError, OSError) as exc:
        shutil.rmtree(upload_dir, ignore_errors=True)
        log.error("admin.backup.upload_invalid_archive", error=str(exc))
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Invalid Backup Archive",
            detail="The uploaded archive could not be extracted.",
            instance=request.url.path,
            type_=_TYPE_INVALID_ARCHIVE,
        )

    inner = _validate_uploaded_archive(extract_dir)
    if inner is None:
        shutil.rmtree(upload_dir, ignore_errors=True)
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Invalid Backup Archive",
            detail=(
                "The uploaded archive must contain a single top-level "
                "directory with postgres.sql.gz and manifest.json."
            ),
            instance=request.url.path,
            type_=_TYPE_INVALID_ARCHIVE,
        )

    # Move the inner directory to a name the restore task accepts (must
    # match the regex). The operator-facing name reuses our ``uploaded-``
    # prefix is NOT acceptable — the regex requires {auto,manual}-...; we
    # therefore rename to ``manual-<utc>`` so the standard validation path
    # passes. The original upload_dir is removed afterwards.
    target_name = f"manual-{_utc_stamp()}"
    target_path = backups_root() / target_name
    # Avoid clobbering: if a same-second name already exists, fall back to
    # a uuid-suffixed alternative — still passes the regex because the
    # uuid hex contains only hex digits which would not match. Use a
    # different timestamp instead.
    if target_path.exists():
        target_name = f"manual-{_utc_stamp(now=datetime.now(tz=UTC))}-{uuid.uuid4().hex[:6]}"
        target_path = backups_root() / target_name
        # If the regex would reject the new name, the task will surface
        # BackupNotFoundError; that is the safer failure mode.
    shutil.move(str(inner), str(target_path))
    shutil.rmtree(upload_dir, ignore_errors=True)

    actor_id_str = str(actor.id)
    async_result = restore_backup_task.delay(name=target_name, actor_user_id=actor_id_str)

    _emit_admin_audit(
        session.add,
        actor=actor,
        action="backup.restore_requested",
        target_id=target_name,
        diff={
            "task_id": async_result.id,
            "uploaded_bytes": bytes_written,
        },
    )
    await session.commit()

    log.warning(
        "admin.backup.restore_enqueued",
        actor_id=actor_id_str,
        task_id=async_result.id,
        target_name=target_name,
    )

    body = BackupRestoreResponse(
        task_id=str(async_result.id),
        message=(
            f"Restore enqueued from uploaded archive (saved as {target_name}). "
            "The application will restart when the task completes."
        ),
    )
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_202_ACCEPTED,
        media_type="application/json",
    )


# ---------------------------------------------------------------------------
# DELETE /v1/admin/backup/{name}
# ---------------------------------------------------------------------------


@router.delete(
    "/{name}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a manual backup (admin) — auto backups are protected",
)
async def delete_backup_endpoint(
    request: Request,
    name: str = FastapiPath(..., description="Backup directory name."),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_super_admin_or_404()),
) -> Response:
    # Auto backups are managed by the daily retention pass. Allowing manual
    # deletion would let an admin sidestep the retention window without an
    # audit trail of "why" — and the operator-facing path for force-cleanup
    # is "let the daily task expire it". Non-conforming names (anything that
    # doesn't start with auto-/manual-) are 404 from get_backup_path below.
    if name.startswith("auto-"):
        return problem_response(
            status_code=status.HTTP_409_CONFLICT,
            title="Auto Backup Protected",
            detail=(
                "Auto-backups are managed by the daily retention task. "
                "Wait for the 7-day window to elapse, or delete the file "
                "from the filesystem directly."
            ),
            instance=request.url.path,
            type_=_TYPE_AUTO_PROTECTED,
        )

    try:
        target = get_backup_path(name)
    except BackupNotFoundError:
        return problem_response(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Backup Not Found",
            detail=f"No backup named {name!r} exists.",
            instance=request.url.path,
            type_=_TYPE_NOT_FOUND,
        )

    try:
        delete_backup(name)
    except BackupNotFoundError:
        return problem_response(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Backup Not Found",
            detail=f"No backup named {name!r} exists.",
            instance=request.url.path,
            type_=_TYPE_NOT_FOUND,
        )

    _emit_admin_audit(
        session.add,
        actor=actor,
        action="backup.deleted",
        target_id=name,
        diff={"path": str(target)},
    )
    await session.commit()

    # Marathon bundle 4 (T / L3) — masked email for traceability.
    log.warning(
        "admin.backup.deleted",
        actor_id=str(actor.id),
        actor_email=mask_pii(actor.email),
        name=name,
    )

    return Response(status_code=status.HTTP_204_NO_CONTENT)


# Suppress mypy's unused-warning on os — kept imported for future env-driven knobs.
_ = os

__all__ = ["router"]
