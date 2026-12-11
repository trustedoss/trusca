# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Shared harness for the security_check processing tests.

Rows and files are made the way the upload leaves them: a committed ``queued``
run plus the gzip of the exact document bytes under ``incoming/``. Every read
goes through a session of its own, so only committed state is seen.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    AuditLog,
    SecurityCheckResult,
    SecurityCheckRun,
    SecurityFinding,
)
from services import security_check_files as files
from services.security_check_ingest_service import AUDIT_REQUEST_ID
from tasks.security_check_ingest import run_ingest


def seed_upload(
    project_id: uuid.UUID,
    data: bytes,
    *,
    check_type: str = "sast",
    reasons: tuple[str, ...] = (),
    executed_at: datetime | None = None,
    received_at: datetime | None = None,
    write_file: bool = True,
    **columns: Any,
) -> uuid.UUID:
    """A ``queued`` run whose API-stage reason codes are ``reasons``."""
    run_id = uuid.uuid4()
    values: dict[str, Any] = {
        "id": run_id,
        "project_id": project_id,
        "check_type": check_type,
        "source": "sarif_upload",
        "processing_status": "queued",
        "baseline_ineligible_reasons": list(reasons),
        "document_sha256": hashlib.sha256(data).hexdigest(),
        "document_bytes": len(data),
        "ingest_task_id": str(uuid.uuid4()),
        "executed_at": executed_at,
    }
    if received_at is not None:
        values["received_at"] = received_at
    values.update(columns)
    with sync_session_scope() as session:
        session.add(SecurityCheckRun(**values))
        session.commit()
    if write_file:
        write_original(run_id, data)
    return run_id


def write_original(run_id: uuid.UUID, data: bytes) -> Path:
    path = files.incoming_document_path(run_id)
    with files.atomic_file(path) as handle:
        handle.write(gzip.compress(data, mtime=0))
    return path


def ingest_run(run_id: uuid.UUID) -> dict[str, Any]:
    return run_ingest(run_id)


async def ingest_async(run_id: uuid.UUID) -> dict[str, Any]:
    return await asyncio.to_thread(ingest_run, run_id)


def get_run(run_id: uuid.UUID) -> SecurityCheckRun:
    with sync_session_scope() as session:
        run = session.get(SecurityCheckRun, run_id)
        assert run is not None
        session.expunge(run)
        return run


def set_run(run_id: uuid.UUID, **values: Any) -> None:
    """Direct column writes, ``updated_at`` included when given."""
    with sync_session_scope() as session:
        session.execute(
            SecurityCheckRun.__table__.update()  # type: ignore[attr-defined]
            .where(SecurityCheckRun.__table__.c.id == run_id)
            .values(**values)
        )
        session.commit()


def age_run(run_id: uuid.UUID, *, minutes: float, column: str = "updated_at") -> None:
    """Move a timestamp into the past by the database's own clock."""
    assert column in ("updated_at", "processing_started_at")
    with sync_session_scope() as session:
        session.execute(
            text(
                f"UPDATE security_check_runs SET {column} = now() - make_interval("  # noqa: S608
                "secs => :seconds) WHERE id = :id"
            ),
            {"seconds": minutes * 60, "id": run_id},
        )
        session.commit()


def _rows(session: Session, statement: Any) -> list[Any]:
    rows = list(session.execute(statement).scalars())
    for row in rows:
        session.expunge(row)
    return rows


def results_of(run_id: uuid.UUID) -> list[SecurityCheckResult]:
    with sync_session_scope() as session:
        return _rows(
            session, select(SecurityCheckResult).where(SecurityCheckResult.run_id == run_id)
        )


def findings_of(project_id: uuid.UUID) -> list[SecurityFinding]:
    with sync_session_scope() as session:
        return _rows(
            session,
            select(SecurityFinding)
            .where(SecurityFinding.project_id == project_id)
            .order_by(SecurityFinding.fingerprint),
        )


def processing_audits(run_id: uuid.UUID) -> list[AuditLog]:
    with sync_session_scope() as session:
        return _rows(
            session,
            select(AuditLog).where(
                AuditLog.target_id == str(run_id), AuditLog.request_id == AUDIT_REQUEST_ID
            ),
        )


def original_exists(run_id: uuid.UUID) -> bool:
    return files.incoming_document_path(run_id).exists()


def workspace_files(root: Path) -> list[str]:
    base = root / "security-checks"
    return sorted(str(p.relative_to(base)) for p in base.rglob("*") if p.is_file())
