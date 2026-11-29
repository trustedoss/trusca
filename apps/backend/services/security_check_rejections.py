# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Hourly counters of refused uploads (upload contract 3.4, decision D1-13).

A refused upload leaves no run row, and "no run" later reads as "the pipeline
did not run". These counters are what lets the CI integration and API key
screens tell the two apart.

What is recorded: who (the API key, or the user for a JWT), the status code,
the problem type, and the hour. ``project_id`` is set only when the principal
can see the project, so a hidden 404 never records which project was asked
for. Request bodies and headers are never stored. Rejections of expired,
revoked or wrong keys are not recorded at all: they never reach this module,
because nothing proves the caller holds the key.

Recording never changes the response. A failure is logged and dropped.
"""

from __future__ import annotations

import uuid

import structlog
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from models import SecurityCheckUploadRejection

log = structlog.get_logger("security_check.rejections")

_BUCKET_CONSTRAINT = "uq_security_check_upload_rejections_bucket"


async def record_upload_rejection(
    session: AsyncSession,
    *,
    api_key_id: uuid.UUID | None,
    user_id: uuid.UUID | None,
    project_id: uuid.UUID | None,
    status_code: int,
    problem_type: str,
) -> None:
    """Count one refusal and commit it.

    Exactly one of ``api_key_id`` and ``user_id`` identifies the principal;
    the key wins when both are given. Whatever the session had pending is
    rolled back first: the request is being refused, so nothing else it
    started may be committed along with the counter.
    """
    if api_key_id is not None:
        user_id = None
    if status_code in (401, 404):
        project_id = None
    try:
        await session.rollback()
        statement = pg_insert(SecurityCheckUploadRejection).values(
            id=uuid.uuid4(),
            api_key_id=api_key_id,
            user_id=user_id,
            project_id=project_id,
            status_code=status_code,
            problem_type=problem_type,
            bucket_start=func.date_trunc("hour", func.now(), "UTC"),
            rejected_count=1,
            last_rejected_at=func.now(),
        )
        statement = statement.on_conflict_do_update(
            constraint=_BUCKET_CONSTRAINT,
            set_={
                "rejected_count": SecurityCheckUploadRejection.rejected_count + 1,
                "last_rejected_at": func.now(),
            },
        )
        await session.execute(statement)
        await session.commit()
    except Exception as exc:  # noqa: BLE001 - bookkeeping must not alter the response
        await session.rollback()
        # The message of a database error can quote values; log its type only.
        log.error(
            "security_check.rejection_record_failed",
            status_code=status_code,
            problem_type=problem_type,
            error_type=type(exc).__name__,
        )


__all__ = ["record_upload_rejection"]
