# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""SARIF upload for the security checks (upload contract version 1).

``POST /v1/projects/{project_id}/security-checks/sarif``

NOT REGISTERED in the application yet. Nothing processes an accepted run until
the normalizer, its queue and its workers exist; the step that connects them
adds ``include_router``. Until then only tests mount this router.

Response order (contract 3.2): authentication (401), read-only key (403),
project visibility (404), role (403), rate limit (429), then the body: size
(413), media type (415), content (422), then state (409). The first five finish
before one byte of the body is read, which is why this route takes only
``Request``.

Server capacity is judged at the rate limit's position: after it, the disk
guard (503) and the in-progress caps (429 for the caller's own, 503 for the
process). A body that arrives too slowly is 408. A project whose processing
backlog is full gets 503 for a new run, after the state checks.

Declaring ``Form`` or ``File`` would make FastAPI read the whole body before
any dependency runs.
"""

from __future__ import annotations

import uuid

import structlog
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import ClientDisconnect

from core.config import security_check_document_max_bytes, security_check_upload_max_bytes
from core.db import get_db
from core.errors import problem_response
from core.security_check_auth import (
    reauthenticate_uploader,
    require_security_check_uploader,
    still_sees_project,
)
from models.security_check_vocab import BASELINE_INELIGIBLE_API_REASONS
from schemas.security_check import SecurityCheckUploadAccepted
from services.security_check_access import Uploader, authorize_upload, principal_key
from services.security_check_capacity import bounded_chunks, run_in_parser, upload_slots
from services.security_check_errors import (
    SecurityCheckUploadError,
    UploadPayloadTooLarge,
    UploadRateLimited,
    UploadRoleInsufficient,
)
from services.security_check_multipart import (
    ParsedUpload,
    SarifUploadParser,
    boundary_from_content_type,
)
from services.security_check_rejections import record_upload_rejection
from services.security_check_upload_service import (
    UploadOutcome,
    accept_upload,
    enforce_upload_disk_guard,
    enforce_upload_rate_limit,
    should_record_rate_limit_rejection,
)

log = structlog.get_logger("security_check.api")

router = APIRouter(prefix="/v1", tags=["security-checks"])

#: The body is read by hand, so the schema has to be written out.
_REQUEST_BODY_SCHEMA = {
    "required": True,
    "content": {
        "multipart/form-data": {
            "schema": {
                "type": "object",
                "required": ["check_type", "sarif"],
                "properties": {
                    "check_type": {"type": "string"},
                    "scan_target": {"type": "string"},
                    "commit_sha": {"type": "string"},
                    "executed_at": {"type": "string", "format": "date-time"},
                    "trigger": {"type": "string"},
                    "run_key": {"type": "string"},
                    "ref": {"type": "string"},
                    "ci_run_url": {"type": "string"},
                    "reported_outcome": {"type": "string"},
                    "sarif": {
                        "type": "string",
                        "format": "binary",
                        "description": "SARIF 2.1.0, optionally gzip. Send it last.",
                    },
                },
            }
        }
    },
}


async def _read_upload(request: Request) -> ParsedUpload:
    """Stream the body through the parser, stopping at the first refusal."""
    limit = security_check_upload_max_bytes()
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise UploadPayloadTooLarge("upload_bytes", limit)
    parser = SarifUploadParser(
        boundary_from_content_type(request.headers.get("content-type")),
        max_document_bytes=security_check_document_max_bytes(),
    )
    received = 0
    async for chunk in bounded_chunks(request.stream()):
        received += len(chunk)
        if received > limit:
            raise UploadPayloadTooLarge("upload_bytes", limit)
        if chunk:
            # Decompression, hashing and scanning are CPU work.
            await run_in_parser(parser.feed, chunk)
    return await run_in_parser(parser.finish)


def _response_body(outcome: UploadOutcome) -> SecurityCheckUploadAccepted:
    run = outcome.run
    # After processing, the row also holds normalizer codes; this response
    # carries only the ones decided on arrival.
    reasons = [
        code for code in run.baseline_ineligible_reasons if code in BASELINE_INELIGIBLE_API_REASONS
    ]
    return SecurityCheckUploadAccepted(
        run_id=run.id,
        replayed=outcome.replayed,
        processing_status=run.processing_status,
        baseline_designated=(
            run.baseline_designation_id is not None and "designation_invalid" not in reasons
        ),
        baseline_ineligible_reasons=reasons,
        ignored_fields=list(outcome.ignored_fields),
        status_url=f"/v1/security-check-runs/{run.id}",
    )


async def _refuse(
    request: Request,
    session: AsyncSession,
    uploader: Uploader,
    visible_project_id: uuid.UUID | None,
    exc: SecurityCheckUploadError,
) -> JSONResponse:
    """Count the refusal (4xx only) and answer with problem+json."""
    log.warning(
        "security_check.upload.refused",
        status_code=exc.status_code,
        problem_type=exc.type_uri,
        api_key_id=str(uploader.key.id) if uploader.key else None,
    )
    if 400 <= exc.status_code < 500 and (
        not isinstance(exc, UploadRateLimited) or await should_record_rate_limit_rejection(uploader)
    ):
        if isinstance(exc, UploadRoleInsufficient):
            # Raised by the authorization that just ran, so it is current.
            visible_project_id = exc.visible_project_id
        elif visible_project_id is not None and not await still_sees_project(
            request, session, uploader, visible_project_id
        ):
            visible_project_id = None
        await record_upload_rejection(
            session,
            api_key_id=uploader.key.id if uploader.key else None,
            user_id=uploader.user.id,
            project_id=visible_project_id,
            status_code=exc.status_code,
            problem_type=exc.type_uri,
        )
    response = problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=exc.detail,
        instance=request.url.path,
        type_=exc.type_uri,
        **exc.extensions,
    )
    response.headers.update(exc.headers)
    return response


@router.post(
    "/projects/{project_id}/security-checks/sarif",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=SecurityCheckUploadAccepted,
    responses={
        200: {
            "model": SecurityCheckUploadAccepted,
            "description": "The same run_key and document were already accepted.",
        }
    },
    openapi_extra={"requestBody": _REQUEST_BODY_SCHEMA},
    summary="Upload a SARIF result of one security check",
)
async def upload_security_check_sarif(
    project_id: uuid.UUID,
    request: Request,
    uploader: Uploader = Depends(require_security_check_uploader),
    session: AsyncSession = Depends(get_db),
) -> JSONResponse:
    # Set once authorization has passed: from then on a refusal may name the
    # project in its counter.
    visible_project_id: uuid.UUID | None = None
    try:
        await authorize_upload(session, uploader, project_id)
        visible_project_id = project_id
        await enforce_upload_rate_limit(uploader)
        await enforce_upload_disk_guard()
        # Held until the document is on disk: the parsed copy lives that long.
        with upload_slots.hold(principal_key(uploader)):
            # The caller decides how long the body takes. Hand the database
            # connection back to the pool before waiting for it.
            await session.commit()

            upload = await _read_upload(request)

            uploader = await reauthenticate_uploader(request, session, uploader)
            access = await authorize_upload(session, uploader, project_id)
            # DISPATCH POINT: the processing step enqueues the normalizer here,
            # after the commit inside accept_upload, when the run is new.
            outcome = await accept_upload(session, access, upload)
    except SecurityCheckUploadError as exc:
        return await _refuse(request, session, uploader, visible_project_id, exc)
    except ClientDisconnect:
        log.info("security_check.upload.client_disconnected")
        return problem_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Client Disconnected",
            detail="the request body was not received completely",
            instance=request.url.path,
        )

    return JSONResponse(
        _response_body(outcome).model_dump(mode="json"),
        status_code=status.HTTP_200_OK if outcome.replayed else status.HTTP_202_ACCEPTED,
    )


__all__ = ["router"]
