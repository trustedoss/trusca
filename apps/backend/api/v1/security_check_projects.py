# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Project-side security check API.

``GET    /v1/projects/{project_id}/security-checks``                          viewer
``GET    /v1/projects/{project_id}/security-checks/runs``                     viewer
``GET    /v1/projects/{project_id}/security-checks/runs/{run_id}/rules``      viewer
``GET    /v1/projects/{project_id}/security-checks/runs/{run_id}/document``   developer
``GET    /v1/projects/{project_id}/security-checks/upload-keys``              developer
``GET    /v1/projects/{project_id}/security-checks/{check_type}/baseline-keys``     developer
``POST   /v1/projects/{project_id}/security-checks/{check_type}/baseline-keys``     group_admin
``POST   .../security-checks/{check_type}/baseline-keys/{id}/revoke``              group_admin
``PUT    /v1/projects/{project_id}/security-checks/{check_type}/settings``          group_admin

These take a signed-in user's token only. An API key is what a CI job holds,
and a CI job must not be able to make its own key the one whose uploads count
as evidence.

Every route has two gates: ``require_role`` sets the floor, and
``authorize_project`` judges the role on this project (404 when the project is
not visible, then 403). Resource and state answers (404, 409, 422) come after
both.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from core.db import get_db
from core.errors import problem_response
from core.openapi import PROBLEM_SCHEMA_NAME
from core.pagination import Page, PageParams
from core.security import CurrentUser, require_role
from schemas.security_check_read import (
    BaselineKeyCreate,
    BaselineKeyRead,
    BaselineKeyRevoke,
    CheckType,
    ProjectSecuritySummary,
    RuleCount,
    RunPage,
    SecurityCheckSettingRead,
    SecurityCheckSettingUpdate,
    Trigger,
    UploadKeyList,
)
from services import security_check_baseline_service as baseline
from services import security_check_read_service as reads
from services import security_check_settings_service as settings
from services.security_check_project_access import (
    EVIDENCE_MIN_ROLE,
    MANAGE_MIN_ROLE,
    VIEW_MIN_ROLE,
    authorize_project,
)
from services.security_check_project_errors import SecurityCheckProblem

router = APIRouter(prefix="/v1/projects/{project_id}/security-checks", tags=["security-checks"])

_RUN_LIMIT_DEFAULT = 50
_RUN_LIMIT_MAX = 100


def _problem(request: Request, exc: SecurityCheckProblem) -> JSONResponse:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=exc.detail,
        instance=request.url.path,
        type_=exc.type_uri,
        **exc.extensions,
    )


def _described(description: str) -> dict[str, Any]:
    return {
        "description": description,
        "content": {
            "application/problem+json": {
                "schema": {"$ref": f"#/components/schemas/{PROBLEM_SCHEMA_NAME}"}
            }
        },
    }


@router.get(
    "",
    response_model=ProjectSecuritySummary,
    summary="State of the six security checks of a project",
)
async def get_security_summary(
    project_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> ProjectSecuritySummary | JSONResponse:
    try:
        access = await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
        return await reads.project_summary(session, access.project)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/runs",
    response_model=RunPage,
    summary="Run history of a project's security checks, newest first",
)
async def list_security_check_runs(
    project_id: uuid.UUID,
    request: Request,
    check_type: CheckType | None = Query(default=None),
    ref: str | None = Query(default=None, max_length=255),
    trigger: Trigger | None = Query(default=None),
    baseline_eligible: bool | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=512),
    limit: int = Query(default=_RUN_LIMIT_DEFAULT, ge=1, le=_RUN_LIMIT_MAX),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> RunPage | JSONResponse:
    try:
        await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
        return await reads.list_runs(
            session,
            project_id,
            limit=limit,
            cursor=cursor,
            check_type=check_type,
            ref=ref,
            trigger=trigger,
            baseline_eligible=baseline_eligible,
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/runs/{run_id}/rules",
    response_model=Page[RuleCount],
    summary="Result counts by rule in one run",
)
async def list_run_rule_counts(
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    request: Request,
    params: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> Page[RuleCount] | JSONResponse:
    try:
        await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
        items, total = await reads.rule_counts(session, project_id, run_id, params)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)
    return Page[RuleCount].of(items, total=total, params=params)


@router.get(
    "/runs/{run_id}/document",
    response_class=Response,
    summary="Download the cleaned SARIF copy of one run",
    responses={
        200: {
            "description": (
                "The cleaned copy, gzip compressed, verified against its stored "
                "SHA-256 (also in `X-Document-SHA256`)."
            ),
            "content": {"application/gzip": {"schema": {"type": "string", "format": "binary"}}},
        },
        404: _described("No such run, or the run keeps no cleaned copy."),
        500: _described("The stored copy failed its integrity check and was not sent."),
    },
)
async def download_run_document(
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(EVIDENCE_MIN_ROLE)),
) -> Response:
    try:
        await authorize_project(session, actor, project_id, minimum_role=EVIDENCE_MIN_ROLE)
        run, data = await reads.cleaned_document(session, project_id, run_id)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)
    # Every part of the file name comes from the server: a check type that a
    # CHECK constraint limits to six words, and the run's own UUID. Nothing a
    # caller or a document said reaches a header.
    filename = f"security-check-{run.check_type}-{run.id}.sarif.gz"
    return Response(
        content=data,
        media_type="application/gzip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
            "X-Document-SHA256": str(run.cleaned_document_sha256),
        },
    )


@router.get(
    "/upload-keys",
    response_model=UploadKeyList,
    summary="API keys that could upload to a project, and why they were refused",
)
async def list_security_check_upload_keys(
    project_id: uuid.UUID,
    request: Request,
    limit: int = Query(
        default=reads.UPLOAD_KEY_DEFAULT_LIMIT, ge=1, le=reads.UPLOAD_KEY_MAX_LIMIT
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(EVIDENCE_MIN_ROLE)),
) -> UploadKeyList | JSONResponse:
    try:
        access = await authorize_project(
            session, actor, project_id, minimum_role=EVIDENCE_MIN_ROLE
        )
        return await reads.list_upload_keys(session, actor, access.project, limit=limit)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.get(
    "/{check_type}/baseline-keys",
    response_model=Page[BaselineKeyRead],
    summary="Baseline upload keys of one check, revoked ones included",
)
async def list_baseline_keys(
    project_id: uuid.UUID,
    check_type: CheckType,
    request: Request,
    params: PageParams = Depends(),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(EVIDENCE_MIN_ROLE)),
) -> Page[BaselineKeyRead] | JSONResponse:
    try:
        access = await authorize_project(
            session, actor, project_id, minimum_role=EVIDENCE_MIN_ROLE
        )
        items, total = await baseline.list_designations(
            session, access.project, check_type, params
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)
    return Page[BaselineKeyRead].of(items, total=total, params=params)


@router.post(
    "/{check_type}/baseline-keys",
    response_model=BaselineKeyRead,
    status_code=status.HTTP_201_CREATED,
    summary="Designate or replace a baseline upload key",
    responses={
        404: _described("Project, API key or the designation to replace not found."),
        409: _described(
            "The project is archived, the key is already designated for this check, "
            "or the designation to replace was already revoked."
        ),
        422: _described("A declaration is false, or the key does not qualify."),
    },
)
async def create_baseline_key(
    project_id: uuid.UUID,
    check_type: CheckType,
    payload: BaselineKeyCreate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(MANAGE_MIN_ROLE)),
) -> BaselineKeyRead | JSONResponse:
    try:
        access = await authorize_project(session, actor, project_id, minimum_role=MANAGE_MIN_ROLE)
        return await baseline.designate(session, actor, access.project, check_type, payload)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


@router.post(
    "/{check_type}/baseline-keys/{designation_id}/revoke",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    summary="Revoke a baseline upload key designation",
    responses={409: _described("The designation was already revoked.")},
)
async def revoke_baseline_key(
    project_id: uuid.UUID,
    check_type: CheckType,
    designation_id: uuid.UUID,
    payload: BaselineKeyRevoke,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(MANAGE_MIN_ROLE)),
) -> Response:
    try:
        access = await authorize_project(session, actor, project_id, minimum_role=MANAGE_MIN_ROLE)
        await baseline.revoke_designation(
            session, actor, access.project, check_type, designation_id, note=payload.reason
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put(
    "/{check_type}/settings",
    response_model=SecurityCheckSettingRead,
    summary="Declare a check not applicable to a project, or withdraw it",
    responses={
        409: _described("The project is archived."),
        422: _described("Secret detection and SCA always apply, or the body is invalid."),
    },
)
async def set_check_applicability(
    project_id: uuid.UUID,
    check_type: CheckType,
    payload: SecurityCheckSettingUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(MANAGE_MIN_ROLE)),
) -> SecurityCheckSettingRead | JSONResponse:
    try:
        access = await authorize_project(session, actor, project_id, minimum_role=MANAGE_MIN_ROLE)
        return await settings.set_applicability(
            session, actor, access.project, check_type, payload
        )
    except SecurityCheckProblem as exc:
        return _problem(request, exc)


__all__ = ["router"]
