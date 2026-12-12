# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/projects/{project_id}/evidence/iso-18974``, viewer.

For each ISO/IEC 18974 item of the catalog, whether the portal keeps records
for this project and where they are. Not a certification; the response says so.

Takes a signed-in user's token only, like the rest of the project-side
security check API. A project the caller cannot see answers 404 exactly as a
missing one does. Rate limited per user like the dashboard routes, since
it reads the same aggregates for one project.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1.security_check_projects import _described, _problem
from core.config import api_read_rate_limit
from core.db import get_db
from core.ratelimit import _authenticated_user_key, limiter
from core.security import CurrentUser, require_role
from schemas.iso18974_evidence import ProjectEvidence
from services.iso18974_evidence_service import project_evidence
from services.security_check_project_access import VIEW_MIN_ROLE, authorize_project
from services.security_check_project_errors import SecurityCheckProblem

router = APIRouter(prefix="/v1/projects/{project_id}/evidence", tags=["security-checks"])


@router.get(
    "/iso-18974",
    response_model=ProjectEvidence,
    summary="ISO/IEC 18974 evidence of a project",
    responses={404: _described("The project does not exist or is not visible to the caller.")},
)
@limiter.limit(api_read_rate_limit, key_func=_authenticated_user_key)
async def get_project_evidence(
    project_id: uuid.UUID,
    request: Request,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role(VIEW_MIN_ROLE)),
) -> ProjectEvidence | JSONResponse:
    try:
        access = await authorize_project(session, actor, project_id, minimum_role=VIEW_MIN_ROLE)
        return await project_evidence(session, access.project)
    except SecurityCheckProblem as exc:
        return _problem(request, exc)
