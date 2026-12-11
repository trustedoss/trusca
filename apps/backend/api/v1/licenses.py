# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Licenses API — Phase 3 PR #12 (Licenses tab + drawer).

Two read-only endpoints:

  GET /v1/projects/{project_id}/licenses     List per-license rows + distribution
  GET /v1/license_findings/{finding_id}      Drawer detail (license + ORT match)

Why read-only?
--------------
License findings carry no analyst workflow. ORT's ruleset is the authoritative
classifier — categories (allowed / conditional / forbidden / unknown) and
kinds (declared / concluded / detected) are produced by the scan pipeline and
are immutable once persisted. There is no PATCH counterpart in this PR.

Cross-team policy
-----------------
- List endpoint: 403 on cross-team. Existence of a project is not a secret
  across teams (PR #10 pattern; mirrors /vulnerabilities).
- Detail endpoint: 404 on cross-team. license_findings rows are keyed by an
  opaque UUID, so we existence-hide cross-team reads to avoid leaking that
  a given id is in use elsewhere (PR #11 pattern).

All 4xx/5xx responses are RFC 7807 ``application/problem+json``.
"""

from __future__ import annotations

import uuid

import structlog
from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from api.v1._csv_export_response import csv_stream_response
from api.v1._snapshot_anchor import snapshot_anchor
from core.config import csv_export_rate_limit
from core.db import get_db
from core.errors import problem_response
from core.ratelimit import _authenticated_user_key, limiter
from core.security import CurrentUser, require_role
from schemas.license_detail import (
    AffectedComponentByLicense,
    ConflictSummary,
    LicenseDetailResponse,
    LicenseDistribution,
    LicenseListItem,
    LicenseListResponse,
)
from services.license_service import (
    LicenseError,
    get_license_finding_detail,
    list_project_licenses,
)
from services.project_service import ProjectError
from services.scan_resolution import SnapshotScanNotFound
from services.table_export_service import stream_licenses_csv

router = APIRouter(prefix="/v1", tags=["licenses"])
log = structlog.get_logger("licenses.api")


# ---------------------------------------------------------------------------
# Error translation helper
# ---------------------------------------------------------------------------


def _problem_for_license_error(
    request: Request,
    exc: ProjectError,
) -> Response:
    """Convert a license/project domain exception into a Problem Details response."""
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


def _problem_for_snapshot_not_found(request: Request) -> Response:
    """RFC 7807 404 for an unresolvable ``?scan_id=`` snapshot anchor (feature #28).

    Existence-hide: uniform detail whether the scan is nonexistent, in another
    project (IDOR probe), or not succeeded.
    """
    return problem_response(
        status_code=status.HTTP_404_NOT_FOUND,
        title="Scan Snapshot Not Found",
        detail="No succeeded scan with that id exists for this project.",
        instance=request.url.path,
    )


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/licenses
# ---------------------------------------------------------------------------


@router.get(
    "/projects/{project_id}/licenses",
    response_model=LicenseListResponse,
    summary="Per-license rows + category distribution for the project's latest scan",
)
async def list_project_licenses_endpoint(
    request: Request,
    project_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    category: list[str] | None = Query(default=None),
    kind: list[str] | None = Query(default=None),
    search: str | None = Query(default=None, max_length=255),
    sort: str = Query(
        default="category",
        pattern=r"^(category|name|spdx_id|affected_count)$",
    ),
    order: str = Query(default="desc", pattern=r"^(asc|desc)$"),
    review_flag: str | None = Query(
        default=None,
        pattern=r"^(behavioral_use|non_commercial)$",
        description=(
            "Filter to licenses carrying an AI review flag (Phase D). "
            "behavioral_use = RAIL/Llama/Gemma/Falcon community licenses; "
            "non_commercial = CC-BY-NC…. Omit to list all licenses."
        ),
    ),
    conflict: str | None = Query(
        default=None,
        pattern=r"^(compatible|conditional|incompatible|unknown)$",
        description=(
            "Filter to licenses carrying this outbound-conflict verdict (gap "
            "#27). Matches nothing when the project declares no outbound "
            "license, since nothing is assessed without one. Omit to list all."
        ),
    ),
    scan_id: uuid.UUID | None = Depends(snapshot_anchor),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        (
            items,
            distribution,
            total,
            declared_license,
            conflict_summary,
        ) = await list_project_licenses(
            session,
            project_id=project_id,
            actor=actor,
            limit=limit,
            offset=offset,
            categories=category,
            kinds=kind,
            search=search,
            sort=sort,
            order=order,
            review_flag=review_flag,
            conflict=conflict,
            snapshot_scan_id=scan_id,
        )
    except SnapshotScanNotFound:
        return _problem_for_snapshot_not_found(request)
    except (LicenseError, ProjectError) as exc:
        return _problem_for_license_error(request, exc)

    body = LicenseListResponse(
        items=[LicenseListItem.model_validate(item) for item in items],
        distribution=LicenseDistribution(**distribution),
        total=total,
        declared_license=declared_license,
        conflict_summary=(
            ConflictSummary(**conflict_summary) if conflict_summary is not None else None
        ),
    )
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/licenses/export.csv  (D9, N20)
# ---------------------------------------------------------------------------


@router.get(
    "/projects/{project_id}/licenses/export.csv",
    response_class=StreamingResponse,
    summary="The filtered license list as CSV",
)
@limiter.limit(csv_export_rate_limit, key_func=_authenticated_user_key)
async def export_project_licenses_csv_endpoint(
    request: Request,
    project_id: uuid.UUID,
    category: list[str] | None = Query(default=None),
    kind: list[str] | None = Query(default=None),
    search: str | None = Query(default=None, max_length=255),
    sort: str = Query(default="category", pattern=r"^(category|name|spdx_id|affected_count)$"),
    order: str = Query(default="desc", pattern=r"^(asc|desc)$"),
    review_flag: str | None = Query(default=None, pattern=r"^(behavioral_use|non_commercial)$"),
    conflict: str | None = Query(
        default=None, pattern=r"^(compatible|conditional|incompatible|unknown)$"
    ),
    scan_id: uuid.UUID | None = Depends(snapshot_anchor),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    """
    The same rows the list endpoint would return, without the paging.

    Filters are applied by the list service itself rather than by a second
    query, so the file and the screen cannot disagree, and the cross-team
    check the list performs is the one this performs.
    """
    stream = stream_licenses_csv(
        session,
        project_id=project_id,
        actor=actor,
        filters={
            "categories": category,
            "kinds": kind,
            "search": search,
            "sort": sort,
            "order": order,
            "review_flag": review_flag,
            "conflict": conflict,
            "snapshot_scan_id": scan_id,
        },
    )
    try:
        return await csv_stream_response(
            request,
            stream=stream,
            filename=f"licenses_{project_id}.csv",
        )
    except SnapshotScanNotFound:
        return _problem_for_snapshot_not_found(request)
    except (LicenseError, ProjectError) as exc:
        return _problem_for_license_error(request, exc)


# ---------------------------------------------------------------------------
# GET /v1/license_findings/{finding_id}
# ---------------------------------------------------------------------------


@router.get(
    "/license_findings/{finding_id}",
    response_model=LicenseDetailResponse,
    summary="License finding drawer payload (404 if invisible to caller)",
    responses={
        404: {
            "description": (
                "Finding does not exist, or exists in a team the caller cannot access. "
                "Returned in lieu of 403 to avoid leaking existence."
            ),
        },
    },
)
async def get_license_finding_endpoint(
    request: Request,
    finding_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(require_role("viewer")),
) -> Response:
    try:
        payload = await get_license_finding_detail(
            session,
            finding_id=finding_id,
            actor=actor,
        )
    except (LicenseError, ProjectError) as exc:
        return _problem_for_license_error(request, exc)

    body = LicenseDetailResponse(
        id=payload["id"],
        license_id=payload["license_id"],
        spdx_id=payload["spdx_id"],
        name=payload["name"],
        summary=payload["summary"],
        summary_ko=payload["summary_ko"],
        category=payload["category"],
        is_osi_approved=payload["is_osi_approved"],
        is_fsf_libre=payload["is_fsf_libre"],
        is_deprecated_license_id=payload["is_deprecated_license_id"],
        reference_url=payload["reference_url"],
        finding_kind=payload["finding_kind"],
        ort_match=payload["ort_match"],
        affected_components=[
            AffectedComponentByLicense.model_validate(c) for c in payload["affected_components"]
        ],
        affected_components_truncated=payload["affected_components_truncated"],
        affected_components_total=payload["affected_components_total"],
        created_at=payload["created_at"],
        updated_at=payload["updated_at"],
    )
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


__all__ = ["router"]
