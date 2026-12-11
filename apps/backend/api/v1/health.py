# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Readiness probe — ``GET /health/ready`` (v2.1 / Track B B1).

PUBLIC / EXPLICITLY UNAUTHENTICATED. CLAUDE.md core rule #12 requires every API
endpoint to be JWT-gated *unless* explicitly marked as a public exception. This
endpoint is such an exception: orchestrators (docker-compose ``service_healthy``
gates, Kubernetes ``readinessProbe``) call it with no credentials, exactly like
the liveness ``/health`` route in ``main.py``. It is grouped under the OpenAPI
``public`` tag so the unauthenticated surface is enumerable in the docs.

Contract:
  * 200 ``{"status": "ready", "redis": "ok" | "degraded"}``, once the Postgres
    schema is at the Alembic HEAD. ``redis`` is observational only (issue
    #399): a Redis outage never turns this into a 503, see ``core.readiness``.
  * 503 ``application/problem+json`` (RFC 7807) — schema behind HEAD, the
    ``alembic_version`` table is missing, or the DB is unreachable. The ``detail``
    summarises the revision mismatch with short revision ids only; no DSN /
    credential / driver traceback ever reaches the body (those are logged).
    Also carries the same ``redis`` extension field as the 200 case.

This is distinct from ``GET /v1/admin/health`` (super-admin, full system health)
which stays unchanged — this route is the lightweight, unauthenticated
schema-at-HEAD gate only.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from core import redis_degradation
from core.db import get_db
from core.errors import problem_response
from core.readiness import check_redis_status, check_schema_readiness

# No prefix: the route declares the absolute path /health/ready so it sits
# alongside the liveness /health in main.py rather than under /v1. The `public`
# OpenAPI tag is declared on the route itself (below) so it appears exactly once.
router = APIRouter()

# RFC 7807 ``type`` URI for the schema-not-ready problem. about:blank is the
# default; a stable, dereferenceable-looking URN lets clients branch on the
# specific failure class without parsing the human-readable title.
_NOT_READY_TYPE = "urn:trustedoss:problem:schema-not-ready"


def _redis_fail_open_field() -> dict[str, Any] | None:
    """The ``redis_fail_open`` field (#420), or ``None`` to omit it.

    ``redis_status`` above is a live ping: a check that happens to land
    between failures reads ``"ok"`` even against a Redis whose credentials
    are wrong (``AuthenticationError``, a ``RedisError`` subclass no
    exception-type check here distinguishes from a transient outage) and
    which every rate-limit / login-throttle call keeps failing against.
    ``core.redis_degradation.snapshot()`` is the record of what actually
    happened on the request path, independent of this call's own ping.
    Omitted (not an empty dict) when nothing has ever degraded, so the
    common-case response shape does not change for every deployment that
    has never had a Redis hiccup.

    ``worker_pid`` is carried through because this state is per-process
    (``core.redis_degradation``'s own docstring has the full explanation):
    behind ``UVICORN_WORKERS > 1`` a poll that lands on a different worker
    each time can otherwise look like the signal is flapping when it is
    really just sampling different processes, each with its own copy.
    """
    snapshot = redis_degradation.snapshot()
    if not snapshot:
        return None
    return {
        component: {
            "count": entry["count"],
            "last_degraded_at": datetime.fromtimestamp(
                entry["last_degraded_at"], tz=UTC
            ).isoformat(),
            "worker_pid": entry["worker_pid"],
        }
        for component, entry in snapshot.items()
    }


@router.get(
    "/health/ready",
    tags=["public"],
    summary="Readiness probe (schema at Alembic HEAD) — PUBLIC, unauthenticated",
    responses={
        200: {
            "description": "Schema is at the Alembic HEAD revision.",
            "content": {
                "application/json": {
                    "example": {"status": "ready", "redis": "ok"}
                }
            },
        },
        503: {
            "description": (
                "Schema is not at HEAD, the alembic_version table is missing, "
                "or the database is unreachable. RFC 7807 problem+json."
            ),
            "content": {
                "application/problem+json": {
                    "example": {
                        "type": _NOT_READY_TYPE,
                        "title": "Service Not Ready",
                        "status": 503,
                        "detail": (
                            "database schema is not at the expected Alembic HEAD "
                            "(expected: 0021_abc; current: 0020_def)"
                        ),
                        "instance": "/health/ready",
                        "ready": False,
                        "redis": "ok",
                    }
                }
            },
        },
    },
)
async def health_ready(
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Return 200 when the DB schema matches the Alembic HEAD, else 503.

    PUBLIC: no auth dependency by design (probe endpoint — see module docstring
    and CLAUDE.md core rule #12). The check is read-only (a single SELECT on
    ``alembic_version`` plus an in-image read of the script tree).

    The ``redis`` field is observational only (issue #399): it never changes
    the status code, so a Redis outage does not pull the backend out of an
    orchestrator's rotation for a dependency the request path already fails
    open through. See ``core.readiness`` for the reasoning.
    """
    result = await check_schema_readiness(session)
    redis_status = await check_redis_status()
    fail_open = _redis_fail_open_field()
    if result.ready:
        body: dict[str, Any] = {"status": "ready", "redis": redis_status}
        if fail_open is not None:
            body["redis_fail_open"] = fail_open
        return JSONResponse(body, status_code=status.HTTP_200_OK)
    extra: dict[str, Any] = {"redis": redis_status}
    if fail_open is not None:
        extra["redis_fail_open"] = fail_open
    return problem_response(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        title="Service Not Ready",
        detail=result.summary(),
        instance=request.url.path,
        type_=_NOT_READY_TYPE,
        ready=False,
        **extra,
    )


__all__ = ["router"]
