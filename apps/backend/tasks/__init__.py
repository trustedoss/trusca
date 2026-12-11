# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Celery task package.

Phase 2 PR #8 introduces the real scan pipeline. The dispatcher
:func:`enqueue_scan` is the single entry point that the FastAPI service layer
(``services/scan_service.py::trigger_scan``) calls after persisting a queued
``Scan`` row — keeping the ``.delay()`` call out of the service file means
the API layer can write the API code without importing Celery, and the
test harness can monkey-patch one symbol to short-circuit the pipeline.

The dispatcher branches on ``scan.kind``:
    - ``"source"``    → :func:`tasks.scan_source.scan_source_task`
    - ``"container"`` → :func:`tasks.scan_container.scan_container_task`
      (``scan_container_engine_task`` with ``SCAN_CONTAINER_ENGINE=bomlens``)
    - ``"sbom"``      → :func:`tasks.ingest_sbom.ingest_sbom_task`

All tasks accept ``scan_id`` as a UUID string (Celery serialization is JSON;
see ``tasks/celery_app.py``).
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import structlog

if TYPE_CHECKING:
    # Importing the model here would create a heavy import-time chain
    # (models → SQLAlchemy → asyncpg) for any consumer of `tasks/`. The
    # dispatcher only reads ``scan.id`` and ``scan.kind`` so a structural
    # type via ``TYPE_CHECKING`` keeps runtime imports minimal. With
    # ``from __future__ import annotations`` the forward reference is a
    # plain string at runtime — no quotes needed in the annotation itself.
    from models import Scan


def enqueue_scan(scan: Scan) -> str:
    """
    Dispatch the appropriate scan task for `scan` and return the Celery task id.

    The caller is expected to set ``scan.celery_task_id`` to the returned
    value and commit. We deliberately do NOT mutate the ORM row here so the
    service layer remains in control of the transaction boundary.

    PR-A1 (scan stability): the two scan tasks are time-boxed so a hung
    cdxgen / scancode / Trivy step cannot pin a worker slot forever. We pass
    ``soft_time_limit`` + ``time_limit`` per dispatch via ``apply_async`` —
    NOT as a global Celery conf or import-time decorator constant — so:

      1. Only scan tasks get the limit (notifications / backups / DT tasks
         are unaffected — see ``tasks.celery_app``).
      2. The env vars are read at call time (CLAUDE.md core rule #11): an
         operator retunes ``SCAN_SOFT_TIME_LIMIT_SECONDS`` /
         ``SCAN_HARD_TIME_LIMIT_SECONDS`` and the next dispatch picks it up
         without a worker rebuild.

    The soft limit is the primary mechanism: it raises
    :class:`celery.exceptions.SoftTimeLimitExceeded` inside the task so it can
    clean up the workspace and mark the scan ``failed``. The hard limit is the
    SIGKILL safety net for a task that ignores the soft signal.

    Raises:
        ValueError: when ``scan.kind`` is not a known scan kind. The DB
            ENUM ``scan_kind`` already restricts values, so this is a
            defensive check for typos / future kinds.
    """
    # Local imports avoid pulling Celery (and Redis) into modules that only
    # need the type hint, e.g. schemas / pure unit tests of the service layer.
    from core.config import (
        scan_container_engine,
        scan_engine,
        scan_hard_time_limit_seconds,
        scan_soft_time_limit_seconds,
    )
    from tasks.ingest_sbom import ingest_sbom_task
    from tasks.scan_container import scan_container_engine_task, scan_container_task
    from tasks.scan_source import scan_source_engine_task, scan_source_task

    scan_id = str(scan.id)
    # Read both env-driven limits at dispatch time (rule #11).
    soft_limit = scan_soft_time_limit_seconds()
    hard_limit = scan_hard_time_limit_seconds()
    if scan.kind == "source" and scan_engine() == "bomlens":
        # SCAN_ENGINE is read here, at dispatch: the task chosen decides the
        # engine, and the engine task only runs on the engine worker (its own
        # queue, tasks.celery_app). A scan queued before the setting changed
        # keeps the engine it was queued with.
        async_result = scan_source_engine_task.apply_async(
            args=(scan_id,),
            soft_time_limit=soft_limit,
            time_limit=hard_limit,
        )
    elif scan.kind == "source":
        async_result = scan_source_task.apply_async(
            args=(scan_id,),
            soft_time_limit=soft_limit,
            time_limit=hard_limit,
        )
    elif scan.kind == "container" and scan_container_engine() == "bomlens":
        # SCAN_CONTAINER_ENGINE, read at dispatch like SCAN_ENGINE above: the
        # engine task runs only on the engine worker.
        async_result = scan_container_engine_task.apply_async(
            args=(scan_id,),
            soft_time_limit=soft_limit,
            time_limit=hard_limit,
        )
    elif scan.kind == "container":
        async_result = scan_container_task.apply_async(
            args=(scan_id,),
            soft_time_limit=soft_limit,
            time_limit=hard_limit,
        )
    elif scan.kind == "sbom":
        # External CycloneDX SBOM ingest reuses the source pipeline's back half
        # (components → Trivy → findings → finalize). Same per-dispatch
        # time-boxing as source/container so a hung Trivy step cannot pin a
        # worker slot.
        async_result = ingest_sbom_task.apply_async(
            args=(scan_id,),
            soft_time_limit=soft_limit,
            time_limit=hard_limit,
        )
    else:
        raise ValueError(f"unknown scan.kind={scan.kind!r}")
    return str(async_result.id)


def enqueue_reachability(scan_id: str) -> str | None:
    """Dispatch the v2.3 r1 reachability enrichment for a succeeded source scan.

    Called by ``tasks.scan_source`` at the end of a successful source scan to run
    Go ``govulncheck`` over the preserved source and stamp a reachability signal
    onto the scan's findings. It is a SEPARATE task (not part of the scan
    pipeline) so the user-facing scan completes and reports ``succeeded``
    immediately — reachability arrives asynchronously after.

    Returns the Celery task id, or ``None`` when reachability is disabled via
    ``REACHABILITY_ENABLED=false`` (read at call time per CLAUDE.md rule #11).
    Best-effort: a dispatch failure NEVER propagates into the calling scan — the
    caller wraps this in its own swallow-and-log guard.

    S2 (concurrency-scaling-plan-2026-08-22.md §3.2): time-boxed the same way
    ``enqueue_scan`` time-boxes the scan tasks above (``soft_time_limit`` +
    ``time_limit`` passed per dispatch, read from env at call time), but with
    reachability's OWN limits, not the scan pipeline's; see
    ``reachability_soft_time_limit_seconds()`` in ``core/config.py`` for why
    reachability gets a separate, shorter budget.

    Args:
        scan_id: the source scan's UUID **string** (Celery JSON serialization).
    """
    from core.config import (
        reachability_enabled,
        reachability_hard_time_limit_seconds,
        reachability_soft_time_limit_seconds,
    )

    if not reachability_enabled():
        return None
    # Local import (mirrors enqueue_scan) so modules that only type-check
    # ``Scan`` never pull Celery / Redis at import time.
    from tasks.scan_reachability import scan_reachability_task

    # Read both env-driven limits at dispatch time (rule #11).
    async_result = scan_reachability_task.apply_async(
        args=(scan_id,),
        soft_time_limit=reachability_soft_time_limit_seconds(),
        time_limit=reachability_hard_time_limit_seconds(),
    )
    return str(async_result.id)


def enqueue_security_check_ingest(run_id: uuid.UUID, task_id: str) -> bool:
    """Publish the processing task of one uploaded run. Never raises.

    ``task_id`` is the one already committed in the run's ``ingest_task_id``.
    The caller commits before it publishes, so a message that is never sent
    leaves an id the broker does not know, and
    ``trustedoss.security_check_reclaim`` sends it again. ``retry=False``: an
    upload must not wait while the broker is retried.
    """
    from tasks.security_check_ingest import security_check_ingest_task

    try:
        security_check_ingest_task.apply_async(args=(str(run_id),), task_id=task_id, retry=False)
    except Exception as exc:  # noqa: BLE001 - any broker fault; reclaim recovers
        structlog.get_logger("tasks.dispatch").error(
            "security_check.dispatch_failed",
            run_id=str(run_id),
            task_id=task_id,
            error_type=type(exc).__name__,
        )
        return False
    return True


__all__ = ["enqueue_reachability", "enqueue_scan", "enqueue_security_check_ingest"]
