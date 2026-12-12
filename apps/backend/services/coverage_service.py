# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether each security check runs for a project, and the maturity that follows.

One module, so the project summary and the later company-wide dashboard read
the same answer (plan, "적용 상태 어휘").

Applicability, per check type:

* ``not_applicable``: a group admin declared it so, with a reason.
* ``failed``: the newest attempt failed and nothing succeeded after it. For an
  upload that is a run that failed processing, or whose tool reported
  ``executionSuccessful=false``. For the portal's own scans the failure is read
  from ``scans``, because a scan that failed leaves no run row. A job that
  found vulnerabilities is not a failure: ``reported_outcome`` is not read.
* ``never``: no success on record.
* ``stale``: the newest success is older than its window.
* ``covered``: otherwise.

The window is ``DEVSECOPS_APPLIED_WINDOW_DAYS`` for an upload. For the portal's
own scan it is twice the schedule's period plus the poll interval when the
project runs on a schedule (one missed run can be a passing fault, two is an
operations problem), else the same window. Which one applies follows the
newest success. The webhook grace period of the governance plan's G1-1 is not
part of this: a project that scans on pushes only is judged by the window.

Maturity counts ``covered`` and ``stale`` as applied, so a repository nobody
changed for a month does not fall a level, but not a check whose last success
is older than ``DEVSECOPS_MATURITY_MAX_AGE_DAYS``. A check declared not
applicable drops out of the requirement.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import String, case, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import devsecops_applied_window_days, devsecops_maturity_max_age_days
from models import ProjectSecurityCheckSetting, Scan, SecurityCheckRun
from models.security_check_vocab import CHECK_TYPE_VALUES
from services.dashboard_service import _among as among
from services.scan_schedule_service import ResolvedScanSchedule, resolve_for_projects

CATALOG_PATH = Path(__file__).with_name("devsecops_maturity.json")

#: The states the API and the screens share.
APPLICABILITY_STATES: tuple[str, ...] = ("covered", "stale", "failed", "never", "not_applicable")

#: Where the newest success came from.
SIGNAL_SOURCES: tuple[str, ...] = ("sarif_upload", "self_scan")

#: Interval of the schedule poller, added to the schedule's own period.
SCHEDULE_POLL_MINUTES = 15
_PERIOD_BY_CADENCE = {"daily": timedelta(days=1), "weekly": timedelta(days=7)}

#: Scan kinds that leave a run row, and so also the ones whose failure counts.
_SELF_SCAN_KINDS = ("source", "sbom", "container")


@dataclass(frozen=True)
class GateSignals:
    """Facts about one check type, before they are judged."""

    last_success_at: datetime | None = None
    last_success_source: str | None = None
    last_failure_at: datetime | None = None
    not_applicable: bool = False


@dataclass(frozen=True)
class GateCoverage:
    check_type: str
    state: str
    last_success_at: datetime | None
    last_success_source: str | None
    last_failure_at: datetime | None
    #: Whether the newest success is recent enough to count toward maturity.
    counts_for_maturity: bool


@dataclass(frozen=True)
class Maturity:
    level: int
    #: Checks the next level asks for and the project does not yet run,
    #: ``not_applicable`` ones left out. Empty at the highest decided level.
    missing_for_next_level: tuple[str, ...]
    #: Checks declared not applicable among the ones the reached level asks for.
    not_applicable_in_level: tuple[str, ...]
    #: False when no rule decides the level after this one (level 4).
    next_level_decided: bool


@lru_cache(maxsize=1)
def maturity_catalog() -> dict[str, Any]:
    catalog: dict[str, Any] = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return catalog


def schedule_window(schedule: ResolvedScanSchedule) -> timedelta | None:
    """How long a scheduled scan may be silent before the check is ``stale``."""
    if not schedule.fires or schedule.cadence not in _PERIOD_BY_CADENCE:
        return None
    return _PERIOD_BY_CADENCE[schedule.cadence] * 2 + timedelta(minutes=SCHEDULE_POLL_MINUTES)


def classify_gate(
    check_type: str,
    signals: GateSignals,
    *,
    now: datetime,
    applied_window: timedelta,
    schedule: timedelta | None,
    maturity_max_age: timedelta,
) -> GateCoverage:
    """Judge one check type. Pure, so each rule has its own test."""
    success = signals.last_success_at
    failure = signals.last_failure_at
    if signals.not_applicable:
        state = "not_applicable"
    elif failure is not None and (success is None or failure > success):
        state = "failed"
    elif success is None:
        state = "never"
    else:
        window = (
            schedule
            if signals.last_success_source == "self_scan" and schedule is not None
            else applied_window
        )
        state = "stale" if now - success > window else "covered"
    counts = (
        state in ("covered", "stale") and success is not None and now - success <= maturity_max_age
    )
    return GateCoverage(
        check_type=check_type,
        state=state,
        last_success_at=success,
        last_success_source=signals.last_success_source,
        last_failure_at=failure,
        counts_for_maturity=counts,
    )


def compute_maturity(gates: dict[str, GateCoverage]) -> Maturity:
    """Level 1 to 3 from the catalog. A check declared not applicable is
    neither required nor counted as missing."""
    levels = sorted(maturity_catalog()["levels"], key=lambda entry: entry["level"])

    def met(requires: list[str]) -> bool:
        return all(
            gates[c].state == "not_applicable" or gates[c].counts_for_maturity for c in requires
        )

    reached = 1
    reached_requires: list[str] = []
    for entry in levels:
        if not met(entry["requires"]):
            break
        reached = entry["level"]
        reached_requires = entry["requires"]
    following = next((e for e in levels if e["level"] > reached), None)
    missing: tuple[str, ...] = ()
    if following is not None:
        missing = tuple(
            c
            for c in following["requires"]
            if gates[c].state != "not_applicable" and not gates[c].counts_for_maturity
        )
    return Maturity(
        level=reached,
        missing_for_next_level=missing,
        not_applicable_in_level=tuple(
            c for c in reached_requires if gates[c].state == "not_applicable"
        ),
        next_level_decided=following is not None,
    )


def _later(current: dict[str, datetime], key: str, value: datetime | None) -> None:
    if value is not None and (key not in current or value > current[key]):
        current[key] = value


@dataclass(frozen=True)
class ProjectCoverage:
    """One project's six checks, its maturity, and the schedule they were judged by."""

    gates: dict[str, GateCoverage]
    maturity: Maturity
    schedule: ResolvedScanSchedule


@dataclass
class _Seen:
    """Newest success and failure per project and check type."""

    success_at: dict[uuid.UUID, dict[str, datetime]]
    success_source: dict[uuid.UUID, dict[str, str]]
    failure_at: dict[uuid.UUID, dict[str, datetime]]

    @classmethod
    def empty(cls, project_ids: list[uuid.UUID]) -> _Seen:
        return cls(
            {p: {} for p in project_ids}, {p: {} for p in project_ids}, {p: {} for p in project_ids}
        )

    def quiet(self, project_id: uuid.UUID, check_type: str) -> bool:
        return (
            check_type not in self.success_at[project_id]
            and check_type not in self.failure_at[project_id]
        )


async def _gather(
    session: AsyncSession,
    project_ids: list[uuid.UUID],
    seen: _Seen,
    *,
    since: datetime,
    recent: bool,
) -> None:
    """Two grouped queries over the rows on one side of ``since``."""
    received = SecurityCheckRun.received_at
    runs = await session.execute(
        select(
            SecurityCheckRun.project_id,
            SecurityCheckRun.check_type,
            SecurityCheckRun.source,
            func.max(received)
            .filter(
                SecurityCheckRun.processing_status == "completed",
                SecurityCheckRun.tool_execution_failed.is_(False),
            )
            .label("last_success_at"),
            func.max(received)
            .filter(
                (SecurityCheckRun.processing_status == "failed")
                | (
                    (SecurityCheckRun.processing_status == "completed")
                    & SecurityCheckRun.tool_execution_failed.is_(True)
                )
            )
            .label("last_failure_at"),
        )
        .where(
            among(SecurityCheckRun.project_id, project_ids),
            received >= since if recent else received < since,
        )
        .group_by(SecurityCheckRun.project_id, SecurityCheckRun.check_type, SecurityCheckRun.source)
    )
    for project_id, check_type, source, last_success, last_failure in runs.all():
        best = seen.success_at[project_id]
        if last_success is not None and (check_type not in best or last_success > best[check_type]):
            best[check_type] = last_success
            seen.success_source[project_id][check_type] = source
        _later(seen.failure_at[project_id], check_type, last_failure)

    check_of_scan = case((cast(Scan.kind, String) == "container", "container"), else_="sca")
    failed_at = func.coalesce(Scan.completed_at, Scan.created_at)
    scans = await session.execute(
        select(Scan.project_id, check_of_scan.label("check_type"), func.max(failed_at))
        .where(
            among(Scan.project_id, project_ids),
            cast(Scan.kind, String).in_(_SELF_SCAN_KINDS),
            cast(Scan.status, String).in_(("failed", "cancelled")),
            failed_at >= since if recent else failed_at < since,
        )
        .group_by(Scan.project_id, check_of_scan)
    )
    for project_id, check_type, last_failed in scans.all():
        _later(seen.failure_at[project_id], check_type, last_failed)


async def load_signals_many(
    session: AsyncSession, project_ids: list[uuid.UUID], *, since: datetime
) -> dict[uuid.UUID, dict[str, GateSignals]]:
    """A fixed number of queries whatever the number of projects or runs.

    The grouped reads cover only rows newer than ``since``, which callers set
    to the longer of the applied window and the maturity age. A check type
    with nothing at all since then is read again from the older rows of its
    project, so a run beyond that age still makes the check ``stale`` (or
    ``failed``) and not ``never``. Where something newer exists, an older
    success or failure cannot change the state, so it is not read: the
    reported time is then the newest one inside the bound.

    Every id asked for has all six check types, so a project with no runs
    reads ``never`` rather than going missing.
    """
    wanted = list(dict.fromkeys(project_ids))
    declared: dict[uuid.UUID, set[str]] = {p: set() for p in wanted}
    if not wanted:
        return {}

    seen = _Seen.empty(wanted)
    await _gather(session, wanted, seen, since=since, recent=True)
    quiet = {p: [c for c in CHECK_TYPE_VALUES if seen.quiet(p, c)] for p in wanted}
    older_ids = [p for p, checks in quiet.items() if checks]
    if older_ids:
        older = _Seen.empty(older_ids)
        await _gather(session, older_ids, older, since=since, recent=False)
        for project_id in older_ids:
            for check_type in quiet[project_id]:
                for mine, theirs in (
                    (seen.success_at, older.success_at),
                    (seen.success_source, older.success_source),
                    (seen.failure_at, older.failure_at),
                ):
                    value = theirs[project_id].get(check_type)
                    if value is not None:
                        mine[project_id][check_type] = value  # type: ignore[assignment]

    settings = await session.execute(
        select(
            ProjectSecurityCheckSetting.project_id, ProjectSecurityCheckSetting.check_type
        ).where(
            among(ProjectSecurityCheckSetting.project_id, wanted),
            ProjectSecurityCheckSetting.not_applicable.is_(True),
        )
    )
    for project_id, check_type in settings.all():
        declared[project_id].add(check_type)

    return {
        project_id: {
            check_type: GateSignals(
                last_success_at=seen.success_at[project_id].get(check_type),
                last_success_source=seen.success_source[project_id].get(check_type),
                last_failure_at=seen.failure_at[project_id].get(check_type),
                not_applicable=check_type in declared[project_id],
            )
            for check_type in CHECK_TYPE_VALUES
        }
        for project_id in wanted
    }


def signal_bound(now: datetime) -> datetime:
    """Rows older than this are read only for a check with nothing newer."""
    window = timedelta(days=devsecops_applied_window_days())
    max_age = timedelta(days=devsecops_maturity_max_age_days())
    return now - max(window, max_age)


def judge_project(
    signals: dict[str, GateSignals],
    schedule: ResolvedScanSchedule,
    *,
    now: datetime,
    applied_window: timedelta,
    maturity_max_age: timedelta,
) -> ProjectCoverage:
    window = schedule_window(schedule)
    gates = {
        check_type: classify_gate(
            check_type,
            signals[check_type],
            now=now,
            applied_window=applied_window,
            schedule=window,
            maturity_max_age=maturity_max_age,
        )
        for check_type in CHECK_TYPE_VALUES
    }
    return ProjectCoverage(gates=gates, maturity=compute_maturity(gates), schedule=schedule)


async def coverage_for_projects(
    session: AsyncSession, project_ids: list[uuid.UUID], *, now: datetime | None = None
) -> dict[uuid.UUID, ProjectCoverage]:
    """The six checks and the maturity of many projects, in a fixed number of
    queries. The project summary goes through here with one id, so the
    company-wide dashboard and a project's own tab give the same answer."""
    moment = now or datetime.now(tz=UTC)
    signals = await load_signals_many(session, project_ids, since=signal_bound(moment))
    schedules = await resolve_for_projects(session, list(signals))
    window = timedelta(days=devsecops_applied_window_days())
    max_age = timedelta(days=devsecops_maturity_max_age_days())
    return {
        project_id: judge_project(
            signals[project_id],
            schedules[project_id],
            now=moment,
            applied_window=window,
            maturity_max_age=max_age,
        )
        for project_id in signals
    }


async def project_coverage(
    session: AsyncSession, project_id: uuid.UUID, *, now: datetime | None = None
) -> tuple[dict[str, GateCoverage], Maturity]:
    """Applicability of the six checks and the maturity level of one project."""
    result = (await coverage_for_projects(session, [project_id], now=now))[project_id]
    return result.gates, result.maturity


__all__ = [
    "APPLICABILITY_STATES",
    "CATALOG_PATH",
    "SCHEDULE_POLL_MINUTES",
    "SIGNAL_SOURCES",
    "GateCoverage",
    "GateSignals",
    "Maturity",
    "ProjectCoverage",
    "classify_gate",
    "compute_maturity",
    "coverage_for_projects",
    "judge_project",
    "load_signals_many",
    "maturity_catalog",
    "project_coverage",
    "schedule_window",
    "signal_bound",
]
