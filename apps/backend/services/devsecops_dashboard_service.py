# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/dashboard/devsecops``: the company-wide DevSecOps view.

Which checks run where, by team. The states and the maturity come from
:func:`services.coverage_service.coverage_for_projects`, the same function a
project's own DevSecOps tab reads through, so the matrix and the tab cannot
disagree about one project.

Scoping
-------
``_accessible_project_ids`` decides what the caller may see, as it does for
every other dashboard route, and archived projects are left out. Team names are
read only for teams that own a visible project, so a caller cannot learn the
name of a team through an empty row.

Truncation
----------
Totals, the maturity distribution, the failure count and the evidence summary
are over every visible project. The matrix is capped at ``MAX_TEAMS`` teams and
``MAX_PROJECTS`` projects, and the response reports both cuts, as
``/v1/dashboard/portfolio`` does: a matrix that silently showed a sample would
read as the whole company.

Cost
----
A fixed number of queries whatever the number of projects or runs: three for
the signals, two for the schedules, two for the evidence records, two for the
failures, plus the project, team and scope lookups.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import devsecops_applied_window_days
from core.security import CurrentUser
from models import Project, SecurityCheckRun
from models.auth import Team
from models.scan import VULN_SEVERITY_VALUES
from models.security_check_vocab import CHECK_TYPE_VALUES, NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES
from schemas.devsecops_dashboard import (
    DashboardCell,
    DashboardProject,
    DashboardTeam,
    DashboardTotals,
    DevSecOpsDashboard,
    MaturityBucket,
    RecentFailure,
    StateCounts,
)
from schemas.security_check_read import MaturityRead, SeverityCounts
from services.coverage_service import (
    APPLICABILITY_STATES,
    ProjectCoverage,
    coverage_for_projects,
    maturity_catalog,
)
from services.dashboard_service import _accessible_project_ids
from services.dashboard_service import _among as among
from services.iso18974_evidence_service import build_organization_evidence, load_facts

log = structlog.get_logger("devsecops_dashboard.service")

#: Display limits of the matrix. They bound the response, not the work.
MAX_TEAMS = 50
MAX_PROJECTS = 500
#: Failures listed; the count is not capped.
RECENT_FAILURE_LIMIT = 20
DEFAULT_FAILURE_WINDOW_DAYS = 7
MAX_FAILURE_WINDOW_DAYS = 30

_APPLIED = ("covered", "stale")
_MISSING = ("failed", "never")


def maturity_buckets() -> list[tuple[int, bool]]:
    """Every ``(level, includes_not_applicable)`` the catalog allows.

    A level can include a check declared not applicable only when it asks for
    a check that may be declared so; level 2 asks for secret detection and
    SCA, which may not, so only level 3 is split.
    """
    buckets = [(1, False)]
    forbidden = set(NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES)
    for entry in sorted(maturity_catalog()["levels"], key=lambda e: e["level"]):
        buckets.append((entry["level"], False))
        if set(entry["requires"]) - forbidden:
            buckets.append((entry["level"], True))
    return buckets


def _maturity_read(coverage: ProjectCoverage) -> MaturityRead:
    maturity = coverage.maturity
    return MaturityRead(
        level=maturity.level,
        missing_for_next_level=list(maturity.missing_for_next_level),
        not_applicable_in_level=list(maturity.not_applicable_in_level),
        next_level_decided=maturity.next_level_decided,
    )


def summarize(
    coverage: dict[uuid.UUID, ProjectCoverage],
) -> tuple[DashboardTotals, list[MaturityBucket]]:
    """Totals and the distribution, over every project given."""
    states = dict.fromkeys(APPLICABILITY_STATES, 0)
    distribution = dict.fromkeys(maturity_buckets(), 0)
    for project in coverage.values():
        for gate in project.gates.values():
            states[gate.state] += 1
        key = (project.maturity.level, bool(project.maturity.not_applicable_in_level))
        distribution[key] = distribution.get(key, 0) + 1
    cells = len(coverage) * len(CHECK_TYPE_VALUES)
    totals = DashboardTotals(
        project_count=len(coverage),
        cell_count=cells,
        not_applicable_cell_count=states["not_applicable"],
        applicable_cell_count=cells - states["not_applicable"],
        applied_cell_count=sum(states[s] for s in _APPLIED),
        state_counts=StateCounts(**states),
        level_three_or_above_count=sum(1 for p in coverage.values() if p.maturity.level >= 3),
    )
    buckets = [
        MaturityBucket(level=level, includes_not_applicable=flag, project_count=count)
        for (level, flag), count in sorted(distribution.items())
    ]
    return totals, buckets


def _project_key(project: DashboardProject) -> tuple[int, int, str, str]:
    """Lowest maturity first, then most checks not running. The id makes the
    order total, so the cut at ``MAX_PROJECTS`` does not move between requests."""
    missing = sum(1 for cell in project.cells if cell.state in _MISSING)
    return (project.maturity.level, -missing, project.project_name, str(project.project_id))


def build_matrix(
    coverage: dict[uuid.UUID, ProjectCoverage],
    projects: dict[uuid.UUID, tuple[str, uuid.UUID]],
    team_names: dict[uuid.UUID, str],
) -> tuple[list[DashboardTeam], int, int]:
    """Teams with their projects, capped. Returns the kept teams, the number of
    teams before the cap and the number of projects kept."""
    by_team: dict[uuid.UUID, list[DashboardProject]] = {}
    for project_id, project_coverage in coverage.items():
        name, team_id = projects[project_id]
        by_team.setdefault(team_id, []).append(
            DashboardProject(
                project_id=project_id,
                project_name=name,
                maturity=_maturity_read(project_coverage),
                cells=[
                    DashboardCell(
                        check_type=c,
                        state=project_coverage.gates[c].state,  # type: ignore[arg-type]
                        last_success_at=project_coverage.gates[c].last_success_at,
                    )
                    for c in CHECK_TYPE_VALUES
                ],
            )
        )
    # Each team is ranked by its full list, before any project is cut: the team
    # with the lowest-level project comes first.
    ranked: list[tuple[tuple[int, str, str], uuid.UUID, list[DashboardProject]]] = []
    for team_id, rows in by_team.items():
        rows.sort(key=_project_key)
        name = team_names.get(team_id, "")
        ranked.append(((rows[0].maturity.level, name, str(team_id)), team_id, rows))
    ranked.sort(key=lambda entry: entry[0])

    kept: list[DashboardTeam] = []
    budget = MAX_PROJECTS
    for _, team_id, rows in ranked:
        if len(kept) >= MAX_TEAMS or budget <= 0:
            break
        shown = rows[:budget]
        budget -= len(shown)
        kept.append(
            DashboardTeam(
                team_id=team_id,
                team_name=team_names.get(team_id, ""),
                project_count=len(rows),
                projects=shown,
            )
        )
    return kept, len(ranked), MAX_PROJECTS - budget


async def _projects_and_teams(
    session: AsyncSession, project_ids: list[uuid.UUID]
) -> tuple[dict[uuid.UUID, tuple[str, uuid.UUID]], dict[uuid.UUID, str]]:
    if not project_ids:
        return {}, {}
    rows = await session.execute(
        select(Project.id, Project.name, Project.team_id).where(
            among(Project.id, project_ids), Project.archived_at.is_(None)
        )
    )
    projects = {row[0]: (row[1], row[2]) for row in rows.all()}
    team_ids = list({team_id for _, team_id in projects.values()})
    names = await session.execute(select(Team.id, Team.name).where(among(Team.id, team_ids)))
    return projects, {row[0]: row[1] for row in names.all()}


def _failure_reason(run: SecurityCheckRun) -> str:
    if run.processing_status == "failed":
        return "processing_failed"
    if run.processing_status == "completed" and run.tool_execution_failed:
        return "tool_execution_failed"
    return "reported_failed"


async def recent_failures(
    session: AsyncSession,
    project_ids: list[uuid.UUID],
    projects: dict[uuid.UUID, tuple[str, uuid.UUID]],
    *,
    since: datetime,
) -> tuple[list[RecentFailure], int]:
    """Runs received since ``since`` that failed processing, whose tool reported
    a failed execution, or that CI reported as failed. Newest first."""
    if not project_ids:
        return [], 0
    run = SecurityCheckRun
    failed = or_(
        run.processing_status == "failed",
        and_(run.processing_status == "completed", run.tool_execution_failed.is_(True)),
        run.reported_outcome == "failed",
    )
    scope = and_(among(run.project_id, project_ids), run.received_at >= since, failed)
    total = (await session.execute(select(func.count()).select_from(run).where(scope))).scalar_one()
    rows = await session.execute(
        select(run)
        .where(scope)
        .order_by(run.received_at.desc(), run.id.desc())
        .limit(RECENT_FAILURE_LIMIT)
    )
    items = []
    for row in rows.scalars():
        name, team_id = projects[row.project_id]
        items.append(
            RecentFailure(
                run_id=row.id,
                project_id=row.project_id,
                project_name=name,
                team_id=team_id,
                check_type=row.check_type,
                reason=_failure_reason(row),  # type: ignore[arg-type]
                processing_status=row.processing_status,
                tool_name=row.tool_name,
                tool_version=row.tool_version,
                trigger=row.trigger,
                ref=row.ref,
                received_at=row.received_at,
                counts=SeverityCounts(
                    **{s: getattr(row, f"{s}_count") for s in VULN_SEVERITY_VALUES}
                ),
                processing_error=row.processing_error,
            )
        )
    return items, int(total)


async def get_devsecops_dashboard(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    failure_window_days: int = DEFAULT_FAILURE_WINDOW_DAYS,
    now: datetime | None = None,
) -> DevSecOpsDashboard:
    if not 1 <= failure_window_days <= MAX_FAILURE_WINDOW_DAYS:
        raise ValueError(f"failure window out of range: {failure_window_days}")
    moment = now or datetime.now(tz=UTC)
    project_ids = await _accessible_project_ids(session, actor=actor)
    projects, team_names = await _projects_and_teams(session, project_ids)
    # A project archived or removed between the two reads is left out.
    visible = [p for p in project_ids if p in projects]
    coverage = await coverage_for_projects(session, visible, now=moment)
    totals, distribution = summarize(coverage)
    teams, team_count, shown = build_matrix(coverage, projects, team_names)
    failures, failure_count = await recent_failures(
        session, visible, projects, since=moment - timedelta(days=failure_window_days)
    )
    facts = await load_facts(session, coverage)
    # A dropped team always drops a project too, so one comparison covers both cuts.
    truncated = shown < len(coverage)
    log.info(
        "devsecops_dashboard.built",
        actor_id=str(actor.id),
        project_count=len(coverage),
        shown=shown,
        team_count=team_count,
        truncated=truncated,
    )
    return DevSecOpsDashboard(
        generated_at=moment,
        applied_window_days=devsecops_applied_window_days(),
        failure_window_days=failure_window_days,
        totals=totals,
        maturity_distribution=distribution,
        level_four_decided=maturity_catalog()["level_four"] != "pending",
        teams=teams,
        team_count=team_count,
        shown_team_count=len(teams),
        project_count=len(coverage),
        shown_project_count=shown,
        truncated=truncated,
        recent_failures=failures,
        recent_failure_count=failure_count,
        evidence=build_organization_evidence(facts.values(), now=moment),
    )


__all__ = [
    "DEFAULT_FAILURE_WINDOW_DAYS",
    "MAX_FAILURE_WINDOW_DAYS",
    "MAX_PROJECTS",
    "MAX_TEAMS",
    "RECENT_FAILURE_LIMIT",
    "build_matrix",
    "get_devsecops_dashboard",
    "maturity_buckets",
    "recent_failures",
    "summarize",
]
