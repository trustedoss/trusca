# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Project-list row enrichment — batched scan-status + severity-summary + counts.

The project-list endpoint (``GET /v1/projects``) used to return bare project
rows, so the UI rendered every project as "Idle" with no risk indicator. This
module enriches a *page* of project rows with derived fields:

  - ``latest_scan_status`` — the status of each project's latest scan *attempt*
    (the scan denormalized into ``Project.latest_scan_id``). Drives the row's
    status badge; ``None`` (→ "Idle") when the project has never been scanned.

  - ``severity_summary`` — vulnerability-severity *component* counts from each
    project's latest *succeeded* scan (the same anchor the overview / build gate
    use via ``services.scan_resolution.latest_succeeded_scan_id``). Drives the
    per-row risk indicator; ``None`` when the project has no succeeded scan.

  - ``scan_count`` / ``release_count`` / ``last_scan_at`` (W3 #30) — list-row
    discoverability aggregates. ``scan_count`` is total scan attempts (any
    status), ``release_count`` is succeeded-scan count (the "release" model in
    tracker §0.5: every succeeded scan IS a release snapshot), and
    ``last_scan_at`` is the most-recent scan attempt's timestamp (regardless of
    status). All three are produced by a SINGLE batched GROUP BY query.

Why these two anchor on DIFFERENT scans
----------------------------------------
``latest_scan_id`` tracks the last *attempt* (queued/running/succeeded/failed/
cancelled), so it is the right anchor for the status badge but the WRONG anchor
for current SCA posture: a project whose newest attempt FAILED still carries
valid findings from its last SUCCEEDED scan. So the status badge reads the
latest-attempt scan while the severity summary reads the latest-succeeded scan —
exactly the split ``services.scan_resolution`` documents. A project can therefore
show ``latest_scan_status="failed"`` AND a non-null ``severity_summary`` at once.

Efficiency (the whole point — DoD: up to 100 rows per page, no N+1)
------------------------------------------------------------------
Every field is computed in BATCHED queries over the page's project ids:

  1. one query joining ``scans`` by the page's ``latest_scan_id`` set → a
     ``{project_id: status}`` map (the status-badge source);
  2. one ``DISTINCT ON`` query resolving the latest-succeeded scan id per
     project (mirroring ``dashboard_service._latest_succeeded_scan_ids``), then a
     SINGLE grouped severity aggregation over exactly that scan-id set →
     ``{project_id: {critical, high, medium, low}}``;
  3. one ``GROUP BY project_id`` aggregation over ``scans`` → a
     ``{project_id: {scan_count, release_count, last_scan_at}}`` map (W3 #30).
     This uses the existing ``ix_scans_project_created_at`` (project_id leading
     + created_at) covering index — no separate index needed.

No per-row query is ever issued. The aggregation mirrors
``dashboard_service._severity_counts`` (worst CVE per component, MAX over a rank
CASE) but keeps ``project_id`` in the GROUP BY so each project gets its own
counts.

CLAUDE.md compliance:
  - Core rule #1/#2: pure async-SQLAlchemy reads against PostgreSQL; no schema
    change (existing indexes ``ix_projects_latest_scan_id`` and
    ``ix_scans_project_created_at`` cover the access paths).
  - This module is a pure DB read with NO auth check: the caller
    (``list_projects`` / the router) has already team-scoped the page of rows it
    passes in, so enrichment only ever sees projects the actor may read.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import String, and_, case, cast, func, literal, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute
from sqlalchemy.sql.elements import ColumnElement

from models import (
    License as LicenseModel,
)
from models import (
    LicenseFinding,
    Scan,
    Team,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from models.auth import Group
from schemas.group import GroupBreadcrumbEntry

# Higher rank = "worse". Mirrors ``dashboard_service`` / ``project_detail_service``
# so the list rows, the dashboard, and the project detail can never disagree on
# how a CVE severity maps to a bucket. ``unknown`` folds into ``info`` rank: a CVE
# whose severity we don't know must never read as a clean (none) ribbon.
_SEVERITY_FROM_RANK: dict[int, str] = {
    0: "none",
    1: "info",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
}

# The buckets the list-row indicator surfaces. ``info`` / ``none`` are not
# actionable on a compact list badge, so the summary carries only the four
# risk-bearing buckets (matches ``schemas.scan.SeveritySummary``).
_SUMMARY_BUCKETS = ("critical", "high", "medium", "low")

# License-category rank — mirrors ``dashboard_service._license_rank_case`` so
# the list rows and the dashboard never disagree. Forbidden = worst.
_LICENSE_FROM_RANK: dict[int, str] = {
    0: "unknown",
    1: "allowed",
    2: "conditional",
    3: "forbidden",
}
_LICENSE_BUCKETS = ("forbidden", "conditional", "allowed", "unknown")

#: Above this many ids the predicate below switches to a single array
#: parameter, mirroring ``services.dashboard_service._among`` and
#: ``services.inventory_service._among_scans``. Every current caller of this
#: module passes a page-bound id list (``≤ 100``), well under the threshold,
#: but the module is written defensively rather than trusting that to hold
#: forever: asyncpg refuses a statement carrying more than 32 767 arguments.
_ID_INLINE_LIMIT = 5_000


def _among(
    column: InstrumentedAttribute[uuid.UUID], ids: list[uuid.UUID]
) -> ColumnElement[bool]:
    """"This column's value is one of ``ids``", at any list size.

    See ``services.dashboard_service._among`` for the full rationale.
    """
    if len(ids) <= _ID_INLINE_LIMIT:
        return column.in_(ids)
    return column == func.any(literal(ids, ARRAY(PG_UUID(as_uuid=True))))


def _severity_rank_case() -> Any:
    """CASE mapping a ``vuln_severity`` ENUM value to its integer rank.

    Postgres ENUM ↔ varchar comparison needs an explicit cast to text, exactly
    as in ``dashboard_service`` / ``project_detail_service``.
    """
    return case(
        {
            literal("critical"): 5,
            literal("high"): 4,
            literal("medium"): 3,
            literal("low"): 2,
            literal("info"): 1,
            literal("unknown"): 1,
        },
        value=cast(Vulnerability.severity, String),
        else_=0,
    )


async def _latest_attempt_status_map(
    session: AsyncSession,
    *,
    projects: list[Any],
) -> dict[uuid.UUID, str]:
    """``{project_id: latest-attempt scan status}`` for the page.

    Anchors on ``Project.latest_scan_id`` (the denormalized last-attempt pointer)
    so this is the status-badge source. One query over the page's non-null
    ``latest_scan_id`` set; projects with no ``latest_scan_id`` (never scanned)
    are simply absent from the map → the caller maps them to ``None`` ("Idle").
    """
    scan_id_to_project: dict[uuid.UUID, uuid.UUID] = {
        p.latest_scan_id: p.id for p in projects if p.latest_scan_id is not None
    }
    if not scan_id_to_project:
        return {}

    stmt = (
        select(Scan.id, cast(Scan.status, String).label("status"))
        .where(_among(Scan.id, list(scan_id_to_project.keys())))
    )
    result = await session.execute(stmt)
    return {
        scan_id_to_project[row.id]: row.status
        for row in result.all()
        if row.id in scan_id_to_project
    }


async def _latest_succeeded_scan_id_map(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
) -> dict[uuid.UUID, uuid.UUID]:
    """``{project_id: latest *succeeded* scan id}`` for the page.

    One ``DISTINCT ON (project_id)`` pass (mirrors
    ``dashboard_service._latest_succeeded_scan_ids`` but keeps the project id so we
    can key the per-project severity aggregation). ``Project.latest_scan_id`` is
    deliberately NOT used: it tracks the last attempt, not the last success.
    Projects with no succeeded scan are absent → ``severity_summary = null``.

    The tie-break after ``created_at`` is ``completed_at``, not the scan's id,
    for the same reason as ``dashboard_service._latest_succeeded_scan_ids``:
    ``created_at`` is Postgres transaction time (two same-transaction inserts
    share it exactly), and the scan id is a random UUID unrelated to insertion
    order, while ``completed_at`` is a real per-scan wall-clock reading stamped
    by ``mark_succeeded`` at the moment each scan actually finished.
    """
    if not project_ids:
        return {}

    stmt = (
        select(Scan.project_id, Scan.id)
        .distinct(Scan.project_id)
        .where(_among(Scan.project_id, project_ids))
        .where(cast(Scan.status, String) == "succeeded")
        # scan-retention: a superseded snapshot is never the live posture, its
        # ref already has a newer winner, so it must not drive the risk badge.
        .where(Scan.superseded_at.is_(None))
        .order_by(
            Scan.project_id,
            Scan.created_at.desc(),
            Scan.completed_at.desc(),
            Scan.id.desc(),
        )
    )
    result = await session.execute(stmt)
    return {row.project_id: row.id for row in result.all()}


async def _severity_summary_map(
    session: AsyncSession,
    *,
    succeeded_by_project: dict[uuid.UUID, uuid.UUID],
) -> dict[uuid.UUID, dict[str, int]]:
    """``{project_id: {critical, high, medium, low}}`` over the succeeded scans.

    A single grouped aggregation, NOT one query per project. We collapse each
    (scan, component_version) to its worst CVE finding (MAX rank), then count how
    many components land in each severity bucket per scan, and finally re-key from
    scan id back to project id. Mirrors ``dashboard_service._severity_counts`` but
    grouped by ``scan_id`` too so each project gets its own counts.

    Every project that HAS a succeeded scan gets an entry (all-zero when the scan
    carried no CVE findings) so the caller can distinguish "succeeded, clean"
    (all-zero summary) from "never succeeded" (absent → null summary).
    """
    if not succeeded_by_project:
        return {}

    scan_to_project = {scan_id: pid for pid, scan_id in succeeded_by_project.items()}
    scan_ids = list(scan_to_project.keys())

    # Seed every succeeded project with an all-zero bucket so "succeeded but no
    # CVEs" is reported as zeros (non-null) rather than dropping to null.
    summaries: dict[uuid.UUID, dict[str, int]] = {
        pid: dict.fromkeys(_SUMMARY_BUCKETS, 0) for pid in succeeded_by_project
    }

    sev_rank = _severity_rank_case()
    per_cv = (
        select(
            VulnerabilityFinding.scan_id.label("scan_id"),
            VulnerabilityFinding.component_version_id.label("cv_id"),
            func.max(sev_rank).label("max_rank"),
        )
        .select_from(VulnerabilityFinding)
        .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
        .where(_among(VulnerabilityFinding.scan_id, scan_ids))
        .group_by(
            VulnerabilityFinding.scan_id,
            VulnerabilityFinding.component_version_id,
        )
        .subquery()
    )

    stmt = (
        select(
            per_cv.c.scan_id,
            per_cv.c.max_rank,
            func.count().label("n"),
        )
        .group_by(per_cv.c.scan_id, per_cv.c.max_rank)
    )
    result = await session.execute(stmt)

    for row in result.all():
        project_id = scan_to_project.get(row.scan_id)
        if project_id is None:
            continue
        bucket = _SEVERITY_FROM_RANK.get(int(row.max_rank), "none")
        if bucket not in _SUMMARY_BUCKETS:
            # info / none / unknown-rank components are not surfaced on the
            # list-row risk indicator.
            continue
        summaries[project_id][bucket] += int(row.n)

    return summaries


async def _license_summary_map(
    session: AsyncSession,
    *,
    succeeded_by_project: dict[uuid.UUID, uuid.UUID],
) -> dict[uuid.UUID, dict[str, int]]:
    """``{project_id: {forbidden, conditional, allowed, unknown}}``.

    Mirrors ``_severity_summary_map`` but uses the license-category rank
    (forbidden=3 > conditional=2 > allowed=1 > unknown=0). The list page's
    "License classification" card and segment-click filter are project-axis,
    so the row stores per-project component counts; the FE collapses each
    project's counts to its WORST bucket for the chart.

    Projects with a succeeded scan get seeded with all-zero buckets so
    "succeeded, fully allowed" is reported as zeros (non-null) rather than
    dropping to null.
    """
    if not succeeded_by_project:
        return {}

    scan_to_project = {scan_id: pid for pid, scan_id in succeeded_by_project.items()}
    scan_ids = list(scan_to_project.keys())

    summaries: dict[uuid.UUID, dict[str, int]] = {
        pid: dict.fromkeys(_LICENSE_BUCKETS, 0) for pid in succeeded_by_project
    }

    lic_rank = case(
        {
            literal("forbidden"): 3,
            literal("conditional"): 2,
            literal("allowed"): 1,
        },
        value=cast(LicenseModel.category, String),
        else_=0,
    )
    per_cv = (
        select(
            LicenseFinding.scan_id.label("scan_id"),
            LicenseFinding.component_version_id.label("cv_id"),
            func.max(lic_rank).label("max_rank"),
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .where(_among(LicenseFinding.scan_id, scan_ids))
        .group_by(
            LicenseFinding.scan_id,
            LicenseFinding.component_version_id,
        )
        .subquery()
    )

    stmt = select(
        per_cv.c.scan_id,
        per_cv.c.max_rank,
        func.count().label("n"),
    ).group_by(per_cv.c.scan_id, per_cv.c.max_rank)
    result = await session.execute(stmt)

    for row in result.all():
        project_id = scan_to_project.get(row.scan_id)
        if project_id is None:
            continue
        bucket = _LICENSE_FROM_RANK.get(int(row.max_rank), "unknown")
        if bucket not in _LICENSE_BUCKETS:
            continue
        summaries[project_id][bucket] += int(row.n)

    return summaries


async def _created_by_user_name_map(
    session: AsyncSession,
    *,
    projects: list[Any],
) -> dict[uuid.UUID, str]:
    """``{project_id: user.full_name or user.email}`` for the page's creators.

    One batched ``SELECT id, full_name, email FROM users WHERE id IN (...)``
    over the distinct creator ids on the page — never per row. The frontend
    list table renders the resolved name in a new ``Created by`` column;
    projects whose creator was deleted (``created_by_user_id`` set but the
    user row gone) fall back to an em-dash on the FE side.
    """
    user_ids = {
        p.created_by_user_id
        for p in projects
        if getattr(p, "created_by_user_id", None) is not None
    }
    if not user_ids:
        return {}
    stmt = select(User.id, User.full_name, User.email).where(User.id.in_(user_ids))
    result = await session.execute(stmt)
    out: dict[uuid.UUID, str] = {}
    for row in result.all():
        name = (row.full_name or "").strip() or row.email
        out[row.id] = name
    return out


async def _scan_counts_map(
    session: AsyncSession,
    *,
    project_ids: list[uuid.UUID],
) -> dict[uuid.UUID, dict[str, Any]]:
    """``{project_id: {scan_count, release_count, last_scan_at}}`` for the page.

    W3 #30 — list-row discoverability aggregates produced by a SINGLE
    ``GROUP BY project_id`` query over ``scans``:

      - ``scan_count``    = total scan attempts (any status),
      - ``release_count`` = COUNT of attempts whose status='succeeded'
                            (tracker §0.5: every succeeded scan = a release),
      - ``last_scan_at``  = MAX(created_at) of any attempt (last *attempt*,
                            NOT last success — mirrors the overview field of
                            the same name).

    Projects with no scans at all are absent from the result map — the caller
    overlays defaults ``(0, 0, None)`` onto those rows. The existing covering
    index ``ix_scans_project_created_at`` (project_id leading + created_at)
    serves the GROUP BY without an index scan over the whole table.
    """
    if not project_ids:
        return {}

    scan_count_col = func.count().label("scan_count")
    # scan-retention: a release is a *live* succeeded snapshot — exclude
    # superseded scans so release_count matches the Releases tab (which hides
    # them). scan_count / last_scan_at still count every attempt.
    release_count_col = func.count(
        case(
            (
                and_(
                    cast(Scan.status, String) == "succeeded",
                    Scan.superseded_at.is_(None),
                ),
                1,
            ),
        )
    ).label("release_count")
    last_scan_at_col = func.max(Scan.created_at).label("last_scan_at")

    stmt = (
        select(
            Scan.project_id,
            scan_count_col,
            release_count_col,
            last_scan_at_col,
        )
        .where(_among(Scan.project_id, project_ids))
        .group_by(Scan.project_id)
    )
    result = await session.execute(stmt)
    out: dict[uuid.UUID, dict[str, Any]] = {}
    for row in result.all():
        last_at: datetime | None = row.last_scan_at
        out[row.project_id] = {
            "scan_count": int(row.scan_count),
            "release_count": int(row.release_count),
            "last_scan_at": last_at,
        }
    return out


async def _team_name_map(
    session: AsyncSession,
    *,
    projects: list[Any],
) -> dict[uuid.UUID, str]:
    """``{team_id: team_name}`` for the page's projects (GitLab-style row
    breadcrumb: "{team} / {project}", see ProjectListPage). A cross-team
    list (the super admin's, who has no home team to scope by) otherwise
    renders every row identically; the team name is the only thing that
    tells them apart.
    """
    team_ids = {p.team_id for p in projects if getattr(p, "team_id", None) is not None}
    if not team_ids:
        return {}
    stmt = select(Team.id, Team.name).where(Team.id.in_(team_ids))
    result = await session.execute(stmt)
    return {row.id: row.name for row in result.all()}


async def _group_path_map(
    session: AsyncSession,
    *,
    projects: list[Any],
) -> dict[uuid.UUID, list[GroupBreadcrumbEntry]]:
    """``{project_id: [GroupBreadcrumbEntry, ...]}``, root-first, group itself last.

    Group-hierarchy Phase 4 PR 4-A. Two batched ``IN`` queries over the WHOLE
    page (never one per project, never one per project's ancestor):

      1. one ``IN`` on the page's distinct owning-group ids, gets each
         group's own ``id``/``name``/``slug``/``path`` (the ``path`` column
         already carries the ordered ancestor-id chain, see the ``Group``
         model docstring, no recursive query needed);
      2. one ``IN`` on the UNION of every ancestor id found across every
         group fetched in (1), gets those ancestors' ``name``/``slug`` so
         the chain can be rendered without a name-less id.

    A project whose owning group id cannot be resolved (should not happen,
    ``groups.id`` is ``ON DELETE RESTRICT`` from ``projects.group_id``, kept
    defensive rather than assumed) is simply absent from the returned map;
    the caller leaves ``ProjectPublic.group_path`` at its ``None`` default
    for that row rather than 500ing the whole list.
    """
    leaf_group_ids = {p.team_id for p in projects if getattr(p, "team_id", None) is not None}
    if not leaf_group_ids:
        return {}

    leaf_rows = (
        await session.execute(
            select(Group.id, Group.name, Group.slug, Group.path).where(
                Group.id.in_(leaf_group_ids)
            )
        )
    ).all()
    leaf_by_id = {r.id: r for r in leaf_rows}
    if not leaf_by_id:
        return {}

    ancestor_ids: set[uuid.UUID] = set()
    for r in leaf_rows:
        ancestor_ids.update(r.path)

    ancestor_by_id: dict[uuid.UUID, tuple[str, str]] = {}
    if ancestor_ids:
        ancestor_rows = (
            await session.execute(
                select(Group.id, Group.name, Group.slug).where(Group.id.in_(ancestor_ids))
            )
        ).all()
        ancestor_by_id = {r.id: (r.name, r.slug) for r in ancestor_rows}

    out: dict[uuid.UUID, list[GroupBreadcrumbEntry]] = {}
    for p in projects:
        leaf_id = getattr(p, "team_id", None)
        if leaf_id is None:
            continue
        leaf = leaf_by_id.get(leaf_id)
        if leaf is None:
            continue
        chain: list[GroupBreadcrumbEntry] = []
        for ancestor_id in leaf.path:
            info = ancestor_by_id.get(ancestor_id)
            if info is None:
                continue
            chain.append(GroupBreadcrumbEntry(id=ancestor_id, name=info[0], slug=info[1]))
        chain.append(GroupBreadcrumbEntry(id=leaf.id, name=leaf.name, slug=leaf.slug))
        out[p.id] = chain
    return out


async def enrich_project_rows(
    session: AsyncSession,
    *,
    projects: list[Any],
) -> tuple[
    dict[uuid.UUID, str],
    dict[uuid.UUID, dict[str, int]],
    dict[uuid.UUID, dict[str, Any]],
    dict[uuid.UUID, dict[str, int]],
    dict[uuid.UUID, str],
    dict[uuid.UUID, str],
    dict[uuid.UUID, list[GroupBreadcrumbEntry]],
]:
    """Return ``(status, severity_summary, counts, license_summary, created_by_name,
    team_name, group_path)``.

    All three maps are computed in BATCHED queries over the page's project ids —
    never per row. The caller overlays them onto each ``ProjectPublic`` row:

      - ``status_by_project.get(p.id)`` → ``latest_scan_status`` (None ⇒ "Idle"),
      - ``severity_summary_by_project.get(p.id)`` → ``severity_summary`` (absent
        ⇒ null; present ⇒ a four-bucket dict, all-zero when the succeeded scan had
        no CVE findings),
      - ``counts_by_project.get(p.id)`` → ``{scan_count, release_count,
        last_scan_at}`` (absent ⇒ caller defaults to ``(0, 0, None)`` — the
        project has no scans at all). W3 #30 discoverability aggregates.
      - ``team_name_by_team.get(p.team_id)`` → ``team_name``, keyed by
        **team_id**, not project id (a page's projects usually share teams,
        so this is the one map the caller indexes differently).
      - ``group_path_by_project.get(p.id)`` → ``group_path`` (absent ⇒ null,
        should not happen, see ``_group_path_map``'s own docstring). Two
        batched ``IN`` queries over the whole page (group-hierarchy Phase 4
        PR 4-A), not one per project.

    A pure read with NO auth check: the caller has already team-scoped ``projects``.
    Returns empty dicts for an empty page (no SQL issued).
    """
    if not projects:
        return {}, {}, {}, {}, {}, {}, {}

    project_ids = [p.id for p in projects]

    status_by_project = await _latest_attempt_status_map(session, projects=projects)
    succeeded_by_project = await _latest_succeeded_scan_id_map(
        session, project_ids=project_ids
    )
    severity_summary_by_project = await _severity_summary_map(
        session, succeeded_by_project=succeeded_by_project
    )
    counts_by_project = await _scan_counts_map(session, project_ids=project_ids)
    license_summary_by_project = await _license_summary_map(
        session, succeeded_by_project=succeeded_by_project
    )
    created_by_name_by_project = await _created_by_user_name_map(
        session, projects=projects
    )
    team_name_by_team = await _team_name_map(session, projects=projects)
    group_path_by_project = await _group_path_map(session, projects=projects)

    return (
        status_by_project,
        severity_summary_by_project,
        counts_by_project,
        license_summary_by_project,
        created_by_name_by_project,
        team_name_by_team,
        group_path_by_project,
    )


__all__ = ["enrich_project_rows"]
