# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
License catalog services — Phase 3 PR #12 (Licenses tab + drawer).

Two top-level entry points, each invoked from the matching router endpoint:

- :func:`list_project_licenses`
- :func:`get_license_finding_detail`

Why a new module?
-----------------
``services/project_detail_service.py`` owns project-level aggregation reads
that span Overview and Components, where licenses appear as a column on a
per-component row. The Licenses tab is a different read shape — *one row per
distinct license in the latest scan*, with a per-license drawer — and the
detail endpoint is keyed by ``license_findings.id``, not the project. Keeping
that read in its own module mirrors PR #11's split between
``project_detail_service`` and ``vulnerability_service``.

Read-only by design
-------------------
License findings carry no analyst workflow: ORT's ruleset is the authoritative
classifier, so categories (allowed / conditional / forbidden / unknown) and
kinds (declared / concluded / detected) are immutable once persisted. There is
no PATCH endpoint, no transition matrix, and no ``if_match`` token — the
drawer is a pure read.

Authorization
-------------
- List: ``ProjectForbidden`` (403) on cross-team. Existence of a project is
  not a secret across teams (PR #10 pattern).
- Detail: ``LicenseFindingNotFound`` (404) on cross-team — a license_finding
  row is keyed by an opaque UUID, so we existence-hide cross-team reads in
  the same way the vulnerability and component drawers do (PR #10 / PR #11).

Both code paths emit a ``log.warning("authz.cross_team_attempt", ...)``
*before* raising so SOC tooling sees the rejection regardless of which HTTP
status the caller observes.

Search safety
-------------
User-supplied ``search`` is run through :func:`core.sql_safety.escape_like`
and compared with an explicit ESCAPE clause so attackers cannot collapse
the filter to "match everything" with bare ``%`` / ``_`` characters.

Aggregation only — no denormalization
-------------------------------------
Distribution counts and ``affected_count`` are computed at query time. We do
not add a new ``ort_rule_id`` column or a precomputed ``license_summary``
table; the existing indexes
(``ix_license_findings_scan_id`` + ``ix_licenses_category``) are sufficient
for the latest-scan working set.
"""

from __future__ import annotations

import uuid
from typing import Any, NamedTuple

import structlog
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from core.sql_safety import escape_like
from models import (
    Component,
    ComponentVersion,
    LicenseFinding,
    Project,
    Scan,
)
from models import (
    License as LicenseModel,
)
from services.license_conflict import CONFLICT_VERDICT_VALUES, ConflictVerdict, assess
from services.license_flags import REVIEW_FLAG_VALUES
from services.license_translations import license_summary
from services.project_detail_service import _license_rank_case
from services.project_service import ProjectError, ProjectForbidden, ProjectNotFound
from services.scan_resolution import resolve_snapshot_scan_id

log = structlog.get_logger("license.service")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class LicenseError(ProjectError):
    """Base class for license-domain errors. Each carries an HTTP status."""

    status_code: int = 400
    title: str = "License Error"


class LicenseFindingNotFound(LicenseError):
    status_code = 404
    title = "License Finding Not Found"


class LicenseListPage(NamedTuple):
    """What :func:`list_project_licenses` returns.

    A NamedTuple rather than a plain tuple because the result grew past the
    point where positional reads are honest — ``declared_license`` and
    ``conflict_summary`` (gap #27) joined the original three. Callers can still
    unpack it, and should end the unpacking with ``*_`` so a later field does
    not break them.
    """

    items: list[dict[str, Any]]
    distribution: dict[str, int]
    total: int
    declared_license: str | None
    conflict_summary: dict[str, int] | None


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# All license_category ENUM values for filter validation.
_ALL_CATEGORY_VALUES: frozenset[str] = frozenset({"allowed", "conditional", "forbidden", "unknown"})
_ALL_KIND_VALUES: frozenset[str] = frozenset({"declared", "concluded", "detected"})

# Valid ``review_flag`` filter values (Phase D). Sourced from the classifier's
# single source of truth so the filter can never accept a token the persistence
# layer would never store.
_REVIEW_FLAG_VALUES: frozenset[str] = frozenset(REVIEW_FLAG_VALUES)

# Distribution buckets — always emitted (zero if absent) so the bar chart
# renders a stable axis. Order is the UI's "worst first" presentation.
_DISTRIBUTION_KEYS = ("forbidden", "conditional", "allowed", "unknown")

# Valid ``conflict`` filter values (gap #27), sourced from the verdict
# vocabulary so the filter can never accept a token no row can carry.
_CONFLICT_VERDICT_VALUES: frozenset[str] = frozenset(CONFLICT_VERDICT_VALUES)

# Ceiling on how many distinct licenses a conflict filter will judge in one
# request. Verdicts are computed in Python (the rules are regex + a matrix, not
# SQL), so filtering by verdict means judging every license in the scan before
# the page can be selected. A scan carrying more distinct licenses than this
# has something wrong with it; we log and fall back to no verdict filter rather
# than build an IN clause of unbounded width.
_CONFLICT_JUDGE_CAP = 2000

# Pagination + sort caps.
_LIST_LIMIT_DEFAULT = 50
_LIST_LIMIT_MAX = 500
_VALID_SORT_KEYS = frozenset({"category", "name", "spdx_id", "affected_count"})

# Defense-in-depth cap on the ``affected_components`` array embedded in the
# license drawer payload. Without this, a permissive license against a large
# monorepo could materialize a many-thousand-row JSON list — security review
# Info #1 (PR #12) and Low #1 (PR #13). Clients fall back to the Components
# tab for the full list when ``affected_components_truncated`` is true.
_AFFECTED_COMPONENTS_CAP = 500


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


from core.authz import assert_team_access  # noqa: E402

# All cross-team guards in this module flow through `assert_team_access`
# so the `authz.cross_team_attempt` log shape is centralized.


def _normalize_category_filter(raw: list[str] | None) -> list[str] | None:
    """Drop unknown values; ``[]`` signals "no rows match", ``None`` means no filter."""
    if raw is None:
        return None
    cleaned = [c for c in raw if c in _ALL_CATEGORY_VALUES]
    if not cleaned:
        return []
    return cleaned


def _normalize_kind_filter(raw: list[str] | None) -> list[str] | None:
    if raw is None:
        return None
    cleaned = [k for k in raw if k in _ALL_KIND_VALUES]
    if not cleaned:
        return []
    return cleaned


async def judge_scan_licenses(
    session: AsyncSession,
    scan_id: uuid.UUID,
    outbound: str,
) -> dict[uuid.UUID, ConflictVerdict] | None:
    """Outbound-conflict verdict for every distinct license in ``scan_id``.

    Returns ``None`` when the scan carries more distinct licenses than this
    request will judge — "not assessed", which callers must keep distinct from
    an empty mapping ("assessed, nothing to say"). An empty dict flowing into a
    zeroed summary is exactly the misreport the summary's own contract forbids.

    Shared with :mod:`services.compliance_service`, which renders the grid the
    UI actually shows — the two surfaces must produce identical verdicts, and
    the way to guarantee that is one function rather than two that agree today.

    One extra query, run only for projects that declare an outbound license.
    Judging happens in Python because the rules are a class matrix plus regex
    classification, neither of which SQL can express — so the verdicts are
    computed once per request and joined to the page in memory rather than
    recomputed per row.

    The license row's SPDX id is preferred over its name: the id is what the
    classifier and the explicit pairs match on. A row with neither yields no
    entry, and the caller treats a missing entry as "not judged".
    """
    stmt = (
        select(
            LicenseModel.id.label("license_id"),
            LicenseModel.spdx_id.label("spdx_id"),
            LicenseModel.name.label("name"),
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .where(LicenseFinding.scan_id == scan_id)
        .group_by(LicenseModel.id, LicenseModel.spdx_id, LicenseModel.name)
        .limit(_CONFLICT_JUDGE_CAP + 1)
    )
    rows = list((await session.execute(stmt)).all())
    if len(rows) > _CONFLICT_JUDGE_CAP:
        # Not a silent truncation: judging a subset would put verdicts on some
        # rows and not others with nothing on screen to say which. Report "not
        # assessed" — a distinct state the caller surfaces as such, never as a
        # clean sweep — and say so in the log.
        log.warning(
            "license.conflict_judge_cap_exceeded",
            scan_id=str(scan_id),
            cap=_CONFLICT_JUDGE_CAP,
        )
        return None

    verdicts: dict[uuid.UUID, ConflictVerdict] = {}
    for row in rows:
        candidate = row.spdx_id or row.name
        if not candidate:
            continue
        verdict = assess([candidate], outbound=outbound)
        if verdict is not None:
            verdicts[row.license_id] = verdict
    return verdicts


# ---------------------------------------------------------------------------
# List endpoint
# ---------------------------------------------------------------------------


async def list_project_licenses(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    actor: CurrentUser,
    limit: int = _LIST_LIMIT_DEFAULT,
    offset: int = 0,
    categories: list[str] | None = None,
    kinds: list[str] | None = None,
    search: str | None = None,
    sort: str = "category",
    order: str = "desc",
    review_flag: str | None = None,
    conflict: str | None = None,
    snapshot_scan_id: uuid.UUID | None = None,
) -> LicenseListPage:
    """
    Page of licenses for the project's latest scan + the global distribution.

    ``snapshot_scan_id`` (feature #28) optionally pins the listing to a SPECIFIC
    succeeded snapshot instead of the latest succeeded scan; validated via
    :func:`services.scan_resolution.resolve_snapshot_scan_id` (cross-project /
    non-succeeded / nonexistent → :class:`SnapshotScanNotFound` → 404 at router).

    Returns ``(items, distribution, total, declared_license, conflict_summary)``:

    - ``items``: list of plain dicts shaped to
      :class:`schemas.license_detail.LicenseListItem`.
    - ``distribution``: dict keyed by category with counts of distinct
      component_versions in the latest scan that carry that category. Always
      contains all four keys (zero if absent). Computed in the same trip as
      the items so the Overview tab's ``license_distribution`` and the
      Licenses tab share a single source of truth.
    - ``total``: total number of distinct licenses (post-filter) for paging.
    - ``declared_license``: the project's outbound license, echoed so the tab
      can say what the verdicts were measured against. ``None`` when undeclared.
    - ``conflict_summary``: verdict counts across every license in the scan
      (unfiltered, like ``distribution``). ``None`` when no outbound license is
      declared — the absence says "not assessed", which a zeroed summary would
      misreport as "nothing found".

    ``conflict`` filters to one verdict. It is applied by judging every license
    in the scan and constraining the query to the matching ids, so paging and
    ``total`` stay consistent with the filter (an in-page filter would report a
    total the user cannot page to). With no outbound license declared the
    filter matches nothing, because nothing carries a verdict.

    Authorization
    -------------
    - ``ProjectNotFound`` (404) if the project id doesn't exist.
    - ``ProjectForbidden`` (403) if the actor is not a team member. We log
      ``authz.cross_team_attempt`` before raising.

    If the project has no SUCCEEDED scan, returns an empty result with success,
    not 404.
    """
    if sort not in _VALID_SORT_KEYS:
        raise LicenseError(f"unsupported sort key: {sort!r}")
    if order not in {"asc", "desc"}:
        raise LicenseError(f"unsupported order: {order!r}")

    limit = max(min(int(limit), _LIST_LIMIT_MAX), 1)
    offset = max(int(offset), 0)

    project_result = await session.execute(select(Project).where(Project.id == project_id))
    project = project_result.scalar_one_or_none()
    if project is None:
        raise ProjectNotFound(f"project {project_id} not found")

    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="project_licenses",
        resource_id=str(project_id),
        deny=lambda: ProjectForbidden(
            f"actor is not a member of team {project.team_id}"
        ),
    )

    empty_distribution: dict[str, int] = dict.fromkeys(_DISTRIBUTION_KEYS, 0)

    # Anchor on the resolved snapshot scan — the pinned ``snapshot_scan_id`` when
    # given (feature #28), else the latest SUCCEEDED scan; never
    # ``project.latest_scan_id`` (the last *attempted* scan). The Licenses tab
    # must reflect the same scan the build gate / overview use. See
    # ``services.scan_resolution``. An invalid pinned id raises
    # SnapshotScanNotFound → 404 at the router.
    outbound = (project.declared_license or "").strip() or None

    scan_id = await resolve_snapshot_scan_id(session, project_id, snapshot_scan_id)
    if scan_id is None:
        return LicenseListPage([], empty_distribution, 0, outbound, None)

    category_filter = _normalize_category_filter(categories)
    if category_filter == []:
        # Caller passed only invalid categories — match nothing without 422.
        # Distribution still reflects the underlying scan so the chart isn't
        # zeroed out behind a stale filter.
        distribution = await _compute_distribution(session, scan_id)
        return LicenseListPage([], distribution, 0, outbound, None)
    kind_filter = _normalize_kind_filter(kinds)
    if kind_filter == []:
        distribution = await _compute_distribution(session, scan_id)
        return LicenseListPage([], distribution, 0, outbound, None)

    # Gap #27 — one verdict per license in the scan, computed before the page
    # is selected so the verdict filter can constrain the query itself.
    verdicts: dict[uuid.UUID, ConflictVerdict] = {}
    conflict_summary: dict[str, int] | None = None
    if outbound is not None:
        judged_scan = await judge_scan_licenses(session, scan_id, outbound)
        if judged_scan is not None:
            verdicts = judged_scan
            conflict_summary = dict.fromkeys(_CONFLICT_VERDICT_VALUES, 0)
            for judged in verdicts.values():
                conflict_summary[judged.verdict] += 1

    # Aggregate per-license inside the latest scan. We pick a representative
    # finding per (license, kind) by MIN(license_findings.id) so every list
    # item has a stable handle for the drawer URL — UUIDv7-ish ordering is
    # deterministic enough for "first finding" semantics, and avoids needing
    # a window function.
    rank = _license_rank_case()

    base = (
        select(
            LicenseModel.id.label("license_id"),
            LicenseModel.spdx_id.label("spdx_id"),
            LicenseModel.name.label("name"),
            LicenseModel.category.label("category"),
            LicenseModel.is_osi_approved.label("is_osi_approved"),
            LicenseModel.is_fsf_libre.label("is_fsf_libre"),
            LicenseModel.review_flag.label("review_flag"),
            func.min(cast(LicenseFinding.kind, String)).label("kind"),
            # Postgres has no built-in `min(uuid)` operator class. Cast to text
            # for the aggregate (UUID strings sort lexicographically, which is
            # deterministic enough for "first finding" semantics) and let
            # Pydantic v2 coerce the result back to UUID at the schema layer.
            func.min(cast(LicenseFinding.id, String)).label("sample_finding_id"),
            func.count(func.distinct(LicenseFinding.component_version_id)).label("affected_count"),
            rank.label("rank"),
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .where(LicenseFinding.scan_id == scan_id)
        .group_by(
            LicenseModel.id,
            LicenseModel.spdx_id,
            LicenseModel.name,
            LicenseModel.category,
            LicenseModel.is_osi_approved,
            LicenseModel.is_fsf_libre,
            LicenseModel.review_flag,
        )
    )

    if review_flag is not None:
        # Filter to a single AI review class (Phase D). Unknown values collapse
        # the result to empty without a 422 — same tolerant posture as the
        # category / kind filters above. The partial index ``ix_licenses_review_flag``
        # (migration 0036) serves the non-NULL predicate.
        if review_flag not in _REVIEW_FLAG_VALUES:
            distribution = await _compute_distribution(session, scan_id)
            return LicenseListPage([], distribution, 0, outbound, conflict_summary)
        base = base.where(LicenseModel.review_flag == review_flag)

    if conflict is not None:
        # Unknown verdict tokens collapse the result to empty without a 422 —
        # the same tolerant posture as the category / kind / review_flag
        # filters. So does a filter on a project with no outbound license:
        # nothing was judged, so nothing can match.
        matching_ids = (
            [
                license_id
                for license_id, judged in verdicts.items()
                if judged.verdict == conflict
            ]
            if conflict in _CONFLICT_VERDICT_VALUES
            else []
        )
        if not matching_ids:
            distribution = await _compute_distribution(session, scan_id)
            return LicenseListPage([], distribution, 0, outbound, conflict_summary)
        base = base.where(LicenseModel.id.in_(matching_ids))

    if category_filter:
        # Compare against text since `category` is a Postgres ENUM and bind
        # parameters arrive as Python strings — see PR #10 CI fix 69d9f1c.
        base = base.where(cast(LicenseModel.category, String).in_(category_filter))

    if kind_filter:
        # `kind` is the per-finding ENUM; the HAVING-equivalent filter needs
        # to apply to the kinds present in the group. We push it into the
        # WHERE clause: include only findings of the requested kinds, then
        # group. This means a license whose findings are ALL of an excluded
        # kind disappears from the list, which is the desired UX.
        base = base.where(cast(LicenseFinding.kind, String).in_(kind_filter))

    if search:
        # Escape LIKE metacharacters and pass the escape character explicitly
        # so Postgres uses '\' not the default ESCAPE behaviour.
        safe = escape_like(search.strip())
        like = f"%{safe}%"
        base = base.where(
            or_(
                LicenseModel.spdx_id.ilike(like, escape="\\"),
                LicenseModel.name.ilike(like, escape="\\"),
            )
        )

    # Sorting.
    primary: Any
    if sort == "category":
        # rank ranges 0..3; "worse first" matches the Licenses tab UX where
        # forbidden bubbles up.
        primary = rank.desc() if order == "desc" else rank.asc()
    elif sort == "name":
        primary = LicenseModel.name.desc() if order == "desc" else LicenseModel.name.asc()
    elif sort == "spdx_id":
        # NULLs last so unmatched LicenseRef-* rows trail SPDX rows.
        spdx_col = LicenseModel.spdx_id
        primary = spdx_col.desc().nullslast() if order == "desc" else spdx_col.asc().nullslast()
    else:  # affected_count
        count_col = func.count(func.distinct(LicenseFinding.component_version_id))
        primary = count_col.desc() if order == "desc" else count_col.asc()

    # Stable tiebreak so pagination is deterministic across pages.
    order_clauses = [primary, LicenseModel.name.asc(), LicenseModel.id.asc()]

    items_stmt = base.order_by(*order_clauses).limit(limit).offset(offset)
    count_stmt = select(func.count()).select_from(base.subquery())

    items_result = await session.execute(items_stmt)
    rows = list(items_result.all())
    count_result = await session.execute(count_stmt)
    total = int(count_result.scalar_one())

    # Distribution is computed unfiltered — it represents the project's
    # license posture, not the active page filter. Single source of truth
    # with the Overview tab's license_distribution.
    distribution = await _compute_distribution(session, scan_id)

    items: list[dict[str, Any]] = []
    for r in rows:
        # C1a — plain-language summary (EN authoritative + advisory KO),
        # resolved from the code catalog by SPDX id. Both are None for ids
        # outside the catalog (LicenseRef-*, compound expressions).
        summary = license_summary(r.spdx_id)
        judged_row = verdicts.get(r.license_id)
        items.append(
            {
                "conflict": (
                    {
                        "verdict": judged_row.verdict,
                        "why": judged_row.why,
                        "dependency_class": judged_row.dependency_class,
                    }
                    if judged_row is not None
                    else None
                ),
                "id": r.sample_finding_id,
                "license_id": r.license_id,
                "spdx_id": r.spdx_id,
                "name": r.name,
                "summary": summary.en if summary else None,
                "summary_ko": summary.ko if summary else None,
                "category": r.category,
                "kind": r.kind,
                "affected_count": int(r.affected_count),
                "is_osi_approved": bool(r.is_osi_approved),
                "is_fsf_libre": bool(r.is_fsf_libre),
                "review_flag": r.review_flag,
                "sample_finding_id": r.sample_finding_id,
            }
        )

    return LicenseListPage(items, distribution, total, outbound, conflict_summary)


async def _compute_distribution(
    session: AsyncSession,
    scan_id: uuid.UUID,
) -> dict[str, int]:
    """
    Distinct component_versions per license category in ``scan_id``.

    A component_version that carries multiple licenses contributes once per
    *category bucket* (DISTINCT cv per category). This matches the Overview
    tab's bucketing where each cv is counted in the worst category it owns.
    Unlike the Overview, here we count each category independently — a cv
    can appear in both ``forbidden`` and ``allowed`` buckets if it carries
    licenses from both. That's the right shape for the Licenses bar chart
    where each bar represents "components touched by ANY license in this
    category", not "components classified as their worst category".

    Returns a dict with all four bucket keys present (zero if absent).
    """
    stmt = (
        select(
            cast(LicenseModel.category, String).label("category"),
            func.count(func.distinct(LicenseFinding.component_version_id)).label("n"),
        )
        .select_from(LicenseFinding)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .where(LicenseFinding.scan_id == scan_id)
        .group_by(cast(LicenseModel.category, String))
    )
    result = await session.execute(stmt)
    counts: dict[str, int] = dict.fromkeys(_DISTRIBUTION_KEYS, 0)
    for row in result.all():
        if row.category in counts:
            counts[row.category] = int(row.n)
    return counts


# ---------------------------------------------------------------------------
# Detail endpoint
# ---------------------------------------------------------------------------



def _osori_reference(spdx_id: str | None) -> dict[str, object] | None:
    """OSORI's record for *spdx_id*, shaped for the wire.

    Imported lazily: the snapshot is ~140 KB of package data and only the
    license drawer ever asks for it.
    """
    if not spdx_id:
        return None
    from services.license_osori import osori_license, osori_source

    record = osori_license(spdx_id)
    if record is None:
        return None
    return {
        "name": record.name,
        "notification_required": record.notification_required,
        "source_disclosure": record.source_disclosure,
        "restrictions": [
            f"{name} (level {level})" if level is not None else name
            for name, level in record.restrictions
        ],
        "source": osori_source(),
    }


async def get_license_finding_detail(
    session: AsyncSession,
    *,
    finding_id: uuid.UUID,
    actor: CurrentUser,
) -> dict[str, Any]:
    """
    Drawer payload for a single ``license_findings`` row.

    Resolves the project + team via ``finding → scan → project``. Existence-
    hides cross-team rows (404 instead of 403) so an unauthorized caller
    cannot discover that a finding id is in use elsewhere — same policy as
    the component and vulnerability drawers.

    Returns a plain dict shaped to
    :class:`schemas.license_detail.LicenseDetailResponse`.
    """
    stmt = (
        select(LicenseFinding, LicenseModel, Project)
        .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
        .join(Scan, Scan.id == LicenseFinding.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(LicenseFinding.id == finding_id)
    )
    row = (await session.execute(stmt)).first()
    if row is None:
        raise LicenseFindingNotFound(f"license finding {finding_id} not found")
    finding, lic, project = row[0], row[1], row[2]

    # Hide existence: 404 not 403 — we don't leak that the row exists in
    # another team.
    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="license_finding",
        resource_id=str(finding_id),
        deny=lambda: LicenseFindingNotFound(
            f"license finding {finding_id} not found"
        ),
    )

    affected_components, total, truncated = await _load_affected_components(
        session,
        scan_id=finding.scan_id,
        license_id=finding.license_id,
    )

    # raw_data is best-effort. The shape is not contractual — frontends
    # render defensively. We expose the whole JSONB blob so the UI can show
    # ORT match excerpts, copyrights, detector scores, etc., as they appear,
    # without requiring a backend change for every new field ORT emits.
    raw_match: dict[str, Any] | None
    if finding.raw_data:
        raw_match = dict(finding.raw_data)
    else:
        raw_match = None

    summary = license_summary(lic.spdx_id)
    return {
        "id": finding.id,
        # S5-B — OSORI's reading of this license, when it has one. Its own
        # object, never folded into `category` / `summary`: those are this
        # deployment's classification (52 licenses, pinned by contract tests,
        # consumed by the build gate) and OSORI is an outside opinion covering
        # ~670. Most valuable exactly where `summary` is null.
        "osori": _osori_reference(lic.spdx_id),
        "license_id": lic.id,
        "spdx_id": lic.spdx_id,
        "name": lic.name,
        "summary": summary.en if summary else None,
        "summary_ko": summary.ko if summary else None,
        "category": lic.category,
        "is_osi_approved": bool(lic.is_osi_approved),
        "is_fsf_libre": bool(lic.is_fsf_libre),
        "is_deprecated_license_id": bool(lic.is_deprecated_license_id),
        "review_flag": lic.review_flag,
        "reference_url": lic.reference_url,
        "finding_kind": finding.kind,
        "ort_match": raw_match,
        "affected_components": affected_components,
        "affected_components_truncated": truncated,
        "affected_components_total": total,
        "created_at": lic.created_at,
        "updated_at": lic.updated_at,
    }


async def _load_affected_components(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
    license_id: uuid.UUID,
) -> tuple[list[dict[str, Any]], int, bool]:
    """All component_versions in the same scan that carry the same license,
    capped at :data:`_AFFECTED_COMPONENTS_CAP` rows.

    Returns ``(items, total, truncated)`` where ``items`` is the response
    payload (≤ cap), ``total`` is the un-capped row count, and ``truncated``
    is true iff ``total > cap``. The cap is applied with ``LIMIT cap+1`` so
    we detect truncation in the same trip as the items query and avoid a
    separate ``COUNT(*)`` round-trip in the common (under-cap) case — when
    we *do* see the sentinel row, we issue a follow-up exact count for the
    response envelope.

    The same (cv, license) pair can appear under multiple kinds (declared
    *and* concluded *and* detected) and across different ``source_path``
    files. We collapse duplicates per (cv, kind) by picking the
    lexicographically smallest source_path; the drawer is a summary, not an
    audit log of every file ORT looked at.
    """
    cap = _AFFECTED_COMPONENTS_CAP
    stmt = (
        select(
            ComponentVersion.id.label("component_version_id"),
            Component.name.label("component_name"),
            ComponentVersion.version.label("version"),
            cast(LicenseFinding.kind, String).label("kind"),
            func.min(LicenseFinding.source_path).label("source_path"),
        )
        .select_from(LicenseFinding)
        .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
        .join(Component, Component.id == ComponentVersion.component_id)
        .where(LicenseFinding.scan_id == scan_id)
        .where(LicenseFinding.license_id == license_id)
        .group_by(
            ComponentVersion.id,
            Component.name,
            ComponentVersion.version,
            cast(LicenseFinding.kind, String),
        )
        .order_by(Component.name.asc(), ComponentVersion.version.asc())
        .limit(cap + 1)
    )
    rows = (await session.execute(stmt)).all()
    truncated = len(rows) > cap
    items = [
        {
            "component_version_id": r.component_version_id,
            "component_name": r.component_name,
            "version": r.version,
            "kind": r.kind,
            "source_path": r.source_path,
        }
        for r in rows[:cap]
    ]
    if not truncated:
        total = len(items)
    else:
        # Only pay for the count when the cap actually fired.
        count_stmt = (
            select(func.count())
            .select_from(
                select(
                    ComponentVersion.id,
                    cast(LicenseFinding.kind, String).label("kind"),
                )
                .select_from(LicenseFinding)
                .join(
                    ComponentVersion,
                    ComponentVersion.id == LicenseFinding.component_version_id,
                )
                .where(LicenseFinding.scan_id == scan_id)
                .where(LicenseFinding.license_id == license_id)
                .group_by(
                    ComponentVersion.id,
                    cast(LicenseFinding.kind, String),
                )
                .subquery()
            )
        )
        total = int((await session.execute(count_stmt)).scalar_one())
    return items, total, truncated


__all__ = [
    "LicenseError",
    "LicenseFindingNotFound",
    "get_license_finding_detail",
    "list_project_licenses",
]
