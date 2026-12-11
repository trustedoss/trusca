# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Component Approval Workflow service — Phase 4 PR #15.

Entry points (all async, all invoked from the matching router endpoints):
  - list_approvals
  - get_approval
  - create_approval
  - transition_approval
  - delete_approval

Audit:
  The SQLAlchemy ``before_flush`` listener in ``core/audit.py`` automatically
  emits an ``audit_logs`` row for every INSERT / UPDATE / DELETE on domain rows.
  Service code must never call ``session.add(AuditLog(...))`` directly.  The
  request context (``user_id``, ``team_id``, ``request_id``) must be bound into
  ``audit_context`` before the flush — this is done by the middleware and the
  ``get_current_user`` dependency at the request boundary, so service code has
  no extra obligation.

RBAC / existence-hide contract:
  Non-members see 404, not 403, for every per-resource operation (get_approval,
  transition_approval, delete_approval).  This is the "existence-hide"
  pattern.  For the
  list endpoint, super_admin sees all rows; everyone else sees only their team.

Optimistic concurrency (ETag):
  ``transition_approval`` takes an ``if_match: int`` argument that must equal
  the row's current ``version``.  The row is fetched with ``with_for_update()``
  to close the TOCTOU race.
  A mismatch returns 412 with ``approval_etag_mismatch`` extension.

State machine:
  pending       → under_review, rejected
  under_review  → approved, rejected
  approved      → (terminal)
  rejected      → (terminal)
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import structlog
from sqlalchemy import String, and_, cast, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from core.authz import assert_team_access, group_visibility_filter, super_admin_reaches
from core.plural import noun
from core.security import CurrentUser
from models import ComponentApproval, Project, Team, User
from models.component_approval import APPROVAL_STATUS_VALUES, ApprovalStatus
from models.scan import (  # explicit import avoids implicit lazy load
    Component,
    ComponentVersion,
    License,
    LicenseFinding,
    Scan,
    ScanComponent,
)

if TYPE_CHECKING:
    from schemas.approvals import ApprovalOut

log = structlog.get_logger("component_approval.service")


# ---------------------------------------------------------------------------
# Result envelope for the list endpoint — P1 #6
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovalListRow:
    """One approval row plus display fields for the cross-project list UI.

    The component / project FK relationships are intentionally NOT declared
    on ComponentApproval (cross-domain, one-way per the model docstring), so
    we cannot ``selectinload`` them. Instead the list service fetches the
    display fields with two batched IN(...) lookups and returns them
    alongside the ORM row in this envelope.
    """

    approval: ComponentApproval
    component_name: str | None
    component_purl: str | None
    project_name: str | None
    project_slug: str | None
    # B2: the requester, resolved the same batched way and by the same rule as
    # `created_by_user_name` on the project list (full_name or email). The
    # queue showed the first eight characters of a UUID, which names nobody
    # and cannot be chased up. None when the requester row is gone, or when
    # the approval was raised by automation and carries no user id at all.
    requested_by_name: str | None


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class ApprovalError(Exception):
    """Base class for approval-domain errors. Each carries an HTTP status code."""

    status_code: int = 400
    title: str = "Approval Error"


class ApprovalNotFound(ApprovalError):
    status_code = 404
    title = "Approval Not Found"


class ApprovalAlreadyOpen(ApprovalError):
    """409 — an open (pending / under_review) approval already exists for this component+project."""

    status_code = 409
    title = "Approval Already Open"
    extensions: dict[str, object] = {"approval_already_open": True}


class ApprovalInvalidTransition(ApprovalError):
    """409 — the requested state transition is not permitted by the matrix."""

    status_code = 409
    title = "Invalid Approval Transition"

    def __init__(self, message: str, *, allowed_to: list[str] | None = None) -> None:
        super().__init__(message)
        self.allowed_to: list[str] = list(allowed_to or [])
        self.extensions: dict[str, object] = {
            "approval_invalid_transition": True,
            "allowed_to": self.allowed_to,
        }


class ApprovalEtagMismatch(ApprovalError):
    """412 — If-Match version did not match the row's current version."""

    status_code = 412
    title = "Approval ETag Mismatch"
    extensions: dict[str, object] = {"approval_etag_mismatch": True}


class ApprovalTerminalState(ApprovalError):
    """409 — the approval is in a terminal state and cannot be deleted."""

    status_code = 409
    title = "Approval Terminal State"
    extensions: dict[str, object] = {"approval_terminal_state": True}


class ApprovalForbidden(ApprovalError):
    """403 — actor lacks the required role to perform this operation."""

    status_code = 403
    title = "Forbidden"


class ApprovalInvalidStatusFilter(ApprovalError):
    """422 — the ``status`` filter contains a token outside the status vocabulary.

    Mirrors the router-level Query ``pattern`` validation (which also yields a
    422 problem for HTTP callers); this exception is the defensive equivalent
    for direct service callers and keeps both layers on the same vocabulary
    (``APPROVAL_STATUS_VALUES``).
    """

    status_code = 422
    title = "Invalid Status Filter"


# ---------------------------------------------------------------------------
# Transition matrix
# ---------------------------------------------------------------------------

# States that a caller can transition TO via PATCH (never "pending" — the
# server assigns that on creation).
_TRANSITION_MAP: dict[str, frozenset[str]] = {
    ApprovalStatus.pending: frozenset(
        {ApprovalStatus.under_review, ApprovalStatus.rejected}
    ),
    ApprovalStatus.under_review: frozenset(
        {ApprovalStatus.approved, ApprovalStatus.rejected}
    ),
    ApprovalStatus.approved: frozenset(),
    ApprovalStatus.rejected: frozenset(),
}

_TERMINAL_STATES: frozenset[str] = frozenset(
    {ApprovalStatus.approved, ApprovalStatus.rejected}
)

# Transitions that require role >= team_admin within the approval's team.
_REQUIRES_TEAM_ADMIN: frozenset[str] = frozenset(
    {ApprovalStatus.under_review, ApprovalStatus.approved, ApprovalStatus.rejected}
)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=UTC)


async def _role_in_team(
    session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID
) -> str | None:
    """Return the actor's role in *team_id*, or None if not a member."""
    if await super_admin_reaches(session, actor, team_id):
        return "super_admin"
    return actor.team_roles.get(team_id)


async def _has_team_admin(session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID) -> bool:
    role = await _role_in_team(session, actor, team_id)
    return role in {"group_admin", "super_admin"}


# ---------------------------------------------------------------------------
# list_approvals
# ---------------------------------------------------------------------------


async def list_approvals(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    status_filter: str | None = None,
    team_id: uuid.UUID | None = None,
    project_id: uuid.UUID | None = None,
    requested_by_user_id: uuid.UUID | None = None,
    from_dt: datetime | None = None,
    to_dt: datetime | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[ApprovalListRow], int]:
    """
    Return a paginated list of approvals.

    super_admin sees all rows; any other role sees only their own team's rows.
    An explicit ``team_id`` filter further restricts the result set (callers
    cannot use it to bypass the team-membership gate — if a non-super_admin
    passes a team_id they don't belong to, their own team filter applies and
    the query will return 0 results for that alien team_id).
    """
    page = max(page, 1)
    page_size = max(min(page_size, 200), 1)

    base = select(ComponentApproval)
    count_base = select(func.count()).select_from(ComponentApproval)

    # --- tenant gate ---
    # Restrict to the actor's own (cascade-expanded, when the flag is on)
    # teams; ignore any caller-supplied team_id that is outside this set.
    # Phase 2 PR 2-C: was `ComponentApproval.team_id.in_(actor.team_ids)`.
    tenant = group_visibility_filter(actor, ComponentApproval.team_id)
    if tenant is not None:
        base = base.where(tenant)
        count_base = count_base.where(tenant)

    if team_id is not None:
        base = base.where(ComponentApproval.team_id == team_id)
        count_base = count_base.where(ComponentApproval.team_id == team_id)

    if project_id is not None:
        # B2: narrows the queue to one project, which is what the governance
        # band on a project page links to. (The dashboard tile counts the
        # whole portfolio and deliberately still links to the whole queue.)
        # It cannot widen anything. What makes that true is that the tenant
        # gate is applied to BOTH the row query and the count query, not the
        # order these clauses appear in: `.where()` is conjunctive, so moving
        # this above the gate would produce identical SQL. A project in
        # someone else's team therefore returns an empty page rather than a
        # permission error, which is the same answer an id that does not
        # exist gets, and nothing tells the caller which of the two it was.
        base = base.where(ComponentApproval.project_id == project_id)
        count_base = count_base.where(ComponentApproval.project_id == project_id)

    if status_filter is not None:
        # M-13 — accept a single status OR a comma-separated list
        # ("pending,under_review"). Tokens are validated against the model's
        # status vocabulary; any invalid token (including the empty string)
        # raises a 422 domain error. A single value degenerates to a
        # one-element IN(...) — same rows as the previous equality filter.
        statuses = status_filter.split(",")
        invalid = [tok for tok in statuses if tok not in APPROVAL_STATUS_VALUES]
        if invalid:
            raise ApprovalInvalidStatusFilter(
                f"Invalid status filter {noun(len(invalid), 'token')}: "
                f"{', '.join(repr(t) for t in invalid)}. "
                f"Allowed values: {', '.join(APPROVAL_STATUS_VALUES)}."
            )
        base = base.where(ComponentApproval.status.in_(statuses))
        count_base = count_base.where(ComponentApproval.status.in_(statuses))

    if requested_by_user_id is not None:
        base = base.where(ComponentApproval.requested_by_user_id == requested_by_user_id)
        count_base = count_base.where(
            ComponentApproval.requested_by_user_id == requested_by_user_id
        )

    if from_dt is not None:
        base = base.where(ComponentApproval.requested_at >= from_dt)
        count_base = count_base.where(ComponentApproval.requested_at >= from_dt)

    if to_dt is not None:
        base = base.where(ComponentApproval.requested_at <= to_dt)
        count_base = count_base.where(ComponentApproval.requested_at <= to_dt)

    total = int((await session.execute(count_base)).scalar_one())

    rows_stmt = (
        base.order_by(ComponentApproval.requested_at.desc(), ComponentApproval.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = list((await session.execute(rows_stmt)).scalars().all())

    # P1 #6 — batch-load component name/purl + project name/slug so the UI
    # can render real labels in the Component / Project columns instead of
    # the first 8 chars of a UUID. Two indexed IN(...) lookups; both empty
    # if the page is empty so an actor with zero approvals still pays nothing.
    comp_ids = {r.component_id for r in rows}
    proj_ids = {r.project_id for r in rows}
    comp_meta: dict[uuid.UUID, tuple[str, str]] = {}
    proj_meta: dict[uuid.UUID, tuple[str, str]] = {}
    if comp_ids:
        comp_rows = (
            await session.execute(
                select(Component.id, Component.name, Component.purl).where(
                    Component.id.in_(comp_ids)
                )
            )
        ).all()
        comp_meta = {cid: (cname, cpurl) for cid, cname, cpurl in comp_rows}
    if proj_ids:
        proj_rows = (
            await session.execute(
                select(Project.id, Project.name, Project.slug).where(
                    Project.id.in_(proj_ids)
                )
            )
        ).all()
        proj_meta = {pid: (pname, pslug) for pid, pname, pslug in proj_rows}

    # B2: third lookup, same shape and the same naming rule as
    # `_created_by_user_name_map` in project_list_enrichment.py: full_name if
    # it has one, else the email. No new exposure class; the project list has
    # rendered a creator's name this way since it existed, and an approval is
    # already visible only inside the requester's own team.
    user_ids = {r.requested_by_user_id for r in rows if r.requested_by_user_id}
    user_meta: dict[uuid.UUID, str] = {}
    if user_ids:
        user_rows = (
            await session.execute(
                select(User.id, User.full_name, User.email).where(User.id.in_(user_ids))
            )
        ).all()
        user_meta = {
            uid: ((full_name or "").strip() or email)
            for uid, full_name, email in user_rows
        }

    def _comp(cid: uuid.UUID) -> tuple[str | None, str | None]:
        m = comp_meta.get(cid)
        return (m[0], m[1]) if m else (None, None)

    def _proj(pid: uuid.UUID) -> tuple[str | None, str | None]:
        m = proj_meta.get(pid)
        return (m[0], m[1]) if m else (None, None)

    enriched: list[ApprovalListRow] = []
    for r in rows:
        cn, cp = _comp(r.component_id)
        pn, ps = _proj(r.project_id)
        enriched.append(
            ApprovalListRow(
                approval=r,
                component_name=cn,
                component_purl=cp,
                project_name=pn,
                project_slug=ps,
                requested_by_name=(
                    user_meta.get(r.requested_by_user_id)
                    if r.requested_by_user_id
                    else None
                ),
            )
        )

    log.info(
        "approval.list",
        actor_id=str(actor.id),
        total=total,
        page=page,
        page_size=page_size,
    )
    return enriched, total


# ---------------------------------------------------------------------------
# get_approval
# ---------------------------------------------------------------------------


async def resolve_requester_name(
    session: AsyncSession,
    user_id: uuid.UUID | None,
) -> str | None:
    """The display name for one requester, by the list's rule.

    B2: the list resolves these in a batch; a single approval needs one. Kept
    here rather than inlined at the two call sites so the two surfaces cannot
    drift into naming the same person differently, which is what happened
    when the row said a name and the drawer opened on a raw id.
    """
    if user_id is None:
        return None
    row = (
        await session.execute(
            select(User.full_name, User.email).where(User.id == user_id)
        )
    ).one_or_none()
    if row is None:
        return None
    return (row.full_name or "").strip() or str(row.email)


async def fill_single_display_fields(
    session: AsyncSession,
    row: ComponentApproval,
    body: ApprovalOut,
) -> None:
    """Name the ids on one approval, the way the list names them for a page.

    The drawer reads the single-row endpoints, and without this it showed the
    component, project, team and decider as raw UUIDs while the queue row it
    opened from showed names. The component and project come from the same
    columns the list uses; the team and decider are only needed here.
    """
    comp = (
        await session.execute(
            select(Component.name, Component.purl).where(Component.id == row.component_id)
        )
    ).one_or_none()
    if comp is not None:
        body.component_name, body.component_purl = comp.name, comp.purl
    proj = (
        await session.execute(
            select(Project.name, Project.slug).where(Project.id == row.project_id)
        )
    ).one_or_none()
    if proj is not None:
        body.project_name, body.project_slug = proj.name, proj.slug
    body.team_name = (
        await session.execute(select(Team.name).where(Team.id == row.team_id))
    ).scalar_one_or_none()
    body.requested_by_name = await resolve_requester_name(
        session, row.requested_by_user_id
    )
    body.decided_by_name = await resolve_requester_name(
        session, row.decided_by_user_id
    )


async def get_approval(
    session: AsyncSession,
    actor: CurrentUser,
    approval_id: uuid.UUID,
) -> ComponentApproval:
    """
    Fetch a single approval.

    Existence-hide: non-members of the approval's team receive 404.
    """
    stmt = select(ComponentApproval).where(ComponentApproval.id == approval_id)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise ApprovalNotFound(f"approval {approval_id} not found")

    await assert_team_access(
        session,
        actor,
        row.team_id,
        log=log,
        resource="component_approval",
        resource_id=str(approval_id),
        deny=lambda: ApprovalNotFound(f"approval {approval_id} not found"),
    )
    return row


# ---------------------------------------------------------------------------
# create_approval
# ---------------------------------------------------------------------------


async def create_approval(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    component_id: uuid.UUID,
    project_id: uuid.UUID,
) -> ComponentApproval:
    """
    Open a new approval request for a component within a project.

    Guards:
      1. The project must exist and the actor must be a member of its team.
      2. The component must belong to the project (via scan_components join).
      3. At most one open (pending / under_review) approval per (component, project).
         Enforced by both the DB partial unique index and a preflight query.
    """
    # 1. Resolve project → team_id
    project = (
        await session.execute(select(Project).where(Project.id == project_id))
    ).scalar_one_or_none()
    if project is None:
        raise ApprovalNotFound(f"project {project_id} not found")

    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="project",
        resource_id=str(project_id),
        deny=lambda: ApprovalNotFound(f"project {project_id} not found"),
    )
    team_id = project.team_id

    # 2. Confirm the component exists (presence in the components table is
    #    sufficient; the service does not gate on scan_components because a
    #    component may be shared across scans / projects).
    comp = (
        await session.execute(select(Component).where(Component.id == component_id))
    ).scalar_one_or_none()
    if comp is None:
        raise ApprovalNotFound(f"component {component_id} not found")

    # 3. Preflight: no open approval for this (component, project) pair.
    existing = (
        await session.execute(
            select(ComponentApproval).where(
                and_(
                    ComponentApproval.component_id == component_id,
                    ComponentApproval.project_id == project_id,
                    ComponentApproval.status.in_(
                        [ApprovalStatus.pending, ApprovalStatus.under_review]
                    ),
                )
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ApprovalAlreadyOpen(
            f"an open approval already exists for component {component_id} "
            f"in project {project_id}"
        )

    row = ComponentApproval(
        component_id=component_id,
        project_id=project_id,
        team_id=team_id,
        requested_by_user_id=actor.id,
        status=ApprovalStatus.pending,
        version=1,
    )
    session.add(row)

    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        # The partial unique index fired — a concurrent create beat us.
        raise ApprovalAlreadyOpen(
            f"an open approval already exists for component {component_id} "
            f"in project {project_id}"
        ) from exc

    await session.refresh(row)
    log.info(
        "approval.created",
        actor_id=str(actor.id),
        approval_id=str(row.id),
        component_id=str(component_id),
        project_id=str(project_id),
    )
    return row


# ---------------------------------------------------------------------------
# Decided license sets (#566)
# ---------------------------------------------------------------------------

# ``raw_data.source`` of the license findings the opt-in SCANOSS stage writes.
# That stage (5.5) runs after the approvals stage (4.5), so the set a scan
# compares never contains them; the set a decision records must not either, or
# a component with a SCANOSS license would differ on every scan and re-open
# each time. Mirrors ``tasks.scan_source._SCANOSS_SOURCE`` (a contract test
# pins the two together; importing the task module here would invert layers).
_LATE_LICENSE_SOURCES: tuple[str, ...] = ("scanoss",)


def _license_set_select(
    scan_id: uuid.UUID, component_ids: Iterable[uuid.UUID]
) -> Select[tuple[uuid.UUID, str]]:
    """``SELECT DISTINCT component_id, license identifier`` for one scan.

    The identifier is the SPDX id when the license row has one, otherwise its
    name (a ``LicenseRef-`` custom license may carry no SPDX id). Both are
    trimmed so stray whitespace from a tool's output cannot make the same
    license look like a change. Findings written after the approvals stage
    (``_LATE_LICENSE_SOURCES``) are left out, so both sides see the same
    license sources.

    Returned as a statement rather than executed because the decision route
    runs on an async session and the scan pipeline on a sync one. Both build
    the set from this one query and :func:`_group_license_sets`, so the set a
    decision records and the set a re-scan compares against it cannot be
    computed two different ways.
    """
    key = func.coalesce(
        func.nullif(func.btrim(License.spdx_id), ""), func.btrim(License.name)
    )
    return (
        select(ComponentVersion.component_id, key)
        .select_from(LicenseFinding)
        .join(License, License.id == LicenseFinding.license_id)
        .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
        .where(
            LicenseFinding.scan_id == scan_id,
            ComponentVersion.component_id.in_(list(component_ids)),
            func.coalesce(LicenseFinding.raw_data["source"].astext, "").not_in(
                _LATE_LICENSE_SOURCES
            ),
        )
        .distinct()
    )


def _group_license_sets(
    component_ids: Iterable[uuid.UUID], rows: Iterable[tuple[uuid.UUID, str | None]]
) -> dict[uuid.UUID, list[str]]:
    """Fold ``(component_id, identifier)`` rows into one sorted list each.

    Every requested component gets an entry; one with no license findings in
    the scan gets an empty list, which is a recorded fact ("decided while the
    component carried no license") and not the same as NULL ("not recorded").
    """
    sets: dict[uuid.UUID, set[str]] = {cid: set() for cid in component_ids}
    for component_id, identifier in rows:
        if identifier:
            sets.setdefault(component_id, set()).add(identifier)
    return {cid: sorted(ids) for cid, ids in sets.items()}


def license_sets_for_scan(
    session: Session, *, scan_id: uuid.UUID, component_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[str]]:
    """The license set each component carries in *scan_id* (sync session)."""
    ids = list(dict.fromkeys(component_ids))
    if not ids:
        return {}
    rows = session.execute(_license_set_select(scan_id, ids)).tuples().all()
    return _group_license_sets(ids, rows)


async def current_license_set(
    session: AsyncSession, *, project_id: uuid.UUID, component_id: uuid.UUID
) -> list[str]:
    """The license set a decision about *component_id* records.

    Read from the project's most recent succeeded **source** scan that
    contains the component, on any branch. That is the same kind of scan the
    approvals stage compares against: only source scans enrol approvals, and
    they do so on whatever ref they scanned. The project's "current" scan
    (``services.scan_resolution``) is the wrong anchor here because it prefers
    the main line and can be a container or SBOM scan. A decision on a
    component found only on a feature branch, or one made after a container
    scan, would then record an empty set and re-open on every source scan.

    The most recent scan wins across branches. A component that carries
    different licenses on two branches is therefore recorded with the set of
    whichever branch was scanned last, and a scan of the other branch asks
    again. With one recorded set per decision that is the conservative
    choice: a set nobody reviewed is never treated as reviewed.

    No such scan (the component was never seen by a finished source scan of
    this project) records an empty set, and the next scan that finds it with
    licenses re-opens it.
    """
    scan_id = (
        await session.execute(
            select(Scan.id)
            .join(ScanComponent, ScanComponent.scan_id == Scan.id)
            .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
            .where(
                Scan.project_id == project_id,
                cast(Scan.status, String) == "succeeded",
                cast(Scan.kind, String) == "source",
                ComponentVersion.component_id == component_id,
            )
            .order_by(
                Scan.created_at.desc(),
                Scan.completed_at.desc().nullslast(),
                Scan.id.desc(),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if scan_id is None:
        return []
    rows = (await session.execute(_license_set_select(scan_id, [component_id]))).tuples().all()
    return _group_license_sets([component_id], rows)[component_id]


def _latest_decided_license_sets(
    session: Session, *, project_id: uuid.UUID, component_ids: list[uuid.UUID]
) -> dict[uuid.UUID, list[str] | None]:
    """The recorded set of each component's most recent decision in the project.

    Only the most recent decision counts, ordered the way
    ``organization_verdict_service`` resolves the project's answer. An older
    approval for the same set does not count: if the component was approved
    under one license, rejected under another, and then went back, the
    project's answer is the rejection, so the queue has to ask again.

    Components with no decided row are absent from the result. A decided row
    from before migration 0093 maps to ``None``.
    """
    rows = session.execute(
        select(ComponentApproval.component_id, ComponentApproval.decided_license_ids)
        .where(
            ComponentApproval.project_id == project_id,
            ComponentApproval.component_id.in_(component_ids),
            ComponentApproval.status.in_(
                [ApprovalStatus.approved.value, ApprovalStatus.rejected.value]
            ),
        )
        .order_by(
            ComponentApproval.component_id,
            ComponentApproval.decided_at.desc().nullslast(),
            ComponentApproval.created_at.desc(),
            ComponentApproval.id.desc(),
        )
        .distinct(ComponentApproval.component_id)
    ).tuples().all()
    return {component_id: decided for component_id, decided in rows}


# ---------------------------------------------------------------------------
# auto_create_pending_approvals — sync, system-context (scan pipeline)
# ---------------------------------------------------------------------------


def apply_intake_decisions(
    session: Session,
    *,
    project_id: uuid.UUID,
    created_component_ids: Iterable[uuid.UUID],
    scan_id: uuid.UUID | None = None,
) -> int:
    """Carry an answer already given onto the approval a scan just opened.

    Somebody who asked before pulling the package in should not be asked
    again the moment a scan finds it. Without this the reward for following
    the process is answering the same question twice, and the second answer
    is the one the build gate reads.

    Only decided requests are carried, and only onto approvals this scan
    created, so nothing already under review by a person is overwritten by a
    verdict recorded elsewhere.

    Returns how many approvals were resolved this way. Off by default with the
    intake surface, in which case there are no requests to find and this costs
    one query that returns nothing.

    A carried answer is a decision like any other, so it records the license
    set the component carries in *scan_id* (#566); the next scan with the same
    set then leaves it alone instead of asking again. Without *scan_id* the set
    stays NULL and the next scan re-opens the approval, as it did before the
    set was recorded. The scan pipeline always passes it.
    """
    from services.component_intake_service import decided_intake_status_by_purl

    # Component ids, which is what ``auto_create_pending_approvals`` returns:
    # its INSERT ... RETURNING reports the components it enrolled, not the
    # approval rows. Matching on the wrong column here found nothing and
    # carried nothing, silently.
    ids = list(created_component_ids)
    if not ids:
        return 0

    rows = session.execute(
        select(ComponentApproval.id, ComponentApproval.component_id, Component.purl)
        .join(Component, Component.id == ComponentApproval.component_id)
        .where(
            ComponentApproval.component_id.in_(ids),
            ComponentApproval.project_id == project_id,
            # Only the Pending rows this scan just opened. The component may
            # also have an older decided row (a re-opened approval, #566), and
            # rewriting that one would replace a recorded decision's time,
            # note and license set with this carry-over's.
            ComponentApproval.status == ApprovalStatus.pending.value,
        )
    ).all()
    purls = [purl for _approval_id, _component_id, purl in rows if purl]
    answered = decided_intake_status_by_purl(
        session, project_id=project_id, purls=purls
    )
    if not answered:
        return 0

    license_sets: dict[uuid.UUID, list[str]] = (
        license_sets_for_scan(session, scan_id=scan_id, component_ids=ids)
        if scan_id is not None
        else {}
    )

    now = _now()
    resolved = 0
    for approval_id, component_id, purl in rows:
        verdict = answered.get(purl or "")
        if verdict is None:
            continue
        session.execute(
            update(ComponentApproval)
            .where(ComponentApproval.id == approval_id)
            .values(
                status=verdict,
                decided_at=now,
                # No decider: the person is recorded on the intake request,
                # and naming them here would say they reviewed this scan's
                # finding when they reviewed the request that preceded it.
                decided_by_user_id=None,
                decision_note="carried from the intake request for this package",
                decided_license_ids=license_sets.get(component_id),
                version=ComponentApproval.version + 1,
            )
        )
        resolved += 1
    return resolved


def auto_create_pending_approvals(
    session: Session,
    *,
    project_id: uuid.UUID,
    team_id: uuid.UUID,
    component_ids: Iterable[uuid.UUID],
    scan_id: uuid.UUID | None = None,
) -> list[uuid.UUID]:
    """Open a Pending approval for each component, system-context (no actor).

    BUG-010: the scan pipeline must auto-enrol conditional-license components
    into the legal-review queue (``docs-site/docs/user-guide/approvals.md``
    promises "a Pending request is created automatically. No manual action
    required."). The user-facing :func:`create_approval` is async, demands a
    ``CurrentUser`` actor, and runs team-access checks — none of which fit the
    Celery worker, which runs on a **sync** session
    (``core.db.sync_session_scope``) as a system actor with no request context.
    This helper is the sync, actor-less counterpart.

    Contract:
      * Each component gets a ``ComponentApproval`` row with
        ``requested_by_user_id=NULL`` (system-created — the model column is
        nullable / ON DELETE SET NULL) and ``status='pending'``.
      * **Idempotent.** A component that already has an *open*
        (pending / under_review) approval for this project is skipped, so a
        re-run of the scan (which purges + re-creates findings) never
        double-creates.
      * **Decided and unchanged is skipped (#566).** A component whose most
        recent decision (approved or rejected) in this project recorded the
        same license set it carries in *scan_id* is not asked about again.
        An approval covers the component, not a version, so a set that
        differs (a later version under another license) re-opens it, and so
        does a decision with no recorded set (NULL, decided before migration
        0093). Without *scan_id* there is no current set to compare, and every
        component without an open approval is enrolled as before.

    Implementation (QA follow-up Low — was per-row SAVEPOINT, now set-based):
      The previous implementation looped one component at a time with a
      preflight ``SELECT`` + ``begin_nested()`` SAVEPOINT + ``flush`` — O(N)
      round-trips and a TOCTOU window between the preflight and the flush. We
      now issue a **single** ``INSERT ... ON CONFLICT DO NOTHING`` keyed on the
      partial unique index ``ix_component_approvals_unique_open`` (component_id,
      project_id) ``WHERE status IN ('pending','under_review')``. One statement
      replaces N round-trips and the conflict resolution happens atomically in
      the DB, eliminating the TOCTOU window entirely:

        * ``index_elements=[component_id, project_id]`` + ``index_where=<same
          predicate as the partial index>`` make the ON CONFLICT target match
          the partial unique index exactly. The ``index_where`` is **mandatory**
          — omitting it leaves the conflict target unmatched against a *partial*
          index and Postgres raises "no unique or exclusion constraint matching
          the ON CONFLICT specification".
        * ``RETURNING component_id`` reports the rows actually inserted. Rows
          skipped by ON CONFLICT (an open approval already existed, including a
          row opened by a concurrent writer that committed before this
          statement) do NOT appear in RETURNING, so the returned list is the
          precise set of newly-created approvals — used by the caller to write
          an accurate audit-summary ``created_count`` / ``component_ids``.

    The caller is responsible for the outer ``session.commit()`` (the sync
    session does not auto-commit — see ``sync_session_scope``). Returns the list
    of component ids for which a brand-new approval was created (skipped
    duplicates are not in the list).

    Audit: the sync session has **no** audit listeners installed (see
    ``core/db.py`` — Celery system writes are deliberately un-audited to avoid
    ballooning ``audit_logs`` with per-scan rows). Per ``core/db.py``'s contract
    ("Tasks that need an audit trail emit explicit AuditLog rows from inside the
    service layer"), the scan-pipeline stage wrapper
    (``tasks.scan_source._auto_create_conditional_approvals``) writes ONE
    summary ``audit_logs`` row per scan using this function's return value — not
    one row per component, to keep the table from ballooning.
    """
    # De-dupe the incoming ids so a caller that passes the same component twice
    # (e.g. one component with two conditional license findings) only attempts
    # one insert. ON CONFLICT would not deduplicate *within the same INSERT*
    # (two rows with identical (component_id, project_id) both pass the conflict
    # check before either commits), so the pre-INSERT de-dupe is load-bearing.
    requested_ids = list(dict.fromkeys(component_ids))
    if not requested_ids:
        return []

    unique_ids = requested_ids
    if scan_id is not None:
        current_sets = license_sets_for_scan(
            session, scan_id=scan_id, component_ids=requested_ids
        )
        decided_sets = _latest_decided_license_sets(
            session, project_id=project_id, component_ids=requested_ids
        )
        unique_ids = [
            cid
            for cid in requested_ids
            if decided_sets.get(cid) is None or decided_sets[cid] != current_sets[cid]
        ]
    skipped_decided = len(requested_ids) - len(unique_ids)

    # Match the partial unique index predicate EXACTLY (see model
    # ``ix_component_approvals_unique_open`` postgresql_where) so ON CONFLICT
    # resolves against it. ``status`` is the enum string column; the literal
    # IN-list mirrors the index DDL.
    index_where = ComponentApproval.status.in_(
        [ApprovalStatus.pending.value, ApprovalStatus.under_review.value]
    )

    created_ids: list[uuid.UUID] = []
    if unique_ids:
        stmt = (
            pg_insert(ComponentApproval)
            .values(
                [
                    {
                        "component_id": component_id,
                        "project_id": project_id,
                        "team_id": team_id,
                        "requested_by_user_id": None,  # system-created
                        "status": ApprovalStatus.pending.value,
                        "version": 1,
                    }
                    for component_id in unique_ids
                ]
            )
            .on_conflict_do_nothing(
                index_elements=["component_id", "project_id"],
                index_where=index_where,
            )
            .returning(ComponentApproval.component_id)
        )

        created_ids = list(session.execute(stmt).scalars().all())

    log.info(
        "approval.auto_created_batch",
        project_id=str(project_id),
        team_id=str(team_id),
        scan_id=str(scan_id) if scan_id is not None else None,
        requested=len(requested_ids),
        created=len(created_ids),
        skipped=len(requested_ids) - len(created_ids),
        skipped_decided=skipped_decided,
    )
    return created_ids


# ---------------------------------------------------------------------------
# transition_approval
# ---------------------------------------------------------------------------


async def transition_approval(
    session: AsyncSession,
    actor: CurrentUser,
    approval_id: uuid.UUID,
    *,
    action: str,
    decision_note: str | None,
    if_match: int,
) -> ComponentApproval:
    """
    Transition an approval's status.

    SELECT FOR UPDATE closes the TOCTOU race between reading and writing the row.

    Guards (in order):
      1. Row exists → 404 (existence-hide for non-members via team check below).
      2. Team access: non-member → 404.
      3. ETag: if_match != row.version → 412.
      4. State matrix: invalid transition → 409.
      5. Role: under_review / approved / rejected requires team_admin → 403.
    """
    stmt = (
        select(ComponentApproval)
        .where(ComponentApproval.id == approval_id)
        .with_for_update()
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise ApprovalNotFound(f"approval {approval_id} not found")

    # Existence-hide for non-members.
    await assert_team_access(
        session,
        actor,
        row.team_id,
        log=log,
        resource="component_approval",
        resource_id=str(approval_id),
        deny=lambda: ApprovalNotFound(f"approval {approval_id} not found"),
    )

    # ETag check.
    if if_match != row.version:
        raise ApprovalEtagMismatch(
            f"version mismatch: expected {row.version}, got {if_match}"
        )

    # State machine.
    current = row.status
    allowed = _TRANSITION_MAP.get(current, frozenset())
    if action not in allowed:
        raise ApprovalInvalidTransition(
            f"cannot transition {current!r} → {action!r}",
            allowed_to=sorted(allowed),
        )

    # Role gate: decision transitions require team_admin.
    if action in _REQUIRES_TEAM_ADMIN and not await _has_team_admin(session, actor, row.team_id):
        raise ApprovalForbidden(
            f"role team_admin or super_admin required to perform action {action!r}"
        )

    now = _now()
    row.status = action
    row.version = row.version + 1

    if action in _TERMINAL_STATES:
        row.decided_by_user_id = actor.id
        row.decided_at = now
        row.decision_note = decision_note
        # #566: what this decision covered, so a re-scan with the same
        # licenses does not ask again and one with different licenses does.
        row.decided_license_ids = await current_license_set(
            session, project_id=row.project_id, component_id=row.component_id
        )

    await session.commit()
    await session.refresh(row)

    log.info(
        "approval.transitioned",
        actor_id=str(actor.id),
        approval_id=str(approval_id),
        from_status=current,
        to_status=action,
    )

    # H-5: notify the requester once the disposition is final. Best-effort and
    # after the commit, so a broker hiccup can never roll back the transition.
    if action in _TERMINAL_STATES:
        _notify_approval_requester(row, action)

    return row


def _notify_approval_requester(row: ComponentApproval, action: str) -> None:
    """Enqueue the requester's approval-disposition notification (H-5).

    Wires the previously-dead ``approval_state_changed`` dispatch: the requester
    gets an in-app row plus any configured external channel (email/Slack/Teams
    self-skip when their env is unset, so this is safe in dev/test). Best-effort
    — the broker enqueue is wrapped so a transient failure only logs, never
    fails the already-committed transition. No-op when no requester is recorded.
    """
    requester = row.requested_by_user_id
    if requester is None:
        return

    from notifications.dispatcher import CHANNEL_EMAIL, CHANNEL_SLACK, CHANNEL_TEAMS
    from tasks.notify import send_notification_task

    summary = f"Your component approval was {action}."
    # One catalog message per final state, so the reader's language words the
    # state too. ``action`` is always terminal here; anything else keeps the
    # English text only.
    state = getattr(action, "value", action)
    message_key = {
        "approved": "approval_approved",
        "rejected": "approval_rejected",
    }.get(str(state))
    try:
        send_notification_task.delay(
            "approval_state_changed",
            {"component_label": str(row.component_id), "new_state": action},
            [CHANNEL_EMAIL, CHANNEL_SLACK, CHANNEL_TEAMS],
            [],
            user_id=str(requester),
            in_app_title=f"Approval {action}",
            in_app_body=summary,
            in_app_link=f"/approvals?id={row.id}",
            in_app_target_table="component_approvals",
            in_app_target_id=str(row.id),
            in_app_message_key=message_key,
        )
    except Exception as exc:  # noqa: BLE001 — broker failure must not fail the txn
        log.warning(
            "approval_notification_dispatch_failed",
            approval_id=str(row.id),
            error=str(exc)[:300],
        )


# ---------------------------------------------------------------------------
# delete_approval
# ---------------------------------------------------------------------------


async def delete_approval(
    session: AsyncSession,
    actor: CurrentUser,
    approval_id: uuid.UUID,
) -> None:
    """
    Delete an approval row.

    Guards:
      1. Row must exist and actor must be a member of its team (existence-hide).
      2. Terminal state (approved / rejected) → 409.
      3. Only the requesting user or a super_admin can delete; team_admin has
         implicit delete rights for their team's approvals. A developer who did
         not request the approval gets 404 (existence-hide from their perspective).
    """
    stmt = select(ComponentApproval).where(ComponentApproval.id == approval_id)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise ApprovalNotFound(f"approval {approval_id} not found")

    # Existence-hide: non-members see 404.
    await assert_team_access(
        session,
        actor,
        row.team_id,
        log=log,
        resource="component_approval",
        resource_id=str(approval_id),
        deny=lambda: ApprovalNotFound(f"approval {approval_id} not found"),
    )

    # Terminal-state guard.
    if row.status in _TERMINAL_STATES:
        raise ApprovalTerminalState(
            f"approval {approval_id} is in terminal state {row.status!r} and cannot be deleted"
        )

    # Role-based delete gate:
    #   - super_admin: always allowed
    #   - team_admin of the approval's team: allowed
    #   - developer: only if they are the original requester
    is_requester = row.requested_by_user_id == actor.id
    is_team_admin = await _has_team_admin(session, actor, row.team_id)

    if not (is_requester or is_team_admin):
        # Existence-hide: developer who didn't request it gets 404.
        raise ApprovalNotFound(f"approval {approval_id} not found")

    await session.delete(row)
    await session.commit()

    log.info(
        "approval.deleted",
        actor_id=str(actor.id),
        approval_id=str(approval_id),
    )


__all__ = [
    "ApprovalAlreadyOpen",
    "ApprovalError",
    "ApprovalEtagMismatch",
    "ApprovalForbidden",
    "ApprovalInvalidTransition",
    "ApprovalNotFound",
    "ApprovalTerminalState",
    "auto_create_pending_approvals",
    "create_approval",
    "current_license_set",
    "delete_approval",
    "get_approval",
    "license_sets_for_scan",
    "list_approvals",
    "transition_approval",
]
