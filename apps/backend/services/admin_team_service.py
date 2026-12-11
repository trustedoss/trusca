# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin team-management service — Phase 4 PR #13.

Pure DB I/O for the ``/v1/admin/teams/*`` HTTP surface.

Safety contracts (CLAUDE.md "조직/팀/권한 모델" + PR #13 spec §4.3):
  - Team deletion is rejected when any project owned by the team has a scan
    in ``status IN ('queued', 'running')`` — 422 with extension
    ``team_has_active_scans = true``. The admin must wait for the scan to
    finish (or cancel it via the scan-queue admin) before deleting the
    team.
  - Removing a team_admin is rejected when that membership is the *only*
    team_admin AND there are other members (developers) still in the team.
    The team would otherwise become un-administrable. 422 with extension
    ``last_team_admin_protected = true``. An empty team or a team where
    the only members are admins (so removal leaves a different admin
    behind) is fine.

Project hand-off on team delete (spec §4.3):
  Projects belong to teams via FK with ``ondelete="CASCADE"`` — physically,
  projects vanish with the team. The spec says "projects are archived"; we
  honour that as best we can by stamping ``archived_at = now()`` on every
  non-archived project owned by the team in the same transaction. The
  audit listener captures the archive event for the audit trail before the
  CASCADE wipes the row at commit. (Future PR can replace CASCADE with
  reassignment to a "deleted_team" tombstone team if the requirement
  hardens — that is a schema change and out of scope here.)

Audit hand-off:
  Mutating ORM rows is enough — the SQLAlchemy ``before_flush`` listener
  in ``core.audit`` produces the audit_logs row automatically.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import and_, exists, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import audit_context
from core.config import demo_read_only
from core.plural import count_noun, noun
from core.security import CurrentUser, forget_principal
from core.sql_safety import escape_like
from models import Membership, Organization, Project, Scan, Team, User
from schemas.admin import (
    AdminOrganizationListItem,
    AdminOrganizationListPage,
    AdminTeamCreate,
    AdminTeamDetail,
    AdminTeamListItem,
    AdminTeamListPage,
    AdminTeamMember,
    AdminTeamMemberAdd,
    AdminTeamUpdate,
)
from services import demo_scope

log = structlog.get_logger("admin.team.service")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class AdminTeamError(Exception):
    status_code: int = 400
    title: str = "Admin Team Error"
    extensions: dict[str, object] = {}


class AdminTeamNotFound(AdminTeamError):
    status_code = 404
    title = "Team Not Found"


class AdminTeamSlugConflict(AdminTeamError):
    status_code = 409
    title = "Team Slug Conflict"


class TeamHasActiveScans(AdminTeamError):
    status_code = 422
    title = "Team Has Active Scans"
    extensions = {"team_has_active_scans": True}


class TeamHasProjects(AdminTeamError):
    """409 — the team still owns non-archived projects (M-8).

    Deleting a team CASCADE-removes its projects (and their scans / findings).
    To prevent an accidental team delete from silently destroying live
    projects, we refuse when any non-archived project remains: the operator
    must archive (retire) the projects first, exactly as the admin guide
    describes. Archived-only teams are still deletable — those projects are
    already retired. ``project_count`` carries the blocker count.
    """

    status_code = 409
    title = "Team Has Projects"

    def __init__(self, message: str, *, project_count: int) -> None:
        super().__init__(message)
        self.extensions = {
            "team_has_projects": True,
            "project_count": project_count,
        }


class TeamHasChildren(AdminTeamError):
    """409 -- the team still has child groups under it (group-hierarchy Phase 1).

    ``parent_group_id`` is ``ON DELETE RESTRICT``, so the DB would already
    refuse this delete -- but as a bare ``IntegrityError`` from the generic
    handler (500, not a Problem Details response naming the blocker), the
    same gap ``TeamHasProjects``/``TeamHasActiveScans`` close for their own
    blocking conditions. No group can have children yet in Phase 1 (nothing
    sets ``parent_group_id``), so this is unreachable today; it exists so the
    day something does, deleting a parent fails the same legible way its
    siblings already do rather than surfacing as an unexplained 500.
    """

    status_code = 409
    title = "Team Has Children"

    def __init__(self, message: str, *, child_count: int) -> None:
        super().__init__(message)
        self.extensions = {
            "team_has_children": True,
            "child_count": child_count,
        }


class LastTeamAdminProtected(AdminTeamError):
    status_code = 422
    title = "Last Team Admin Protected"
    extensions = {"last_team_admin_protected": True}


class AdminTeamMembershipNotFound(AdminTeamError):
    status_code = 404
    title = "Team Membership Not Found"


class AdminTeamUserNotFound(AdminTeamError):
    status_code = 404
    title = "User Not Found"


class NoOrganizationConfigured(AdminTeamError):
    status_code = 422
    title = "No Organization Configured"


class MultipleOrganizationsConfigured(AdminTeamError):
    """422 -- more than one Organization exists and the caller did not say
    which one a new team belongs to (security review, self-resource-
    validation-plan-2026-08-30.md §6-5).

    Self-signup (and OAuth signup) each create a personal Organization per
    user, so any deployment with self-registration open genuinely has many.
    ``_pick_default_org`` used to silently pick the oldest one regardless,
    which meant a super_admin's ``POST /v1/admin/teams`` could attach a new
    team to a stranger's personal Organization -- and OrganizationComponentVerdict
    and any other org-scoped data would then be visible across what should
    be isolated tenants. Refusing and asking for an explicit
    ``organization_id`` beats guessing wrong silently.
    """

    status_code = 422
    title = "Multiple Organizations Configured"


class PersonalOrganizationNotAssignable(AdminTeamError):
    """422 -- an explicit ``organization_id`` named a personal Organization
    (security review, self-resource-validation-plan-2026-08-30.md §6-5,
    second pass).

    The ``organization_id`` override on ``AdminTeamCreate`` exists so a
    super_admin can name a platform Organization once more than one exists
    (``MultipleOrganizationsConfigured``). Without this guard that same
    override could be pointed at a signup-created personal Organization just
    as easily as the auto-pick path it was built to replace -- the id alone
    does not say which kind of Organization it is, and ``GET
    /v1/admin/organizations`` now exposes ``is_personal`` so the caller can
    tell before choosing. There is no legitimate admin workflow for adding a
    team to somebody else's personal Organization, so this refuses
    unconditionally rather than accepting an override flag.
    """

    status_code = 422
    title = "Personal Organization Not Assignable"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _bind_audit_team(team_id: uuid.UUID) -> None:
    ctx = dict(audit_context.get() or {})
    ctx["team_id"] = str(team_id)
    audit_context.set(ctx)


async def _load_team(session: AsyncSession, team_id: uuid.UUID) -> Team:
    stmt = select(Team).where(Team.id == team_id)
    team = (await session.execute(stmt)).scalar_one_or_none()
    if team is None:
        raise AdminTeamNotFound(f"team {team_id} not found")
    # Public read-only demo: a team outside the demo organisation does not
    # exist as far as the demo's (public) super admins can tell.
    if demo_read_only() and not await demo_scope.is_demo_group(session, team_id):
        raise AdminTeamNotFound(f"team {team_id} not found")
    return team


async def _lock_team_for_destructive_op(
    session: AsyncSession, team_id: uuid.UUID
) -> Team:
    """
    Load the team WITH ``FOR UPDATE`` row lock (security review finding, CWE-367).

    Used as the entry point of ``delete_team``. Holds a row-level lock on the
    team itself for the duration of the transaction so the gap between
    ``_team_has_active_scans`` and the cascade DELETE cannot be exploited by
    a concurrent ``update_team`` or admin call against the same team. A
    racing ``trigger_scan`` that runs in a separate transaction either:
      - completes and commits a new ``scans`` row BEFORE our SELECT, in
        which case our subsequent ``_team_has_active_scans`` check sees it
        and raises ``team_has_active_scans``; or
      - starts AFTER our team lock is held — its insert path that touches
        ``projects.team_id`` may be serialised behind our lock depending on
        FK definitions; if not, it commits a new scan after we deleted the
        team, in which case the FK CASCADE has already removed the project
        and the scan insert fails on the FK ref. Either way the invariant
        ("no live scans referencing a deleted team") holds.

    Lock order convention (also documented in
    ``_lock_and_count_active_super_admins`` /
    ``_lock_and_count_team_admins``): ``teams`` is locked BEFORE
    ``memberships`` BEFORE ``projects`` BEFORE ``scans`` in any single
    transaction that needs multiple row locks. ``delete_team`` only takes
    the ``teams`` lock — the FK CASCADE that follows acquires the dependent
    row locks in the (deterministic) order Postgres traverses the FK graph,
    after the team lock is held. The convention is forward-compatible.
    """
    stmt = select(Team).where(Team.id == team_id).with_for_update()
    team = (await session.execute(stmt)).scalar_one_or_none()
    if team is None:
        raise AdminTeamNotFound(f"team {team_id} not found")
    return team


async def _pick_default_org(session: AsyncSession) -> Organization:
    """
    Pick the lone PLATFORM organization for new-team creation when the
    caller did not name one explicitly.

    Single-org assumption (CLAUDE.md "조직/팀/권한 모델"): "Organization
    (배포 단위, 1개)" -- true for an on-prem deployment with self-registration
    closed. It stops being true the moment self-signup is open (each signup
    gets its own personal Organization), so this refuses rather than
    guessing when more than one platform org exists (see
    ``MultipleOrganizationsConfigured``).

    Only ever considers ``is_personal=False`` rows (security review,
    self-resource-validation-plan-2026-08-30.md §6-5, second pass): counting
    ALL organizations was not enough, because "exactly one organization
    exists" does not mean it is the shared one -- a demo-SaaS deployment
    sits at exactly one organization for as long as it takes for the first
    self-registration to happen and no longer, and that lone organization is
    the first signup's *personal* one. Excluding personal organizations from
    the count means that window correctly refuses (falls through to the
    "no platform organization" branch below) instead of silently attaching a
    new admin-created team to a stranger's tenant.
    """
    stmt = (
        select(Organization)
        .where(Organization.is_personal.is_(False))
        .order_by(Organization.created_at.asc())
    )
    orgs = (await session.execute(stmt)).scalars().all()
    if not orgs:
        raise NoOrganizationConfigured(
            "no platform organization is configured for this deployment "
            "(only personal organizations exist, if any); specify "
            "organization_id explicitly"
        )
    if len(orgs) > 1:
        raise MultipleOrganizationsConfigured(
            f"{len(orgs)} platform organizations exist; specify organization_id explicitly"
        )
    return orgs[0]


async def _team_has_active_scans(session: AsyncSession, team_id: uuid.UUID) -> bool:
    """True if any project in this team has a scan in queued/running."""
    stmt = select(
        exists().where(
            and_(
                Project.team_id == team_id,
                Scan.project_id == Project.id,
                Scan.status.in_(("queued", "running")),
            )
        )
    )
    return bool((await session.execute(stmt)).scalar())


async def _lock_and_count_team_admins(session: AsyncSession, team_id: uuid.UUID) -> int:
    """
    Acquire a row-level lock on the team's team_admin membership rows and return the count.

    Closes the TOCTOU race that a plain ``SELECT count()`` exposes when
    used as a SELECT-then-mutate guard: two concurrent ``remove_team_member``
    or ``add_team_member`` (demotion) calls against the last team_admin
    could each read ``admin_count == 1`` and ``member_count > 1`` plus
    pass the inverted guard before either committed, leaving the team
    with zero admins while developers remain (CWE-367 TOCTOU).

    The locking SELECT pulls every (team_id, role='team_admin')
    membership row with ``FOR UPDATE``. Postgres holds those locks until
    commit/rollback so a second concurrent call against any of the same
    rows blocks until the first finishes and observes the post-commit
    count.

    Lock order convention: when a single transaction needs both the
    super-admin lock (``admin_user_service._lock_and_count_active_super_admins``)
    AND a team-admin lock, the super-admin lock MUST be acquired first.
    The current admin services only ever take one or the other inside a
    given transaction, so the convention is forward-compatible rather
    than load-bearing today.

    Reference: the same optimistic-concurrency pattern as
    ``vulnerability_service.py:309``.
    """
    locked = (
        (
            await session.execute(
                select(Membership)
                .where(Membership.team_id == team_id, Membership.role == "group_admin")
                .with_for_update()
            )
        )
        .scalars()
        .all()
    )
    return len(locked)


async def _count_team_members(session: AsyncSession, team_id: uuid.UUID) -> int:
    stmt = select(func.count()).select_from(Membership).where(Membership.team_id == team_id)
    return int((await session.execute(stmt)).scalar_one())


async def _count_team_projects(
    session: AsyncSession, team_id: uuid.UUID, *, include_archived: bool = False
) -> int:
    stmt = select(func.count()).select_from(Project).where(Project.team_id == team_id)
    if not include_archived:
        stmt = stmt.where(Project.archived_at.is_(None))
    return int((await session.execute(stmt)).scalar_one())


async def _count_organization_teams(session: AsyncSession, organization_id: uuid.UUID) -> int:
    stmt = select(func.count()).select_from(Team).where(Team.organization_id == organization_id)
    return int((await session.execute(stmt)).scalar_one())


async def list_organizations(
    session: AsyncSession,
    *,
    actor: CurrentUser,  # noqa: ARG001
    page: int = 1,
    page_size: int = 50,
) -> AdminOrganizationListPage:
    """List every Organization (super_admin only), read-only.

    No create/update/delete counterpart: an Organization comes into being
    only as a side effect of self-signup or OAuth signup (each makes its
    own, for tenant isolation of org-scoped data -- security review, §6-5),
    never through an admin-driven API call. This exists so a super_admin can
    find the ``organization_id`` ``AdminTeamCreate`` now requires once more
    than one exists, not to manage organizations directly.
    """
    page = max(page, 1)
    page_size = max(min(page_size, 200), 1)

    count_stmt = select(func.count()).select_from(Organization)
    rows_base = select(Organization)
    # Public read-only demo: only the demo organisation.
    org_scope = demo_scope.demo_org_predicate()
    if org_scope is not None:
        count_stmt = count_stmt.where(org_scope)
        rows_base = rows_base.where(org_scope)
    total = int((await session.execute(count_stmt)).scalar_one())
    rows_stmt = (
        rows_base
        .order_by(Organization.created_at.asc(), Organization.id.asc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    orgs = list((await session.execute(rows_stmt)).scalars().all())

    items = [
        AdminOrganizationListItem(
            id=org.id,
            name=org.name,
            slug=org.slug,
            is_personal=org.is_personal,
            team_count=await _count_organization_teams(session, org.id),
            created_at=org.created_at,
        )
        for org in orgs
    ]

    return AdminOrganizationListPage(items=items, total=total, page=page, page_size=page_size)


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


async def list_teams(
    session: AsyncSession,
    *,
    actor: CurrentUser,  # noqa: ARG001
    page: int = 1,
    page_size: int = 50,
    search: str | None = None,
) -> AdminTeamListPage:
    page = max(page, 1)
    page_size = max(min(page_size, 200), 1)

    base = select(Team)
    count_base = select(func.count()).select_from(Team)

    # Public read-only demo: only the demo organisation's teams.
    team_scope = demo_scope.demo_group_predicate(Team.id)
    if team_scope is not None:
        base = base.where(team_scope)
        count_base = count_base.where(team_scope)

    if search and search.strip():
        # Wildcards escaped so a literal '%' matches a percent sign rather
        # than collapsing the filter into "every team" (S1-2).
        like = f"%{escape_like(search.strip())}%"
        base = base.where(Team.name.ilike(like, escape="\\"))
        count_base = count_base.where(Team.name.ilike(like, escape="\\"))

    total = int((await session.execute(count_base)).scalar_one())
    rows_stmt = (
        base.order_by(Team.created_at.desc(), Team.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    teams = list((await session.execute(rows_stmt)).scalars().all())

    items: list[AdminTeamListItem] = []
    for team in teams:
        member_count = await _count_team_members(session, team.id)
        project_count = await _count_team_projects(session, team.id)
        items.append(
            AdminTeamListItem(
                id=team.id,
                name=team.name,
                slug=team.slug,
                description=team.description,
                organization_id=team.organization_id,
                parent_group_id=team.parent_group_id,
                member_count=member_count,
                project_count=project_count,
                created_at=team.created_at,
            )
        )

    return AdminTeamListPage(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
    )


# ---------------------------------------------------------------------------
# Get detail
# ---------------------------------------------------------------------------


async def get_team_detail(
    session: AsyncSession,
    *,
    actor: CurrentUser,  # noqa: ARG001
    team_id: uuid.UUID,
) -> AdminTeamDetail:
    team = await _load_team(session, team_id)

    # Members: join memberships against users for the embedded list.
    member_stmt = (
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.team_id == team_id)
        .order_by(Membership.role.asc(), User.email.asc())
    )
    rows = (await session.execute(member_stmt)).all()
    members = [
        AdminTeamMember(
            user_id=u.id,
            email=u.email,
            full_name=u.full_name,
            role=m.role,
            is_service_account=bool(u.is_service_account),
        )
        for m, u in rows
    ]
    project_count = await _count_team_projects(session, team_id)

    return AdminTeamDetail(
        id=team.id,
        name=team.name,
        slug=team.slug,
        description=team.description,
        organization_id=team.organization_id,
        parent_group_id=team.parent_group_id,
        project_count=project_count,
        members=members,
        created_at=team.created_at,
        updated_at=team.updated_at,
    )


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


async def create_team(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    payload: AdminTeamCreate,
) -> AdminTeamDetail:
    if payload.organization_id is not None:
        org = await session.get(Organization, payload.organization_id)
        if org is None:
            raise AdminTeamNotFound(f"organization {payload.organization_id} not found")
        if org.is_personal:
            raise PersonalOrganizationNotAssignable(
                f"organization {payload.organization_id} is a personal organization"
            )
    else:
        org = await _pick_default_org(session)
    team = Team(
        organization_id=org.id,
        name=payload.name,
        slug=payload.slug,
        description=payload.description,
    )
    session.add(team)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise AdminTeamSlugConflict(
            f"a team with slug {payload.slug!r} already exists in this organization"
        ) from exc

    await session.refresh(team)
    log.info(
        "admin.team.created",
        actor_id=str(actor.id),
        team_id=str(team.id),
        slug=team.slug,
    )
    return await get_team_detail(session, actor=actor, team_id=team.id)


# ---------------------------------------------------------------------------
# Update
# ---------------------------------------------------------------------------


async def update_team(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    team_id: uuid.UUID,
    payload: AdminTeamUpdate,
) -> AdminTeamDetail:
    team = await _load_team(session, team_id)
    _bind_audit_team(team.id)

    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(team, field, value)
    team.updated_at = _now()

    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise AdminTeamSlugConflict("team update violated a uniqueness constraint") from exc

    log.info(
        "admin.team.updated",
        actor_id=str(actor.id),
        team_id=str(team.id),
        fields=list(updates.keys()),
    )
    return await get_team_detail(session, actor=actor, team_id=team.id)


# ---------------------------------------------------------------------------
# Delete
# ---------------------------------------------------------------------------


async def delete_team(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    team_id: uuid.UUID,
) -> None:
    """
    Delete a team after archiving its projects.

    Refuses (422) if any project in the team has a scan in queued/running.
    Otherwise: stamps ``archived_at = now()`` on every non-archived project,
    then deletes the team. The CASCADE FKs handle memberships + projects
    physical removal — the archive UPDATE is purely so the audit log
    captures the project state right before deletion.

    Concurrency (security review finding, CWE-367): the team row is locked
    ``FOR UPDATE`` at the very start so the active-scan check and the
    subsequent DELETE happen against a stable snapshot. See
    ``_lock_team_for_destructive_op`` for the lock-order convention.
    """
    # Take the row lock FIRST. Any racing admin operation against the same
    # team blocks here until our transaction commits or rolls back.
    team = await _lock_team_for_destructive_op(session, team_id)
    _bind_audit_team(team.id)

    if await _team_has_active_scans(session, team_id):
        raise TeamHasActiveScans(
            f"team {team_id} owns projects with scans currently queued or running"
        )

    # M-8: refuse when the team still owns NON-archived (live) projects.
    # Deleting the team CASCADE-removes its projects + their scans/findings, so
    # an accidental delete would silently destroy live data. The operator must
    # archive (retire) the projects first — matching the admin guide. Archived
    # projects do not block: they are already retired, and the CASCADE simply
    # finalises their removal.
    stmt = select(Project).where(Project.team_id == team_id, Project.archived_at.is_(None))
    live_projects = list((await session.execute(stmt)).scalars().all())
    if live_projects:
        raise TeamHasProjects(
            f"team {team_id} still owns {len(live_projects)} non-archived "
            f"{noun(len(live_projects), 'project')}; archive "
            f"{'it' if len(live_projects) == 1 else 'them'} before deleting the team",
            project_count=len(live_projects),
        )

    # group-hierarchy Phase 1: refuse when the team still has child groups.
    # parent_group_id is ON DELETE RESTRICT, so the DELETE below would fail
    # at the DB either way -- this turns that into a legible 409 instead of
    # an IntegrityError surfacing as a generic 500. Unreachable today (no
    # code path sets parent_group_id yet); kept in step with its siblings
    # above so the day one does, this doesn't regress to the opaque case.
    child_count = (
        await session.execute(
            select(func.count()).select_from(Team).where(Team.parent_group_id == team_id)
        )
    ).scalar_one()
    if child_count:
        raise TeamHasChildren(
            f"team {team_id} still has {count_noun(child_count, 'child group')}; "
            f"move or delete {'it' if child_count == 1 else 'them'} before deleting this group",
            child_count=child_count,
        )

    # Read the members before the delete: the memberships go with the team on
    # CASCADE, and a membership is where somebody's grade comes from. Somebody
    # whose only team_admin row was here drops to the floor, and the rule the
    # other writes keep is that a write which changes what somebody may do
    # forgets them.
    member_ids = list(
        (
            await session.execute(
                select(Membership.user_id).where(Membership.team_id == team_id)
            )
        )
        .scalars()
        .all()
    )

    await session.delete(team)
    await session.commit()
    for member_id in member_ids:
        forget_principal(member_id)
    log.info(
        "admin.team.deleted",
        actor_id=str(actor.id),
        team_id=str(team_id),
    )


# ---------------------------------------------------------------------------
# Members
# ---------------------------------------------------------------------------


async def add_team_member(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    team_id: uuid.UUID,
    payload: AdminTeamMemberAdd,
) -> AdminTeamDetail:
    team = await _load_team(session, team_id)
    _bind_audit_team(team.id)

    user = (
        await session.execute(select(User).where(User.id == payload.user_id))
    ).scalar_one_or_none()
    if user is None:
        raise AdminTeamUserNotFound(f"user {payload.user_id} not found")
    if user.is_service_account:
        # An automation identity belongs to the team that created it, and its
        # reach is set there. Adding one from the team-members surface would
        # widen what a credential can touch from a screen built for staffing,
        # where nothing on it says that is what happened.
        raise AdminTeamUserNotFound(f"user {payload.user_id} not found")

    existing = (
        await session.execute(
            select(Membership).where(
                Membership.team_id == team_id,
                Membership.user_id == payload.user_id,
            )
        )
    ).scalar_one_or_none()

    if existing is None:
        session.add(
            Membership(
                user_id=payload.user_id,
                team_id=team_id,
                role=payload.role,
            )
        )
    elif existing.role != payload.role:
        # Demoting a team_admin? Block if they are the last admin and other
        # non-admin members exist. Lock the team_admin membership rows
        # BEFORE the count check so two concurrent demotions cannot both
        # pass the ``admin_count > 1`` guard (CWE-367 TOCTOU; see
        # _lock_and_count_team_admins).
        if existing.role == "group_admin" and payload.role != "group_admin":
            admin_count = await _lock_and_count_team_admins(session, team_id)
            member_count = await _count_team_members(session, team_id)
            others = member_count - 1  # subtract this user
            if admin_count <= 1 and others > 0:
                raise LastTeamAdminProtected(
                    "cannot demote the last team_admin while other members exist"
                )
        existing.role = payload.role
        existing.updated_at = _now()

    await session.commit()
    forget_principal(payload.user_id)
    log.info(
        "admin.team.member_added",
        actor_id=str(actor.id),
        team_id=str(team_id),
        target_user_id=str(payload.user_id),
        role=payload.role,
    )
    return await get_team_detail(session, actor=actor, team_id=team_id)


async def remove_team_member(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    team_id: uuid.UUID,
    user_id: uuid.UUID,
) -> AdminTeamDetail:
    team = await _load_team(session, team_id)
    _bind_audit_team(team.id)

    membership = (
        await session.execute(
            select(Membership).where(
                Membership.team_id == team_id,
                Membership.user_id == user_id,
            )
        )
    ).scalar_one_or_none()
    if membership is None:
        raise AdminTeamMembershipNotFound(f"user {user_id} is not a member of team {team_id}")

    member = (
        await session.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    if member is not None and member.is_service_account:
        # Removing the membership is how an automation identity becomes
        # unreachable: the service-accounts surface finds it through its team,
        # so an account with no team answers 404 to everybody while its keys go
        # on authenticating. Stopping it is done on that surface, where the
        # button says what it does.
        raise AdminTeamMembershipNotFound(
            f"user {user_id} is not a member of team {team_id}"
        )

    if membership.role == "group_admin":
        # Lock the team_admin membership row set inside this transaction
        # before the count check so two concurrent removals cannot both
        # pass the ``admin_count > 1`` guard (CWE-367 TOCTOU fix).
        admin_count = await _lock_and_count_team_admins(session, team_id)
        member_count = await _count_team_members(session, team_id)
        # If this is the only admin and there are other members, refuse —
        # the team would be unmanageable. If this is the only admin and
        # the team has just this one member (so removing leaves an empty
        # team), removal is fine.
        if admin_count <= 1 and member_count > 1:
            raise LastTeamAdminProtected(
                "cannot remove the last team_admin while other members exist"
            )

    await session.delete(membership)
    await session.commit()
    forget_principal(user_id)
    log.info(
        "admin.team.member_removed",
        actor_id=str(actor.id),
        team_id=str(team_id),
        target_user_id=str(user_id),
    )
    return await get_team_detail(session, actor=actor, team_id=team_id)


__all__ = [
    "AdminTeamError",
    "AdminTeamMembershipNotFound",
    "AdminTeamNotFound",
    "AdminTeamSlugConflict",
    "AdminTeamUserNotFound",
    "LastTeamAdminProtected",
    "MultipleOrganizationsConfigured",
    "NoOrganizationConfigured",
    "PersonalOrganizationNotAssignable",
    "TeamHasActiveScans",
    "add_team_member",
    "create_team",
    "delete_team",
    "get_team_detail",
    "list_organizations",
    "list_teams",
    "remove_team_member",
    "update_team",
]
