# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may upload to a project, and whether an upload can be baseline evidence.

One module so the upload path, the CI integration screen (``can_upload``) and
baseline key designation ask the same questions with the same code.

The upload role is the principal's CURRENT role on the project's team, read
from the membership rows now (upload contract 1): the nearest membership on
the team or, with the group cascade on, on one of its parent groups. It is not
``CurrentUser.role``, which is the highest role across all memberships and
reads ``developer`` when a key principal has no memberships at all. It is also
not ``team_roles`` of a key principal: those are narrowed to the key's own
group, so they miss a membership held on a parent group, and they miss a
demotion held on a child group of the key's group.

What a key may reach is decided from the key row's scope, separately from the
role. That also holds for a key issued by a super admin: a project or team key
stays inside its scope here.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_key_auth import synthesize_api_key_principal
from core.authz import is_super_admin, super_admin_reaches
from core.config import group_cascade_enabled
from core.security import CurrentUser, _has_at_least
from models import (
    APIKey,
    Membership,
    Project,
    ProjectSecurityCheckBaselineKey,
    SecurityCheckRun,
    User,
)
from models.auth import Group
from services import group_service
from services.security_check_errors import (
    RunNotFound,
    UploadProjectNotFound,
    UploadRoleInsufficient,
)

log = structlog.get_logger("security_check.access")

UPLOAD_MIN_ROLE = "developer"
READ_MIN_ROLE = "viewer"
#: Lowest role at which a person's own key may be a baseline key (spec 4.1).
HUMAN_BASELINE_MIN_ROLE = "group_admin"
SERVICE_ACCOUNT_BASELINE_MIN_ROLE = "developer"


@dataclass(frozen=True)
class KeyGrant:
    """The parts of a key row that bound what it reaches.

    Plain values, so a rollback on the session cannot expire them.
    """

    id: uuid.UUID
    prefix: str
    scope: str
    team_id: uuid.UUID | None
    project_id: uuid.UUID | None

    @classmethod
    def of(cls, api_key: APIKey) -> KeyGrant:
        return cls(
            id=api_key.id,
            prefix=api_key.key_prefix,
            scope=api_key.scope,
            team_id=api_key.team_id,
            project_id=api_key.project_id,
        )


@dataclass(frozen=True)
class Uploader:
    """An authenticated caller of the upload. ``key`` is None for a JWT."""

    user: CurrentUser
    key: KeyGrant | None = None


def principal_key(uploader: Uploader) -> str:
    """The bucket one caller's budgets and caps are counted in."""
    if uploader.key is not None:
        return f"apikey:{uploader.key.id}"
    return f"user:{uploader.user.id}"


@dataclass(frozen=True)
class UploadAccess:
    """Proof that :func:`authorize_upload` passed for this project."""

    uploader: Uploader
    project_id: uuid.UUID
    team_id: uuid.UUID
    role: str


async def effective_project_role(
    session: AsyncSession, user: CurrentUser, team_id: uuid.UUID
) -> str | None:
    """The user's role on the project's team now, or None for no access."""
    if is_super_admin(user) and await super_admin_reaches(session, user, team_id):
        return "super_admin"
    path: list[uuid.UUID] = []
    if group_cascade_enabled():
        stored = (
            await session.execute(select(Group.path).where(Group.id == team_id))
        ).scalar_one_or_none()
        path = list(stored or [])
    rows = await session.execute(
        select(Membership.team_id, Membership.role).where(
            Membership.user_id == user.id,
            Membership.team_id.in_([team_id, *path]),
        )
    )
    direct_roles = {row.team_id: row.role for row in rows}
    return group_service.effective_role_at(direct_roles, path, team_id)


async def key_scope_covers(session: AsyncSession, key: KeyGrant, project: Project) -> bool:
    """Whether the key's own scope includes the project."""
    if key.scope == "org":
        return True
    if key.scope == "project":
        return key.project_id == project.id
    if key.scope == "team" and key.team_id is not None:
        # Cascade-aware, the primitive under every other group gate.
        return await group_service.can_access_group(session, [key.team_id], project.team_id)
    return False


async def authorize_upload(
    session: AsyncSession, uploader: Uploader, project_id: uuid.UUID
) -> UploadAccess:
    """Response order 3 and 4. Raises 404 (hidden) or 403 (role), never 409."""
    project = (
        await session.execute(select(Project).where(Project.id == project_id))
    ).scalar_one_or_none()
    role: str | None = None
    if project is not None and (
        uploader.key is None or await key_scope_covers(session, uploader.key, project)
    ):
        role = await effective_project_role(session, uploader.user, project.team_id)
    if project is None or role is None:
        log.warning(
            "security_check.upload.not_visible",
            actor_id=str(uploader.user.id),
            api_key_id=str(uploader.key.id) if uploader.key else None,
        )
        raise UploadProjectNotFound()
    if not _has_at_least(role, UPLOAD_MIN_ROLE):
        log.warning(
            "security_check.upload.role_insufficient",
            actor_id=str(uploader.user.id),
            project_id=str(project_id),
        )
        raise UploadRoleInsufficient(project_id)
    return UploadAccess(
        uploader=uploader, project_id=project.id, team_id=project.team_id, role=role
    )


async def authorize_run_read(
    session: AsyncSession, reader: Uploader, run_id: uuid.UUID
) -> SecurityCheckRun:
    """The run, for a caller who may see it (contract 1). 404 otherwise.

    An API key sees only the runs it uploaded, and only while its scope and
    its issuer's current role still reach the project. A JWT user needs the
    viewer role or higher on the project. Every refusal is the same 404, and
    nothing about the run is judged before it.
    """
    run = (
        await session.execute(select(SecurityCheckRun).where(SecurityCheckRun.id == run_id))
    ).scalar_one_or_none()
    role: str | None = None
    if run is not None and (reader.key is None or run.api_key_id == reader.key.id):
        project = (
            await session.execute(select(Project).where(Project.id == run.project_id))
        ).scalar_one_or_none()
        if project is not None and (
            reader.key is None or await key_scope_covers(session, reader.key, project)
        ):
            role = await effective_project_role(session, reader.user, project.team_id)
    if run is None or role is None or not _has_at_least(role, READ_MIN_ROLE):
        log.warning(
            "security_check.run_read.not_visible",
            actor_id=str(reader.user.id),
            api_key_id=str(reader.key.id) if reader.key else None,
        )
        raise RunNotFound()
    return run


def key_is_live(api_key: APIKey) -> bool:
    """Not revoked and not expired, as the authentication query decides it."""
    now = datetime.now(tz=UTC)
    return api_key.revoked_at is None and (api_key.expires_at is None or api_key.expires_at > now)


async def uploader_for_key(session: AsyncSession, api_key: APIKey) -> Uploader | None:
    """The uploader a stored key stands for today, or None if it cannot upload.

    For code that holds a key row instead of a bearer token. Applies what the
    request path applies around principal synthesis: not revoked, not expired,
    read-write.
    """
    if not key_is_live(api_key) or api_key.permission_breadth != "read_write":
        return None
    principal = await synthesize_api_key_principal(session, api_key)
    if principal is None:
        return None
    return Uploader(user=principal, key=KeyGrant.of(api_key))


async def can_key_upload(session: AsyncSession, api_key: APIKey, project_id: uuid.UUID) -> bool:
    """``can_upload``: would an upload with this key pass authorization now."""
    uploader = await uploader_for_key(session, api_key)
    if uploader is None:
        return False
    try:
        await authorize_upload(session, uploader, project_id)
    except (UploadProjectNotFound, UploadRoleInsufficient):
        return False
    return True


async def key_meets_baseline_conditions(
    session: AsyncSession, api_key: APIKey, project: Project
) -> bool:
    """Spec 4.1 conditions 1 to 3, evaluated now.

    Used when an upload arrives (spec 4.2) and when a key is designated.
    """
    uploader = await uploader_for_key(session, api_key)
    if uploader is None or uploader.key is None:
        return False
    if not await key_scope_covers(session, uploader.key, project):
        return False
    role = await effective_project_role(session, uploader.user, project.team_id)
    if role is None:
        return False
    is_service_account = (
        await session.execute(select(User.is_service_account).where(User.id == uploader.user.id))
    ).scalar_one_or_none()
    required = SERVICE_ACCOUNT_BASELINE_MIN_ROLE if is_service_account else HUMAN_BASELINE_MIN_ROLE
    return _has_at_least(role, required)


@dataclass(frozen=True)
class BaselineAssessment:
    """What is known about baseline eligibility when the upload arrives."""

    #: The active designation row for this key and gate, valid or not.
    designation_id: uuid.UUID | None
    #: API-stage reason codes (spec 4.4). Empty does not mean eligible yet.
    reasons: tuple[str, ...]


async def is_baseline_key(
    session: AsyncSession, *, key: KeyGrant | None, project_id: uuid.UUID
) -> bool:
    """Whether the key holds a baseline designation of the project, for any
    gate. Decides who may use the reserved upload capacity, nothing else: what
    counts as evidence is :func:`assess_baseline`'s answer.
    """
    if key is None:
        return False
    found = await session.execute(
        select(ProjectSecurityCheckBaselineKey.id)
        .where(
            ProjectSecurityCheckBaselineKey.project_id == project_id,
            ProjectSecurityCheckBaselineKey.api_key_id == key.id,
            ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
        )
        .limit(1)
    )
    return found.scalar_one_or_none() is not None


async def assess_baseline(
    session: AsyncSession,
    *,
    key: KeyGrant | None,
    project: Project,
    check_type: str,
    trigger: str,
) -> BaselineAssessment:
    reasons: list[str] = []
    designation_id: uuid.UUID | None = None
    if key is None:
        reasons.append("jwt_upload")
    else:
        designation_id = (
            await session.execute(
                select(ProjectSecurityCheckBaselineKey.id).where(
                    ProjectSecurityCheckBaselineKey.project_id == project.id,
                    ProjectSecurityCheckBaselineKey.check_type == check_type,
                    ProjectSecurityCheckBaselineKey.api_key_id == key.id,
                    ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if designation_id is None:
            reasons.append("not_designated_key")
        else:
            api_key = await session.get(APIKey, key.id, populate_existing=True)
            if api_key is None or not await key_meets_baseline_conditions(
                session, api_key, project
            ):
                reasons.append("designation_invalid")
    if trigger == "pull_request":
        reasons.append("pull_request_trigger")
    return BaselineAssessment(designation_id=designation_id, reasons=tuple(reasons))


__all__ = [
    "HUMAN_BASELINE_MIN_ROLE",
    "READ_MIN_ROLE",
    "SERVICE_ACCOUNT_BASELINE_MIN_ROLE",
    "UPLOAD_MIN_ROLE",
    "BaselineAssessment",
    "KeyGrant",
    "UploadAccess",
    "Uploader",
    "assess_baseline",
    "authorize_run_read",
    "authorize_upload",
    "can_key_upload",
    "effective_project_role",
    "is_baseline_key",
    "key_is_live",
    "key_meets_baseline_conditions",
    "key_scope_covers",
    "principal_key",
    "uploader_for_key",
]
