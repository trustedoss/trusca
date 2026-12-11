# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may use the project-side security check API, judged per project.

The route dependency (``require_role``) only sets a floor on the highest role a
person holds anywhere. What decides is the role on THIS project's team, read
the way the upload reads it (:func:`effective_project_role`: the nearest
membership on the team or, with the group cascade on, a parent group, and a
super admin where the deployment lets one reach the team).

Order, which every endpoint keeps: project not visible (404), role too low
(403), and only after both the resource and state checks (404, 409, 422).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.security import CurrentUser, _has_at_least
from models import Project
from services.security_check_access import effective_project_role
from services.security_check_project_errors import ProjectNotVisible, RoleInsufficient

log = structlog.get_logger("security_check.project_access")

#: Floors of the endpoints, named so a test can pin them against the plan.
VIEW_MIN_ROLE = "viewer"
EVIDENCE_MIN_ROLE = "developer"
MANAGE_MIN_ROLE = "group_admin"


@dataclass(frozen=True)
class ProjectAccess:
    project: Project
    role: str


async def authorize_project(
    session: AsyncSession,
    user: CurrentUser,
    project_id: uuid.UUID,
    *,
    minimum_role: str,
) -> ProjectAccess:
    project = (
        await session.execute(select(Project).where(Project.id == project_id))
    ).scalar_one_or_none()
    role = None
    if project is not None:
        role = await effective_project_role(session, user, project.team_id)
    if project is None or role is None:
        log.warning("security_check.project.not_visible", actor_id=str(user.id))
        raise ProjectNotVisible()
    if not _has_at_least(role, minimum_role):
        log.warning(
            "security_check.project.role_insufficient",
            actor_id=str(user.id),
            project_id=str(project_id),
            required=minimum_role,
        )
        raise RoleInsufficient(minimum_role)
    # A write made after this point is audited under the project's team.
    bind_audit_team(project.team_id)
    return ProjectAccess(project=project, role=role)


__all__ = [
    "EVIDENCE_MIN_ROLE",
    "MANAGE_MIN_ROLE",
    "VIEW_MIN_ROLE",
    "ProjectAccess",
    "authorize_project",
]
