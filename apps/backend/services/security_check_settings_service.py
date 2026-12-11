# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Declaring a security check not applicable to a project, and withdrawing it.

Callers authorize the project first (group admin). The row is kept when a
declaration is withdrawn (the app role has no DELETE), with the reason of the
withdrawal, and every write goes through the ORM so the audit listener
records who changed it and why.
"""

from __future__ import annotations

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

from core.security import CurrentUser
from models import Project, ProjectSecurityCheckSetting, User
from models.security_check_vocab import NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES
from schemas.security_check_read import SecurityCheckSettingRead, SecurityCheckSettingUpdate
from services.security_check_project_errors import (
    DeclarationProjectArchived,
    NotApplicableNotAllowed,
)

log = structlog.get_logger("security_check.settings")


async def set_applicability(
    session: AsyncSession,
    actor: CurrentUser,
    project: Project,
    check_type: str,
    payload: SecurityCheckSettingUpdate,
) -> SecurityCheckSettingRead:
    if check_type in NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES:
        raise NotApplicableNotAllowed(check_type)
    # The project row is the lock: two first declarations would otherwise both
    # insert the same primary key.
    archived_at = (
        await session.execute(
            select(Project.archived_at).where(Project.id == project.id).with_for_update()
        )
    ).scalar_one()
    # Withdrawing stays possible on an archived project, like revoking a key.
    if payload.not_applicable and archived_at is not None:
        raise DeclarationProjectArchived()

    row = await session.get(
        ProjectSecurityCheckSetting, (project.id, check_type), populate_existing=True
    )
    changed = False
    if row is None:
        if payload.not_applicable:
            row = ProjectSecurityCheckSetting(
                project_id=project.id,
                check_type=check_type,
                not_applicable=True,
                reason=payload.reason,
                updated_by_user_id=actor.id,
            )
            session.add(row)
            changed = True
    elif row.not_applicable != payload.not_applicable or (
        payload.not_applicable and row.reason != payload.reason
    ):
        row.not_applicable = payload.not_applicable
        row.reason = payload.reason
        # The same wording as last time is still the reason of this change.
        flag_modified(row, "reason")
        row.updated_by_user_id = actor.id
        changed = True
    # Read the answer while the row is still locked: after the commit another
    # admin may already have changed it.
    result = SecurityCheckSettingRead(
        check_type=check_type,
        not_applicable=False,
        reason=None,
        declared_by_display_name=None,
        declared_at=None,
    )
    if row is not None and row.not_applicable:
        await session.flush()
        await session.refresh(row)
        name = (
            await session.execute(select(User.full_name).where(User.id == row.updated_by_user_id))
        ).scalar_one_or_none()
        result = SecurityCheckSettingRead(
            check_type=check_type,
            not_applicable=True,
            reason=row.reason,
            declared_by_display_name=name,
            declared_at=row.updated_at,
        )
    await session.commit()
    if changed:
        log.info(
            "security_check.applicability.changed",
            actor_id=str(actor.id),
            project_id=str(project.id),
            check_type=check_type,
            not_applicable=payload.not_applicable,
        )
    return result

__all__ = ["set_applicability"]
