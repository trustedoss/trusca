# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_alerts`` against real Postgres.

The task is executed and the notification task it enqueues runs too, so what is
asserted is the committed inbox row. Running it twice is part of the contract:
the second run must not repeat itself.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import APIKey, Membership, Notification, Project, SecurityCheckRun, User
from tasks.notify import send_notification_task
from tasks.security_check_alerts import security_check_alerts_task
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_upload import designate, issue_key, seed_run

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _deliver_inline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        send_notification_task,
        "delay",
        lambda *args, **kwargs: send_notification_task.apply(args=args, kwargs=kwargs).get(),
    )


@dataclass
class World:
    team: Any
    project: Any
    admin: User
    developer: User
    key_id: uuid.UUID
    designation_id: uuid.UUID


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> World:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        admin = await make_user(session)
        developer = await make_user(session)
        await make_membership(session, user=admin, team=team, role="group_admin")
        await make_membership(session, user=developer, team=team, role="developer")
    key_id, _ = await issue_key(db_factory, issuer=admin, project_id=project.id)
    designation_id = await designate(db_factory, project_id=project.id, api_key_id=key_id)
    return World(team, project, admin, developer, key_id, designation_id)


def run_task() -> None:
    # In a thread: the task starts its own event loop.
    import threading

    errors: list[BaseException] = []

    def go() -> None:
        try:
            security_check_alerts_task.apply().get()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=go)
    thread.start()
    thread.join(timeout=120)
    assert not thread.is_alive()
    if errors:
        raise errors[0]


def inbox(user: User) -> list[Notification]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(Notification)
                .where(Notification.user_id == user.id, Notification.kind == "security_check")
                .order_by(Notification.created_at)
            ).scalars()
        )
        session.expunge_all()
    return rows


def keys_of(user: User) -> list[str | None]:
    return [n.message_key for n in inbox(user)]


def change_key(key_id: uuid.UUID, **values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(update(APIKey).where(APIKey.id == key_id).values(**values))
        session.commit()


def test_a_working_key_far_from_expiry_says_nothing(world) -> None:
    change_key(world.key_id, expires_at=datetime.now(tz=UTC) + timedelta(days=30))

    run_task()

    assert inbox(world.admin) == []


def test_an_expiring_key_is_reported_once_to_the_group_admin(world) -> None:
    expires = datetime.now(tz=UTC) + timedelta(days=10)
    change_key(world.key_id, expires_at=expires)

    run_task()
    run_task()

    [row] = inbox(world.admin)
    assert row.message_key == "security_check_baseline_key_expiring"
    assert row.target_id == world.designation_id
    assert row.params == {
        "project_name": world.project.name,
        "key_name": "ci",
        "check_type": "sast",
        "expires_on": expires.date().isoformat(),
    }
    assert row.link == f"/projects/{world.project.id}?tab=devsecops"
    assert inbox(world.developer) == []


def test_an_invalid_key_is_reported_once(world) -> None:
    change_key(world.key_id, revoked_at=datetime.now(tz=UTC))

    run_task()
    run_task()

    assert keys_of(world.admin) == ["security_check_baseline_key_invalid"]


def test_an_issuer_who_lost_the_role_makes_the_key_invalid(world) -> None:
    with sync_session_scope() as session:
        other_admin = User(
            email=f"second-{uuid.uuid4().hex}@example.com",
            hashed_password="x",
            full_name="Second",
        )
        session.add(other_admin)
        session.flush()
        session.add(
            Membership(user_id=other_admin.id, team_id=world.team.id, role="group_admin")
        )
        session.execute(
            update(Membership)
            .where(Membership.user_id == world.admin.id)
            .values(role="developer")
        )
        session.commit()
        session.refresh(other_admin)
        session.expunge(other_admin)

    run_task()

    assert keys_of(other_admin) == ["security_check_baseline_key_invalid"]
    assert inbox(world.admin) == []


def test_an_archived_project_says_nothing(world) -> None:
    change_key(world.key_id, revoked_at=datetime.now(tz=UTC))
    with sync_session_scope() as session:
        session.execute(
            update(Project)
            .where(Project.id == world.project.id)
            .values(archived_at=datetime.now(tz=UTC))
        )
        session.commit()

    run_task()

    assert inbox(world.admin) == []


async def test_the_nearest_role_decides_who_is_told(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true")
    async with db_factory() as session:
        org = await make_organization(session)
        parent = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=parent)
        project = await make_project(session, team=child)
        owner, demoted, issuer = [await make_user(session) for _ in range(3)]
        await make_membership(session, user=owner, team=parent, role="group_admin")
        await make_membership(session, user=demoted, team=parent, role="group_admin")
        await make_membership(session, user=demoted, team=child, role="developer")
        await make_membership(session, user=issuer, team=child, role="group_admin")
    key_id, _ = await issue_key(db_factory, issuer=issuer, project_id=project.id)
    await designate(db_factory, project_id=project.id, api_key_id=key_id)
    change_key(key_id, revoked_at=datetime.now(tz=UTC))

    run_task()

    assert keys_of(owner) == ["security_check_baseline_key_invalid"]
    assert keys_of(issuer) == ["security_check_baseline_key_invalid"]
    assert inbox(demoted) == []


def test_a_service_account_without_a_steward_is_reported(world) -> None:
    with sync_session_scope() as session:
        account = User(
            email=f"sa-{uuid.uuid4().hex}@example.com",
            hashed_password="x",
            full_name="Pipeline",
            is_service_account=True,
        )
        session.add(account)
        session.flush()
        session.add(Membership(user_id=account.id, team_id=world.team.id, role="developer"))
        session.execute(
            update(APIKey)
            .where(APIKey.id == world.key_id)
            .values(created_by_user_id=account.id)
        )
        session.commit()

    run_task()
    run_task()

    assert keys_of(world.admin) == ["security_check_baseline_account_unowned"]


async def test_many_new_targets_are_reported_and_again_after_a_week(
    world, db_factory
) -> None:
    for target in ("a", "b", "c"):
        run_id = await seed_run(
            db_factory,
            project_id=world.project.id,
            principal=uuid.uuid4(),
            run_key=None,
            status="completed",
        )
        with sync_session_scope() as session:
            session.execute(
                update(SecurityCheckRun)
                .where(SecurityCheckRun.id == run_id)
                .values(
                    scan_target=target,
                    baseline_eligible=True,
                    baseline_ineligible_reasons=[],
                )
            )
            session.commit()

    run_task()
    run_task()

    [row] = inbox(world.admin)
    assert row.message_key == "security_check_many_targets"
    assert row.params is not None
    assert (row.params["active"], row.params["new"]) == (3, 3)

    with sync_session_scope() as session:
        session.execute(
            update(Notification)
            .where(Notification.id == row.id)
            .values(created_at=datetime.now(tz=UTC) - timedelta(days=8))
        )
        session.commit()
    run_task()

    assert keys_of(world.admin) == ["security_check_many_targets"] * 2
