"""
Resolving a scheduled scan cadence: project row over organization default,
whole-row rather than field-by-field (N18).

The contract worth pinning is the absence of one: a deployment that writes no
rows must resolve to "no automatic scan" exactly as if this table did not
exist. After that, the interesting case is a project that has decided
something, even "off", because that decision must never be blended with the
organization's cadence the way gate policy fields are.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

import services.dashboard_service as dashboard_service
from services.scan_schedule_service import resolve_for_project, resolve_for_projects
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        yield session
    await engine.dispose()


async def _seed(session: AsyncSession):
    org = await make_organization(session)
    team = await make_team(session, organization=org)
    project = await make_project(session, team=team)
    return org, team, project


async def _write_schedule(session: AsyncSession, *, org, project=None, **fields):
    from models import ScanSchedule

    row = ScanSchedule(
        organization_id=org.id,
        project_id=project.id if project is not None else None,
        **fields,
    )
    session.add(row)
    await session.commit()
    return row


async def test_no_rows_resolve_to_nothing(db_session: AsyncSession) -> None:
    """The contract every other N18 test builds on: no rows, no schedule."""
    _org, _team, project = await _seed(db_session)

    resolved = await resolve_for_project(db_session, project.id)

    assert resolved.source == "none"
    assert resolved.fires is False


async def test_the_organization_default_applies_with_no_project_row(
    db_session: AsyncSession,
) -> None:
    org, _team, project = await _seed(db_session)
    await _write_schedule(db_session, org=org, cadence="daily", hour=9, timezone="UTC")

    resolved = await resolve_for_project(db_session, project.id)

    assert resolved.source == "organization"
    assert resolved.cadence == "daily"
    assert resolved.hour == 9
    assert resolved.fires is True


async def test_a_project_row_wins_wholesale_not_field_by_field(
    db_session: AsyncSession,
) -> None:
    """Unlike gate policy, a project decision is never blended with the org's."""
    org, _team, project = await _seed(db_session)
    await _write_schedule(
        db_session, org=org, cadence="weekly", hour=2, day_of_week=6, timezone="UTC"
    )
    await _write_schedule(db_session, org=org, project=project, cadence="daily", hour=14)

    resolved = await resolve_for_project(db_session, project.id)

    assert resolved.source == "project"
    assert resolved.cadence == "daily"
    assert resolved.hour == 14
    # The org's weekly/day-of-week did not leak into the project's row.
    assert resolved.day_of_week is None


async def test_a_project_can_opt_out_of_the_organization_default(
    db_session: AsyncSession,
) -> None:
    """is_active=false on the project row wins outright, with no fall-through."""
    org, _team, project = await _seed(db_session)
    await _write_schedule(db_session, org=org, cadence="daily", hour=9, timezone="UTC")
    await _write_schedule(db_session, org=org, project=project, is_active=False)

    resolved = await resolve_for_project(db_session, project.id)

    assert resolved.source == "project"
    assert resolved.fires is False


async def test_another_organizations_default_does_not_leak(
    db_session: AsyncSession,
) -> None:
    other_org = await make_organization(db_session)
    await _write_schedule(db_session, org=other_org, cadence="daily", hour=9, timezone="UTC")
    _org, _team, project = await _seed(db_session)

    resolved = await resolve_for_project(db_session, project.id)

    assert resolved.source == "none"


async def test_a_missing_project_resolves_to_nothing(db_session: AsyncSession) -> None:
    resolved = await resolve_for_project(db_session, uuid.uuid4())

    assert resolved.source == "none"
    assert resolved.fires is False


@pytest.mark.parametrize("inline_limit", [5_000, 0])
async def test_many_projects_resolve_each_on_its_own(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, inline_limit: int
) -> None:
    """The batch the DevSecOps dashboard uses: a project row wins for its own
    project only, the organization default covers the rest of that
    organization only, and a vanished id resolves to nothing. ``inline_limit``
    0 takes the path a very large id list takes."""
    monkeypatch.setattr(dashboard_service, "_ID_INLINE_LIMIT", inline_limit)
    org, team, own = await _seed(db_session)
    inherits = await make_project(db_session, team=team)
    other_org, _other_team, elsewhere = await _seed(db_session)
    await _write_schedule(db_session, org=org, cadence="daily", hour=1, timezone="UTC")
    await _write_schedule(db_session, org=org, project=own, is_active=False)
    missing = uuid.uuid4()

    resolved = await resolve_for_projects(db_session, [own.id, inherits.id, elsewhere.id, missing])

    assert {pid: (r.source, r.fires) for pid, r in resolved.items()} == {
        own.id: ("project", False),
        inherits.id: ("organization", True),
        elsewhere.id: ("none", False),
        missing: ("none", False),
    }
    for project_id, answer in resolved.items():
        assert await resolve_for_project(db_session, project_id) == answer


async def test_no_ids_resolve_to_nothing(db_session: AsyncSession) -> None:
    assert await resolve_for_projects(db_session, []) == {}


async def test_a_project_row_filed_under_another_organization_is_ignored(
    db_session: AsyncSession,
) -> None:
    """A row naming the project but another organization does not apply,
    even when that organization is in the same batch."""
    _org, _team, project = await _seed(db_session)
    other_org, _other_team, neighbour = await _seed(db_session)
    await _write_schedule(
        db_session, org=other_org, project=project, cadence="daily", hour=3, timezone="UTC"
    )

    resolved = await resolve_for_projects(db_session, [project.id, neighbour.id])

    assert resolved[project.id].source == "none"
    assert (await resolve_for_project(db_session, project.id)).source == "none"
