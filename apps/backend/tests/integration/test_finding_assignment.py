# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Owning a finding: who, by when, tracked where (ER28a).

The deadline rule is stated in ``services.due_date`` and unit-tested there.
These drive the same cases through real SQL, because the rule has two
implementations that must not disagree: the list computes it in Postgres so it
can filter and sort a LIMIT/OFFSET page, and the drawer computes it in Python.
Postgres ``LEAST`` ignores NULLs and Python ``min()`` raises on them, so the
four NULL combinations are where a twin drifts.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from core.security import create_access_token
from models import User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)

PROBLEM_JSON = "application/problem+json"
pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def app():  # noqa: ANN201
    import main as m

    return m.app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:  # noqa: ANN001
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as c:
        yield c


def _bearer(user: User, role: str = "developer") -> dict[str, str]:
    actual = "super_admin" if user.is_superuser else role
    return {
        "Authorization": f"Bearer {create_access_token(subject=str(user.id), role=actual)}"
    }


async def _factory(client: AsyncClient):  # noqa: ANN202
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _seed_finding(  # noqa: ANN202
    client: AsyncClient, *, severity: str = "high", timezone: str = "UTC"
):
    """One finding, its project, and a developer who can edit it.

    ``timezone`` is the owning organization's; it decides when a written
    deadline expires (ER55), so the contract below can put two zones in one
    run.
    """
    from models import (
        Component,
        ComponentVersion,
        ScanComponent,
        Vulnerability,
        VulnerabilityFinding,
    )
    from tests._helpers import unique_suffix

    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        org.timezone = timezone
        team = await make_team(session, organization=org)
        dev = await make_user(session)
        await make_membership(session, user=dev, team=team, role="developer")
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="succeeded")

        suffix = unique_suffix()
        purl = f"pkg:npm/pkg-{suffix}"
        component = Component(purl=purl, package_type="npm", name=f"pkg-{suffix}")
        session.add(component)
        await session.commit()
        await session.refresh(component)
        cv = ComponentVersion(
            component_id=component.id,
            version="1.0.0",
            purl_with_version=f"{purl}@1.0.0",
        )
        session.add(cv)
        await session.commit()
        await session.refresh(cv)
        session.add(
            ScanComponent(
                scan_id=scan.id, component_version_id=cv.id, direct=True, raw_data={}
            )
        )
        vuln = Vulnerability(
            external_id=f"CVE-2026-{suffix}",
            source="NVD",
            severity=severity,
            summary="assignment fixture",
        )
        session.add(vuln)
        await session.commit()
        await session.refresh(vuln)
        finding = VulnerabilityFinding(
            scan_id=scan.id, component_version_id=cv.id, vulnerability_id=vuln.id
        )
        session.add(finding)
        await session.commit()
        await session.refresh(finding)
        return finding, project, team, dev


def _url(finding_id: uuid.UUID) -> str:
    return f"/v1/vulnerability_findings/{finding_id}/assignment"


# --- the write path ---------------------------------------------------------


async def test_a_finding_can_be_assigned_and_unassigned(client) -> None:  # noqa: ANN001
    """Unassigning is why absent and null have to mean different things: if the
    body could not say "null", there would be no way back to unassigned."""
    finding, _project, _team, dev = await _seed_finding(client)

    assigned = await client.patch(
        _url(finding.id),
        headers=_bearer(dev),
        json={"assignee_user_id": str(dev.id)},
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["assignee_user_id"] == str(dev.id)

    cleared = await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": None}
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["assignee_user_id"] is None


async def test_an_absent_field_is_left_alone(client) -> None:  # noqa: ANN001
    """A PATCH that only sets a ticket must not unassign the finding."""
    finding, _project, _team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )

    ticketed = await client.patch(
        _url(finding.id),
        headers=_bearer(dev),
        json={"ticket_url": "https://tracker.example.com/SEC-1"},
    )
    assert ticketed.status_code == 200, ticketed.text
    assert ticketed.json()["assignee_user_id"] == str(dev.id)
    assert ticketed.json()["ticket_url"] == "https://tracker.example.com/SEC-1"


async def test_an_empty_body_is_refused(client) -> None:  # noqa: ANN001
    """Rather than a silent no-op that reads as success."""
    finding, _project, _team, dev = await _seed_finding(client)
    response = await client.patch(_url(finding.id), headers=_bearer(dev), json={})
    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


# --- ticket_url is rendered as a link ---------------------------------------


@pytest.mark.parametrize(
    "hostile",
    [
        "javascript:alert(1)",
        # Case matters: a browser reads the scheme case-insensitively, so a
        # comparison that forgot .lower() would let this one through.
        "JAVASCRIPT:alert(1)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "file:///etc/passwd",
        "/relative/path",
        "SEC-1234",
    ],
)
async def test_a_ticket_url_that_is_not_a_link_is_refused(client, hostile) -> None:  # noqa: ANN001
    """Blocked at storage, not at rendering.

    The value is written once and read by the list, the drawer, and anything
    later built on them. A guard per surface is a guard one surface will be
    missing, and a stored `javascript:` URL reaches everyone who opens the
    finding.
    """
    finding, _project, _team, dev = await _seed_finding(client)
    response = await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"ticket_url": hostile}
    )
    assert response.status_code == 422, response.text

    # And nothing was stored: a refused write must not half-apply.
    factory = await _factory(client)
    async with factory() as session:
        stored = (
            await session.execute(
                text(
                    "SELECT ticket_url FROM vulnerability_findings WHERE id = :i"
                ),
                {"i": str(finding.id)},
            )
        ).scalar_one()
    assert stored is None


async def test_an_http_ticket_url_is_kept(client) -> None:  # noqa: ANN001
    finding, _project, _team, dev = await _seed_finding(client)
    for good in ("https://jira.example.com/browse/SEC-1", "http://tracker.local/2"):
        response = await client.patch(
            _url(finding.id), headers=_bearer(dev), json={"ticket_url": good}
        )
        assert response.status_code == 200, response.text
        assert response.json()["ticket_url"] == good


# --- who may write ----------------------------------------------------------


async def test_a_finding_in_another_team_is_hidden(client) -> None:  # noqa: ANN001
    """404 rather than 403, the same policy as the status PATCH: a caller must
    not learn that a finding id exists somewhere they cannot see."""
    finding, _project, _team, _dev = await _seed_finding(client)
    factory = await _factory(client)
    async with factory() as session:
        outsider = await make_user(session)

    response = await client.patch(
        _url(finding.id),
        headers=_bearer(outsider),
        json={"due_on": "2026-09-30"},
    )
    assert response.status_code == 404
    assert response.headers["content-type"].startswith(PROBLEM_JSON)


async def test_the_assignee_must_be_on_the_team(client) -> None:  # noqa: ANN001
    """Naming somebody outside the team records a row that looks owned while
    nobody has been asked."""
    finding, _project, _team, dev = await _seed_finding(client)
    factory = await _factory(client)
    async with factory() as session:
        stranger = await make_user(session)

    response = await client.patch(
        _url(finding.id),
        headers=_bearer(dev),
        json={"assignee_user_id": str(stranger.id)},
    )
    assert response.status_code == 422, response.text


async def test_a_stale_if_match_conflicts(client) -> None:  # noqa: ANN001
    finding, _project, _team, dev = await _seed_finding(client)
    stale = (datetime.now(tz=UTC) - timedelta(days=1)).isoformat()
    response = await client.patch(
        _url(finding.id),
        headers=_bearer(dev),
        json={"due_on": "2026-09-30", "if_match": stale},
    )
    assert response.status_code == 409, response.text


# --- the two implementations of the deadline rule ---------------------------


async def _principal(user: User, team_id: uuid.UUID):  # noqa: ANN202
    from tests._helpers import principal_for

    return principal_for(user, team_ids=[team_id], role="developer")


@pytest.mark.parametrize(
    ("severity", "written_date"),
    [
        # Both deadlines exist.
        ("high", date(2020, 1, 2)),
        # Only the policy's: no date written down.
        ("high", None),
        # Only a written one: info carries no SLA window, so this row can only
        # have a deadline because somebody set one.
        ("info", date(2020, 1, 2)),
        # Neither.
        ("info", None),
    ],
)
@pytest.mark.parametrize(
    "org_timezone",
    [
        # East of UTC: the day ends earlier in absolute terms, so a written
        # deadline expires sooner than the UTC reading would say.
        "Asia/Seoul",
        # West: it expires later. This is the direction the UTC reading got
        # wrong in a way people noticed, because it took hours away.
        "America/New_York",
        # The old behaviour, so the earlier cases keep meaning what they meant.
        "UTC",
    ],
)
@pytest.mark.parametrize(
    "session_timezone",
    # The connection's TimeZone setting, independent of the organization's.
    # Engines set none, so a managed Postgres configured in local time hands
    # out sessions in that zone. The written deadline used to be built as a
    # naive UTC value and cast back in the session zone, which was only right
    # when the session was UTC.
    ["UTC", "Asia/Seoul", "America/New_York"],
)
async def test_sql_and_python_agree_on_the_effective_deadline(
    client, severity, written_date, org_timezone, session_timezone  # noqa: ANN001
) -> None:
    """The four NULL combinations, through the real list query and the real
    drawer path.

    Postgres ``LEAST`` ignores NULLs; Python ``min()`` raises on them. That is
    the shape of the divergence, so each combination is driven through both
    rather than through the shared helper only.
    """
    from sqlalchemy import text

    from services.due_date import effective_due
    from services.vulnerability_service import (
        get_vulnerability_detail,
        list_project_vulnerabilities,
    )

    finding, project, team, dev = await _seed_finding(
        client, severity=severity, timezone=org_timezone
    )
    if written_date is not None:
        await client.patch(
            _url(finding.id),
            headers=_bearer(dev),
            json={"due_on": written_date.isoformat()},
        )

    factory = await _factory(client)
    async with factory() as session:
        # SET LOCAL ends with the transaction, so the pooled connection goes
        # back unchanged. The SHOW afterwards proves the list query ran under
        # it: a commit inside the call would have reset it and let the test
        # pass under UTC without saying so.
        await session.execute(text(f"SET LOCAL TIME ZONE '{session_timezone}'"))
        actor = await _principal(dev, team.id)
        items, _total, _distribution = await list_project_vulnerabilities(
            session, project_id=project.id, actor=actor
        )
        in_force = (await session.execute(text("SHOW TIME ZONE"))).scalar_one()
        row = next(r for r in items if r["id"] == finding.id)
        detail = await get_vulnerability_detail(
            session, finding_id=finding.id, actor=actor
        )
    assert in_force == session_timezone

    # The SQL row and the Python drawer must agree with each other...
    assert row["effective_due_date"] == detail["effective_due_date"]
    assert row["due_source"] == detail["due_source"]
    # ...and both with the rule they are supposed to implement.
    expected, expected_source = effective_due(
        sla_due=detail["sla_due_date"], due_on=written_date, timezone=org_timezone
    )
    assert row["effective_due_date"] == expected
    assert row["due_source"] == expected_source


@pytest.mark.parametrize("session_timezone", ["UTC", "America/New_York"])
async def test_the_imminent_boundary_does_not_move_across_dst(
    client, session_timezone  # noqa: ANN001
) -> None:
    """A pinned clock whose 7-day imminent window crosses the end of daylight
    saving time in New York (1 Nov 2026).

    ``now + interval '7 days'`` is calendar arithmetic in the session zone:
    under America/New_York it reaches 13:00 UTC on 4 Nov instead of 12:00. The
    deadline sits at 12:30 in that hour, so the right answer is ``ok`` (it is
    more than seven days of 24 hours away) and a calendar-day window says
    ``imminent``. The Python twin adds a fixed ``timedelta``.
    """
    from sqlalchemy import String, cast, literal, select, text, update
    from sqlalchemy.types import DateTime

    from models import (
        Organization,
        Project,
        Scan,
        Team,
        Vulnerability,
        VulnerabilityFinding,
    )
    from services.vulnerability_service import _compute_sla, _sla_expressions

    now = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
    due = datetime(2026, 11, 4, 12, 30, tzinfo=UTC)
    first_detected = due - timedelta(days=30)  # high: 30 x 24 hours

    finding, _project, _team, _dev = await _seed_finding(client, severity="high")
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id == finding.id)
            .values(first_detected_at=first_detected, due_on=None)
        )
        await session.commit()

        await session.execute(text(f"SET LOCAL TIME ZONE '{session_timezone}'"))
        (_fd, _sla_due, sla_status, effective, _src) = _sla_expressions(
            Organization.timezone,
            now_expr=literal(now, DateTime(timezone=True)),
        )
        row = (
            await session.execute(
                select(effective, sla_status, cast(Vulnerability.severity, String))
                .select_from(VulnerabilityFinding)
                .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
                .join(Scan, Scan.id == VulnerabilityFinding.scan_id)
                .join(Project, Project.id == Scan.project_id)
                .join(Team, Team.id == Project.team_id)
                .join(Organization, Organization.id == Team.organization_id)
                .where(VulnerabilityFinding.id == finding.id)
            )
        ).one()
        in_force = (await session.execute(text("SHOW TIME ZONE"))).scalar_one()

    assert in_force == session_timezone
    expected_due, expected_status = _compute_sla("high", first_detected, now=now)
    assert row[0] == expected_due == due
    assert expected_status == "ok"
    assert row[1] == expected_status


async def test_a_written_date_gives_an_info_finding_a_deadline(client) -> None:  # noqa: ANN001
    """`sla_status` used to be null for info severities no matter what, because
    they carry no SLA window. A written deadline is a deadline, so the status
    is no longer null and the `?sla=` filter can see the row."""
    from services.vulnerability_service import get_vulnerability_detail

    finding, project, team, dev = await _seed_finding(client, severity="info")
    factory = await _factory(client)
    async with factory() as session:
        actor = await _principal(dev, team.id)
        before = await get_vulnerability_detail(
            session, finding_id=finding.id, actor=actor
        )
    assert before["sla_status"] is None

    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"due_on": "2020-01-02"}
    )
    async with factory() as session:
        actor = await _principal(dev, team.id)
        after = await get_vulnerability_detail(
            session, finding_id=finding.id, actor=actor
        )
    assert after["sla_status"] == "overdue"
    assert after["due_source"] == "manual"


async def test_a_later_date_is_stored_and_reported_as_not_governing(client) -> None:  # noqa: ANN001
    """Condition for ER28a: the author is told at the moment they save it, not
    left to discover it from a list nobody re-reads."""
    finding, _project, _team, dev = await _seed_finding(client, severity="critical")
    far_future = (datetime.now(tz=UTC) + timedelta(days=3650)).date()

    response = await client.patch(
        _url(finding.id),
        headers=_bearer(dev),
        json={"due_on": far_future.isoformat()},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    # Stored, so the intent is not lost...
    assert body["due_on"] == far_future.isoformat()
    # ...but the policy still governs, and the response says so.
    assert body["due_source"] == "sla"
    assert body["manual_due_ignored"] is True


# --- what happens to an assignment when the person changes ------------------


async def test_deactivating_the_assignee_keeps_the_assignment_and_shows_it(
    client,  # noqa: ANN001
) -> None:
    """Current behaviour, pinned deliberately.

    Eligibility is checked when the assignment is written and never again, so
    deactivating somebody leaves their name on the finding. That is the state
    `services.assignee` calls worse than unassigned: it looks owned while
    nobody can act. Nothing here changes that; `assignee_is_active` is how a
    reader can see it.
    """
    from sqlalchemy import update

    from models import User as UserModel

    finding, _project, _team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )

    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            update(UserModel).where(UserModel.id == dev.id).values(is_active=False)
        )
        await session.commit()

    async with factory() as session:
        row = (
            await session.execute(
                text(
                    "SELECT assignee_user_id FROM vulnerability_findings WHERE id=:i"
                ),
                {"i": str(finding.id)},
            )
        ).scalar_one()
    assert row == dev.id, "the assignment survives deactivation"


async def test_removing_the_assignee_from_the_team_keeps_the_assignment(
    client,  # noqa: ANN001
) -> None:
    """Same shape as deactivation: a write-time check does not re-run."""
    from sqlalchemy import delete

    from models import Membership

    finding, _project, team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )

    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            delete(Membership).where(
                Membership.user_id == dev.id, Membership.team_id == team.id
            )
        )
        await session.commit()
        row = (
            await session.execute(
                text(
                    "SELECT assignee_user_id FROM vulnerability_findings WHERE id=:i"
                ),
                {"i": str(finding.id)},
            )
        ).scalar_one()
    assert row == dev.id, "the assignment survives leaving the team"


async def test_deleting_the_assignee_unassigns_rather_than_blocking(client) -> None:  # noqa: ANN001
    """`ON DELETE SET NULL`: a person has to be removable, so their
    assignments become unassigned. This is the path where the work silently
    stops being anybody's, which is why the list has to show unassigned rows.

    Obligations behave identically by construction (same column definition,
    same ondelete), which is what keeps user-lifecycle work from having to
    treat the two tables differently.
    """
    from sqlalchemy import delete

    from models import Membership
    from models import User as UserModel

    finding, _project, team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )

    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            delete(Membership).where(Membership.user_id == dev.id)
        )
        await session.execute(delete(UserModel).where(UserModel.id == dev.id))
        await session.commit()
        row = (
            await session.execute(
                text(
                    "SELECT assignee_user_id FROM vulnerability_findings WHERE id=:i"
                ),
                {"i": str(finding.id)},
            )
        ).scalar_one()
    assert row is None


# --- assignee_is_active has three values, not two ---------------------------


async def test_an_unassigned_finding_reports_null_not_false(client) -> None:  # noqa: ANN001
    """`false` would read as "assigned to somebody who cannot act", which is
    the confusion this field exists to remove."""
    from services.vulnerability_service import get_vulnerability_detail

    finding, _project, team, dev = await _seed_finding(client)
    factory = await _factory(client)
    async with factory() as session:
        detail = await get_vulnerability_detail(
            session, finding_id=finding.id, actor=await _principal(dev, team.id)
        )
    assert detail["assignee_user_id"] is None
    assert detail["assignee_is_active"] is None


async def test_an_active_assignee_reports_true(client) -> None:  # noqa: ANN001
    from services.vulnerability_service import get_vulnerability_detail

    finding, _project, team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )
    factory = await _factory(client)
    async with factory() as session:
        detail = await get_vulnerability_detail(
            session, finding_id=finding.id, actor=await _principal(dev, team.id)
        )
    assert detail["assignee_is_active"] is True


async def test_a_deactivated_assignee_reports_false(client) -> None:  # noqa: ANN001
    from sqlalchemy import update

    from models import User as UserModel
    from services.vulnerability_service import get_vulnerability_detail

    finding, _project, team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            update(UserModel).where(UserModel.id == dev.id).values(is_active=False)
        )
        await session.commit()
    async with factory() as session:
        detail = await get_vulnerability_detail(
            session, finding_id=finding.id, actor=await _principal(dev, team.id)
        )
    assert detail["assignee_is_active"] is False


async def test_the_overdue_count_moves_when_a_window_narrows(client) -> None:  # noqa: ANN001
    """What the boot log is for: the same rows under two policies.

    The count is logged at every start beside the windows that produced it,
    so an operator who narrows one can compare two consecutive lines. That
    only works if the number tracks the window, which is what this drives.

    It also pins the reason the count is a SQL aggregate rather than a Python
    scan over rows. A scan has to stop somewhere, and a deployment already
    past that bound reports the same truncated figure before and after the
    change: the two lines read identically exactly where the surprise is
    biggest. This asserts an exact number.
    """

    from services.vulnerability_service import overdue_counts_by_severity

    # Detected ten days ago: inside a thirty-day window, outside a seven-day
    # one. Nothing else about the finding changes between the two readings.
    finding, _project, _team, _dev = await _seed_finding(client, severity="high")
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            text(
                "UPDATE vulnerability_findings SET first_detected_at = "
                "now() - interval '10 days' WHERE id = :fid"
            ),
            {"fid": finding.id},
        )
        await session.commit()

    previous = os.environ.get("VULN_SLA_DAYS_HIGH")
    try:
        async with factory() as session:
            os.environ["VULN_SLA_DAYS_HIGH"] = "30"
            wide = await overdue_counts_by_severity(session)
            os.environ["VULN_SLA_DAYS_HIGH"] = "7"
            narrow = await overdue_counts_by_severity(session)
    finally:
        if previous is None:
            os.environ.pop("VULN_SLA_DAYS_HIGH", None)
        else:
            os.environ["VULN_SLA_DAYS_HIGH"] = previous

    # Strictly greater, not exactly one more. Other rows in the database move
    # across the same boundary, and pinning the delta to this test's single
    # finding would make the assertion about the fixture rather than about the
    # count tracking the window.
    assert narrow.get("high", 0) > wide.get("high", 0), (
        "narrowing the window did not move the count, so two boot lines would "
        f"read the same across the change: {wide} then {narrow}"
    )


async def test_the_overdue_count_leaves_out_findings_nobody_owes_work_on(
    client,  # noqa: ANN001
) -> None:
    """A dispositioned finding is not outstanding work, so it is not counted.

    Same vocabulary as the gate, by import rather than by a copy here.
    """
    from services.policy_gate import _CLOSED_FINDING_STATUSES
    from services.vulnerability_service import overdue_counts_by_severity

    finding, _project, _team, _dev = await _seed_finding(client, severity="high")
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            text(
                "UPDATE vulnerability_findings SET first_detected_at = "
                "now() - interval '400 days' WHERE id = :fid"
            ),
            {"fid": finding.id},
        )
        await session.commit()

    async with factory() as session:
        before = await overdue_counts_by_severity(session)

    async with factory() as session:
        await session.execute(
            text("UPDATE vulnerability_findings SET status = :s WHERE id = :fid"),
            {"s": _CLOSED_FINDING_STATUSES[0], "fid": finding.id},
        )
        await session.commit()

    async with factory() as session:
        after = await overdue_counts_by_severity(session)

    assert after.get("high", 0) == before.get("high", 0) - 1



# --- the ownership filter (ER28b) -------------------------------------------


async def test_the_assignee_filter_returns_only_my_findings(client) -> None:  # noqa: ANN001
    from services.vulnerability_service import list_project_vulnerabilities

    mine, project, team, dev = await _seed_finding(client)
    await client.patch(
        _url(mine.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )

    factory = await _factory(client)
    async with factory() as session:
        actor = await _principal(dev, team.id)
        items, _total, _dist = await list_project_vulnerabilities(
            session, project_id=project.id, actor=actor, assignee="me"
        )
    assert [r["id"] for r in items] == [mine.id]


async def test_the_unassigned_filter_excludes_owned_findings(client) -> None:  # noqa: ANN001
    """The other half of the queue: what nobody has picked up."""
    from services.vulnerability_service import list_project_vulnerabilities

    finding, project, team, dev = await _seed_finding(client)
    factory = await _factory(client)
    async with factory() as session:
        actor = await _principal(dev, team.id)
        before, _t, _d = await list_project_vulnerabilities(
            session, project_id=project.id, actor=actor, assignee="unassigned"
        )
    assert finding.id in [r["id"] for r in before]

    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )
    async with factory() as session:
        actor = await _principal(dev, team.id)
        after, _t, _d = await list_project_vulnerabilities(
            session, project_id=project.id, actor=actor, assignee="unassigned"
        )
    assert finding.id not in [r["id"] for r in after]


async def test_the_inactive_filter_finds_work_that_cannot_move(client) -> None:  # noqa: ANN001
    """ER67. Assigned to a closed account, so it looks owned and is stuck.

    Three states in one run, because a filter that returned everything would
    pass a test that only looked for the one row it wants: the finding is
    unassigned, then assigned to an active person, then that person is
    deactivated, and the filter is asked at each step.
    """
    from sqlalchemy import update

    from services.vulnerability_service import list_project_vulnerabilities

    finding, project, team, dev = await _seed_finding(client)
    factory = await _factory(client)

    async def _inactive() -> list[uuid.UUID]:
        async with factory() as session:
            actor = await _principal(dev, team.id)
            rows, _t, _d = await list_project_vulnerabilities(
                session, project_id=project.id, actor=actor, assignee="inactive"
            )
            return [r["id"] for r in rows]

    assert finding.id not in await _inactive(), (
        "an unassigned finding matched the inactive filter; NULL is not False "
        "and a row nobody owns is not a row owned by somebody who cannot act"
    )

    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )
    assert finding.id not in await _inactive(), (
        "a finding owned by an active person matched the inactive filter"
    )

    async with factory() as session:
        await session.execute(
            update(User).where(User.id == dev.id).values(is_active=False)
        )
        await session.commit()

    assert finding.id in await _inactive(), (
        "the assignee's account is closed and the finding did not surface, so "
        "there is still no way to find work that cannot move"
    )


async def test_the_join_does_not_change_what_an_unfiltered_list_returns(
    client,  # noqa: ANN001
) -> None:
    """ER67 replaced a correlated subquery with an outer join.

    An inner join would have dropped every unassigned finding from every list
    in the product, which is most of them, and no assignee test would have
    noticed because they all assign first. This asks the unfiltered list for a
    finding nobody owns.
    """
    from services.vulnerability_service import list_project_vulnerabilities

    finding, project, team, dev = await _seed_finding(client)
    factory = await _factory(client)
    async with factory() as session:
        actor = await _principal(dev, team.id)
        rows, total, _dist = await list_project_vulnerabilities(
            session, project_id=project.id, actor=actor
        )

    ids = [r["id"] for r in rows]
    assert finding.id in ids, (
        "an unassigned finding vanished from the unfiltered list, so the join "
        "is inner rather than outer"
    )
    assert total == len(ids)
    row = next(r for r in rows if r["id"] == finding.id)
    assert row["assignee_is_active"] is None, (
        "unassigned has to read as None; False would say the owner cannot act"
    )


async def test_an_unknown_assignee_token_is_refused(client) -> None:  # noqa: ANN001
    """Rejected rather than ignored: a filter that silently does nothing shows
    a full list to somebody who asked for a narrowed one."""
    from services.vulnerability_service import (
        VulnerabilityError,
        list_project_vulnerabilities,
    )

    _finding, project, team, dev = await _seed_finding(client)
    factory = await _factory(client)
    async with factory() as session:
        actor = await _principal(dev, team.id)
        with pytest.raises(VulnerabilityError):
            await list_project_vulnerabilities(
                session,
                project_id=project.id,
                actor=actor,
                assignee=str(dev.id),  # a user id is not an accepted token
            )


async def test_the_filter_reads_the_column_not_the_active_flag(client) -> None:  # noqa: ANN001
    """A finding assigned to a DEACTIVATED user is still assigned.

    The distinction matters because the two look interchangeable and are not.
    `assignee_user_id` is a real column; `assignee_is_active` is a correlated
    subquery evaluated above the LIMIT, so filtering on it would move the
    evaluation below the LIMIT and run it once per table row. Filtering on
    ownership must not quietly become filtering on ability to act.
    """
    from sqlalchemy import update

    from models import User as UserModel
    from services.vulnerability_service import list_project_vulnerabilities

    finding, project, team, dev = await _seed_finding(client)
    await client.patch(
        _url(finding.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )
    factory = await _factory(client)
    async with factory() as session:
        await session.execute(
            update(UserModel).where(UserModel.id == dev.id).values(is_active=False)
        )
        await session.commit()

    async with factory() as session:
        actor = await _principal(dev, team.id)
        items, _t, _d = await list_project_vulnerabilities(
            session, project_id=project.id, actor=actor, assignee="me"
        )
    row = next(r for r in items if r["id"] == finding.id)
    assert row["assignee_user_id"] == dev.id
    # ...and the row still reports that the owner cannot act, which is what the
    # screen needs to show rather than hide by filtering.
    assert row["assignee_is_active"] is False


async def test_the_csv_export_resolves_me_to_the_exporting_user(client) -> None:  # noqa: ANN001
    """`me` is a reference to the request's user, not a value.

    The export forwards filters with ``**filters``, so the parameter certainly
    arrives. That says nothing about whether ``me`` resolves to the person
    doing the exporting: a path that passed a different actor, or none, would
    still forward the token and still be wrong. So this asserts the CONTENT of
    the file, with two people's findings in the same project to tell the
    outcomes apart.
    """
    mine, project, team, dev = await _seed_finding(client)

    # A second developer on the same team, with their own finding in the same
    # project. One assignee would make "only mine" and "everything" identical.
    factory = await _factory(client)
    async with factory() as session:
        from tests._helpers import make_membership

        other = await make_user(session)
        await make_membership(session, user=other, team=team, role="developer")

    theirs, _p2, _t2, _d2 = await _seed_finding(client)
    async with factory() as session:
        from sqlalchemy import update

        from models import VulnerabilityFinding as VF

        # Put the second finding in THIS project's latest scan so both are in
        # the same export, then give it to the other developer.
        await session.execute(
            update(VF).where(VF.id == theirs.id).values(scan_id=mine.scan_id)
        )
        await session.execute(
            update(VF).where(VF.id == theirs.id).values(assignee_user_id=other.id)
        )
        await session.commit()

    await client.patch(
        _url(mine.id), headers=_bearer(dev), json={"assignee_user_id": str(dev.id)}
    )

    async with factory() as session:
        from sqlalchemy import select

        from models import Vulnerability, VulnerabilityFinding

        my_cve = (
            await session.execute(
                select(Vulnerability.external_id)
                .join(
                    VulnerabilityFinding,
                    VulnerabilityFinding.vulnerability_id == Vulnerability.id,
                )
                .where(VulnerabilityFinding.id == mine.id)
            )
        ).scalar_one()
        their_cve = (
            await session.execute(
                select(Vulnerability.external_id)
                .join(
                    VulnerabilityFinding,
                    VulnerabilityFinding.vulnerability_id == Vulnerability.id,
                )
                .where(VulnerabilityFinding.id == theirs.id)
            )
        ).scalar_one()

    url = f"/v1/projects/{project.id}/vulnerabilities/export.csv"
    everything = await client.get(url, headers=_bearer(dev))
    assert everything.status_code == 200, everything.text
    # Both are in the unfiltered export, so the filtered one below is a real
    # narrowing rather than a file that never had the other row.
    assert my_cve in everything.text
    assert their_cve in everything.text

    only_mine = await client.get(f"{url}?assignee=me", headers=_bearer(dev))
    assert only_mine.status_code == 200, only_mine.text
    assert my_cve in only_mine.text
    assert their_cve not in only_mine.text, (
        "the export returned another user's finding for assignee=me, so `me` "
        "resolved to somebody other than the exporting user"
    )
