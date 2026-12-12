# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The company-wide DevSecOps dashboard and the ISO/IEC 18974 evidence API.

``GET /v1/dashboard/devsecops``, ``GET /v1/dashboard/evidence/iso-18974`` and
``GET /v1/projects/{project_id}/evidence/iso-18974``.

Who sees which project is crossed with the project's visibility, archive state,
team and group (hardening rule 1). The dashboards have no path parameter, so
their scoping is the access control. The runs come from recorded tool outputs
sent through the real upload and processing path (hardening rule 3).
"""

from __future__ import annotations

import asyncio
import functools
import gzip
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

import api.v1.security_checks as upload_module
import services.devsecops_dashboard_service as dashboard_service
from api.v1.dashboard import router as dashboard_router
from api.v1.project_evidence import router as evidence_router
from api.v1.security_check_projects import router as project_router
from core.ratelimit import limiter
from core.security import hash_password
from models import (
    Component,
    ComponentVersion,
    ScanComponent,
    ScanSchedule,
    SecurityCheckRun,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    unique_suffix,
)
from tests._security_check_ingest import ingest_async
from tests._security_check_upload import (
    build_app,
    issue_key,
    jwt_for,
    post_upload,
    seed_run,
    update_row,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

CHECKS = ("secret_detection", "sast", "sca", "container", "iac", "dast")
DASHBOARD = "/v1/dashboard/devsecops"
ORG_EVIDENCE = "/v1/dashboard/evidence/iso-18974"


def project_evidence_path(project_id: uuid.UUID) -> str:
    return f"/v1/projects/{project_id}/evidence/iso-18974"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    monkeypatch.setattr(upload_module, "enqueue_security_check_ingest", lambda *_a: True)
    return tmp_path / "security-checks"


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    app = build_app()
    app.state.limiter = limiter
    app.include_router(project_router)
    app.include_router(dashboard_router)
    app.include_router(evidence_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as instance:
        yield instance
    engine = getattr(app.state, "engine", None)
    if engine is not None:
        await engine.dispose()


@functools.cache
def _one_password_hash() -> str:
    return hash_password("Sup3rSecret!nobody-signs-in-here")


@dataclass
class World:
    org: Any
    team_a: Any
    team_b: Any
    projects: dict[str, Any]
    people: dict[str, User]


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch) -> World:
    """Team A sits under a parent group; team B is a sibling root group.

    ``a_org`` and ``b_org`` have organization visibility, which the API does
    not read yet: they must stay inside their team like the others.
    """
    monkeypatch.setattr("tests._helpers.hash_password", lambda _plain: _one_password_hash())
    async with db_factory() as session:
        org = await make_organization(session)
        parent = await make_team(session, organization=org, name=f"Parent {unique_suffix()}")
        team_a = await make_team(
            session, organization=org, parent=parent, name=f"Alpha {unique_suffix()}"
        )
        team_b = await make_team(session, organization=org, name=f"Beta {unique_suffix()}")
        projects = {
            "a_team": await make_project(session, team=team_a, name="a-team"),
            "a_org": await make_project(
                session, team=team_a, name="a-org", visibility="organization"
            ),
            "a_archived": await make_project(session, team=team_a, name="a-archived"),
            "b_org": await make_project(
                session, team=team_b, name="b-org", visibility="organization"
            ),
        }
        people: dict[str, User] = {}
        for name, memberships in (
            ("viewer", ((team_a, "viewer"),)),
            ("developer", ((team_a, "developer"),)),
            ("group_admin", ((team_a, "group_admin"),)),
            ("parent_admin", ((parent, "group_admin"),)),
            ("outsider", ((team_b, "viewer"),)),
            ("stranger", ()),
        ):
            user = await make_user(session, full_name=f"Person {name}")
            for where, role in memberships:
                await make_membership(session, user=user, team=where, role=role)
            people[name] = user
        people["super_admin"] = await make_user(session, is_superuser=True)
    await update_row(
        db_factory,
        type(projects["a_archived"]),
        projects["a_archived"].id,
        archived_at=datetime.now(tz=UTC),
    )
    return World(org=org, team_a=team_a, team_b=team_b, projects=projects, people=people)


def auth(user: User) -> dict[str, str]:
    return {"authorization": f"Bearer {jwt_for(user)}"}


async def get_json(client: AsyncClient, path: str, user: User, status: int = 200) -> dict[str, Any]:
    response = await client.get(path, headers=auth(user))
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    return body


def matrix_ids(body: dict[str, Any]) -> set[str]:
    return {p["project_id"] for team in body["teams"] for p in team["projects"]}


def cells_of(body: dict[str, Any], project_id: uuid.UUID) -> dict[str, str]:
    for team in body["teams"]:
        for project in team["projects"]:
            if project["project_id"] == str(project_id):
                return {cell["check_type"]: cell["state"] for cell in project["cells"]}
    raise AssertionError(f"{project_id} not in the matrix")


async def upload(
    client: AsyncClient,
    project_id: uuid.UUID,
    user: User,
    fixture: str,
    **fields: str,
) -> uuid.UUID:
    response = await post_upload(
        client,
        project_id,
        jwt_for(user),
        fields={
            "check_type": fx.ALL_FIXTURES[fixture],
            "ref": "main",
            "trigger": "push",
            **fields,
        },
        document=gzip.compress((fx.FIXTURES / fixture).read_bytes()),
    )
    assert response.status_code == 202, response.text
    run_id = uuid.UUID(response.json()["run_id"])
    await ingest_async(run_id)
    return run_id


async def declare_not_applicable(
    client: AsyncClient, project_id: uuid.UUID, user: User, check_type: str
) -> None:
    response = await client.put(
        f"/v1/projects/{project_id}/security-checks/{check_type}/settings",
        json={"not_applicable": True, "reason": "nothing of this kind in the repository"},
        headers=auth(user),
    )
    assert response.status_code == 200, response.text


# ---------------------------------------------------------------------------
# Who sees what
# ---------------------------------------------------------------------------

TEAM_A = {"a_team", "a_org"}
VISIBLE = {
    "viewer": TEAM_A,
    "developer": TEAM_A,
    "group_admin": TEAM_A,
    # Reaches team A through its parent group.
    "parent_admin": TEAM_A,
    "outsider": {"b_org"},
    "stranger": set(),
    "super_admin": {"a_team", "a_org", "b_org"},
}


async def test_each_caller_sees_only_the_projects_it_may_read(
    client, db_factory, world, monkeypatch
) -> None:
    # A super admin sees every project in the test database; lift the display
    # caps so the whole set is in the matrix and the failure list.
    monkeypatch.setattr(dashboard_service, "MAX_PROJECTS", 10**6)
    monkeypatch.setattr(dashboard_service, "MAX_TEAMS", 10**6)
    monkeypatch.setattr(dashboard_service, "RECENT_FAILURE_LIMIT", 10**6)
    # A failed run per project, each with its own ref and error text.
    marks: dict[str, str] = {}
    failures: dict[str, str] = {}
    for name in ("a_team", "a_archived", "b_org"):
        run_id = await seed_run(
            db_factory,
            project_id=world.projects[name].id,
            principal=uuid.uuid4(),
            run_key=None,
            status="failed",
        )
        marks[name] = f"mark-{name}-{unique_suffix()}"
        await update_row(
            db_factory,
            SecurityCheckRun,
            run_id,
            ref=f"ref-{marks[name]}",
            processing_error=f"error {marks[name]}",
        )
        failures[name] = str(run_id)
    got: dict[str, dict[str, Any]] = {}
    expected: dict[str, dict[str, Any]] = {}
    ours = {name: str(p.id) for name, p in world.projects.items()}
    for caller, visible in VISIBLE.items():
        user = world.people[caller]
        dashboard = await get_json(client, DASHBOARD, user)
        org_evidence = await get_json(client, ORG_EVIDENCE, user)
        seen = matrix_ids(dashboard)
        statuses = {}
        for name, project in world.projects.items():
            response = await client.get(project_evidence_path(project.id), headers=auth(user))
            statuses[name] = response.status_code
            if response.status_code >= 400:
                assert response.headers["content-type"].startswith("application/problem+json")
        listed = {f["run_id"] for f in dashboard["recent_failures"]}
        text = str(dashboard)
        got[caller] = {
            # A super admin sees every project of the database; only ours matter.
            "matrix": {name for name, pid in ours.items() if pid in seen},
            "failures": {name for name, rid in failures.items() if rid in listed},
            "marks": {name for name, mark in marks.items() if mark in text},
            "failure_count_is_the_list": dashboard["recent_failure_count"] == len(listed),
            "statuses": statuses,
            "counted_everything_shown": (
                dashboard["project_count"]
                == dashboard["totals"]["project_count"]
                == org_evidence["project_count"]
                == dashboard["evidence"]["project_count"]
                == len(seen)
            ),
        }
        expected[caller] = {
            "matrix": visible,
            "failures": visible & set(failures),
            "marks": visible & set(marks),
            "failure_count_is_the_list": True,
            # The archived project's own evidence stays readable to its team,
            # as its security check summary does.
            "statuses": {
                name: 200
                if name in visible or (name == "a_archived" and visible >= TEAM_A)
                else 404
                for name in world.projects
            },
            "counted_everything_shown": True,
        }
        if caller != "super_admin":
            assert dashboard["project_count"] == len(visible), caller
            assert dashboard["recent_failure_count"] == len(visible & set(failures)), caller
    assert got == expected


async def test_a_team_without_a_visible_project_is_not_named(client, world) -> None:
    body = await get_json(client, DASHBOARD, world.people["outsider"])

    assert [team["team_id"] for team in body["teams"]] == [str(world.team_b.id)]
    assert world.team_a.name not in str(body)


async def test_a_hidden_project_and_a_missing_one_look_the_same(client, world) -> None:
    user = world.people["outsider"]
    hidden = await client.get(
        project_evidence_path(world.projects["a_team"].id), headers=auth(user)
    )
    missing = await client.get(project_evidence_path(uuid.uuid4()), headers=auth(user))

    assert hidden.status_code == missing.status_code == 404
    strip = ("instance",)
    assert {k: v for k, v in hidden.json().items() if k not in strip} == {
        k: v for k, v in missing.json().items() if k not in strip
    }


@pytest.mark.parametrize("path", ["dashboard", "org", "project"])
async def test_a_key_or_no_token_is_refused(client, db_factory, world, path) -> None:
    project = world.projects["a_team"]
    _key_id, token = await issue_key(
        db_factory, issuer=world.people["group_admin"], project_id=project.id
    )
    url = {
        "dashboard": DASHBOARD,
        "org": ORG_EVIDENCE,
        "project": project_evidence_path(project.id),
    }[path]

    with_key = await client.get(url, headers={"authorization": f"Bearer {token}"})
    without = await client.get(url)

    assert with_key.status_code == without.status_code == 401
    assert with_key.headers["content-type"].startswith("application/problem+json")


@pytest.mark.parametrize("days", ["0", "31", "x"])
async def test_the_failure_window_is_bounded(client, world, days) -> None:
    response = await client.get(
        DASHBOARD, params={"days": days}, headers=auth(world.people["viewer"])
    )

    assert response.status_code == 422
    assert response.headers["content-type"].startswith("application/problem+json")


# ---------------------------------------------------------------------------
# The matrix, the distribution and the failures, from recorded tool outputs
# ---------------------------------------------------------------------------


async def test_dashboard_from_recorded_uploads(client, db_factory, world) -> None:
    admin = world.people["group_admin"]
    full, declared = world.projects["a_team"], world.projects["a_org"]
    for fixture in (
        "gitleaks-8.30.1_git_empty.sarif",
        fx.GRYPE_CVE,
        fx.SEMGREP,
        fx.TRIVY_IMAGE,
        fx.CHECKOV,
    ):
        await upload(client, full.id, admin, fixture)
    for fixture in ("gitleaks-8.30.1_git_empty.sarif", fx.GRYPE_CVE, fx.SEMGREP):
        await upload(client, declared.id, admin, fixture)
    await declare_not_applicable(client, declared.id, admin, "container")
    await declare_not_applicable(client, declared.id, admin, "iac")
    # CI reported the DAST job as failed: the tool found something.
    reported = await upload(client, declared.id, admin, fx.ZAP, reported_outcome="failed")

    body = await get_json(client, DASHBOARD, world.people["viewer"])

    assert cells_of(body, full.id) == {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "covered",
        "iac": "covered",
        "dast": "never",
    }
    assert cells_of(body, declared.id) == {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "not_applicable",
        "iac": "not_applicable",
        # A reported failure is a finding, not a failed run.
        "dast": "covered",
    }
    assert [
        (b["level"], b["includes_not_applicable"], b["project_count"])
        for b in body["maturity_distribution"]
    ] == [(1, False, 0), (2, False, 0), (3, False, 1), (3, True, 1)]
    assert body["totals"] == {
        "project_count": 2,
        "cell_count": 12,
        "not_applicable_cell_count": 2,
        "applicable_cell_count": 10,
        "applied_cell_count": 9,
        "state_counts": {
            "covered": 9,
            "stale": 0,
            "failed": 0,
            "never": 1,
            "not_applicable": 2,
        },
        "level_three_or_above_count": 2,
    }
    assert body["level_four_decided"] is False
    assert [(f["run_id"], f["reason"], f["check_type"]) for f in body["recent_failures"]] == [
        (str(reported), "reported_failed", "dast")
    ]
    assert body["recent_failure_count"] == 1
    assert body["recent_failures"][0]["project_name"] == "a-org"
    assert body["truncated"] is False


async def test_a_failed_run_turns_the_cell_and_is_listed(client, db_factory, world) -> None:
    project = world.projects["a_team"]
    succeeded = await upload(client, project.id, world.people["group_admin"], fx.SEMGREP)
    failed = await seed_run(
        db_factory, project_id=project.id, principal=uuid.uuid4(), run_key=None, status="failed"
    )
    tool_failed = await seed_run(
        db_factory, project_id=project.id, principal=uuid.uuid4(), run_key=None, status="completed"
    )
    later = datetime.now(tz=UTC) + timedelta(seconds=5)
    await update_row(db_factory, SecurityCheckRun, failed, received_at=later)
    await update_row(
        db_factory,
        SecurityCheckRun,
        tool_failed,
        check_type="iac",
        tool_execution_failed=True,
        baseline_ineligible_reasons=["tool_execution_failed"],
    )

    body = await get_json(client, DASHBOARD, world.people["viewer"])

    cells = cells_of(body, project.id)
    assert (cells["sast"], cells["iac"]) == ("failed", "failed")
    assert [(f["run_id"], f["reason"]) for f in body["recent_failures"]] == [
        (str(failed), "processing_failed"),
        (str(tool_failed), "tool_execution_failed"),
    ]
    assert str(succeeded) not in str(body["recent_failures"])


async def test_old_failures_fall_out_of_the_window_and_the_list_is_capped(
    client, db_factory, world, monkeypatch
) -> None:
    project = world.projects["a_team"]
    now = datetime.now(tz=UTC)
    ids = []
    for days_ago in (1, 2, 10):
        run_id = await seed_run(
            db_factory, project_id=project.id, principal=uuid.uuid4(), run_key=None, status="failed"
        )
        await update_row(
            db_factory, SecurityCheckRun, run_id, received_at=now - timedelta(days=days_ago)
        )
        ids.append(str(run_id))
    monkeypatch.setattr(dashboard_service, "RECENT_FAILURE_LIMIT", 1)

    week = await get_json(client, DASHBOARD, world.people["viewer"])
    month = await get_json(client, f"{DASHBOARD}?days=30", world.people["viewer"])

    assert (week["recent_failure_count"], week["failure_window_days"]) == (2, 7)
    assert [f["run_id"] for f in week["recent_failures"]] == [ids[0]]
    assert month["recent_failure_count"] == 3


async def test_the_matrix_and_the_project_summary_agree(client, db_factory, world) -> None:
    """Both go through the same coverage function, the dashboard for many
    projects at once. A batch that mixed up projects would show here."""
    admin = world.people["group_admin"]
    first, second = world.projects["a_team"], world.projects["a_org"]
    await upload(client, first.id, admin, fx.GRYPE_CVE)
    await upload(client, second.id, admin, "gitleaks-8.30.1_git_empty.sarif")
    await declare_not_applicable(client, second.id, admin, "dast")
    async with db_factory() as session:
        await make_scan(session, project=first, kind="container", status="failed")

    body = await get_json(client, DASHBOARD, world.people["viewer"])

    for project in (first, second):
        summary = await get_json(
            client, f"/v1/projects/{project.id}/security-checks", world.people["viewer"]
        )
        assert cells_of(body, project.id) == {g["check_type"]: g["state"] for g in summary["gates"]}
        row = next(
            p for t in body["teams"] for p in t["projects"] if p["project_id"] == str(project.id)
        )
        assert row["maturity"] == summary["maturity"]
    assert cells_of(body, first.id)["sca"] == "covered"
    assert cells_of(body, first.id)["container"] == "failed"
    assert cells_of(body, second.id)["secret_detection"] == "covered"
    assert cells_of(body, second.id)["dast"] == "not_applicable"
    assert cells_of(body, second.id)["sca"] == "never"


async def test_a_cut_matrix_says_so_and_the_totals_do_not_shrink(
    client, world, monkeypatch
) -> None:
    viewer = world.people["super_admin"]
    whole = await get_json(client, DASHBOARD, viewer)
    monkeypatch.setattr(dashboard_service, "MAX_PROJECTS", 1)

    cut = await get_json(client, DASHBOARD, viewer)

    assert cut["truncated"] is True
    assert (cut["shown_project_count"], cut["shown_team_count"]) == (1, 1)
    assert len(matrix_ids(cut)) == 1
    assert cut["teams"][0]["project_count"] >= 1
    assert cut["project_count"] == whole["project_count"] >= 3
    assert cut["team_count"] == whole["team_count"]
    assert cut["totals"] == whole["totals"]
    assert cut["evidence"]["project_count"] == whole["evidence"]["project_count"]


async def test_a_team_cap_is_reported_even_when_every_row_is_whole(
    client, world, monkeypatch
) -> None:
    monkeypatch.setattr(dashboard_service, "MAX_TEAMS", 1)

    body = await get_json(client, DASHBOARD, world.people["super_admin"])

    assert body["shown_team_count"] == 1 < body["team_count"]
    assert body["teams"][0]["project_count"] == len(body["teams"][0]["projects"])
    assert body["truncated"] is True


async def test_nothing_visible_is_an_empty_dashboard(client, world) -> None:
    body = await get_json(client, DASHBOARD, world.people["stranger"])

    assert body["teams"] == [] and body["recent_failures"] == []
    assert body["totals"]["cell_count"] == 0
    assert {b["project_count"] for b in body["maturity_distribution"]} == {0}
    assert body["truncated"] is False
    assert body["evidence"]["project_count"] == 0
    assert {i["state"] for i in body["evidence"]["items"]} == {"none", "out_of_scope"}


# ---------------------------------------------------------------------------
# ISO/IEC 18974 evidence
# ---------------------------------------------------------------------------


async def _analyzed_finding(session: Any, scan_id: uuid.UUID) -> None:
    suffix = unique_suffix()
    purl = f"pkg:npm/evidence-{suffix}"
    component = Component(purl=purl, package_type="npm", name=f"evidence-{suffix}")
    session.add(component)
    await session.flush()
    version = ComponentVersion(
        component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0"
    )
    session.add(version)
    await session.flush()
    session.add(
        ScanComponent(scan_id=scan_id, component_version_id=version.id, direct=True, raw_data={})
    )
    vulnerability = Vulnerability(
        external_id=f"CVE-2026-{suffix}", source="NVD", severity="high", summary="evidence"
    )
    session.add(vulnerability)
    await session.flush()
    session.add(
        VulnerabilityFinding(
            scan_id=scan_id,
            component_version_id=version.id,
            vulnerability_id=vulnerability.id,
            analyzed_at=datetime.now(tz=UTC),
        )
    )
    await session.commit()


def states(body: dict[str, Any]) -> dict[str, str]:
    return {item["id"]: item["state"] for item in body["items"]}


OUT_OF_SCOPE = {"4.1.1": "out_of_scope", "4.1.2": "out_of_scope", "4.1.3": "out_of_scope"} | {
    "4.2.1": "out_of_scope",
    "4.2.2": "out_of_scope",
}


async def test_a_project_with_no_records(client, world) -> None:
    body = await get_json(
        client, project_evidence_path(world.projects["a_team"].id), world.people["viewer"]
    )

    assert states(body) == OUT_OF_SCOPE | {
        "4.1.4.2": "none",
        "4.1.5.1": "none",
        "4.3.1.1": "none",
        "4.3.1.2": "none",
        "4.3.2.1": "none",
        "4.3.2.2": "none",
    }
    assert body["notice"]["code"] == "not_a_certification"
    assert "not a certification" in body["notice"]["en"]
    assert "인증" in body["notice"]["ko"]
    assert body["standard"] == "ISO/IEC 18974"
    assert [(c["check_type"], c["category"], c["state"]) for c in body["other_checks"]] == [
        ("secret_detection", "no_linked_item", "never"),
        ("sast", "beyond_standard", "never"),
        ("iac", "beyond_standard", "never"),
        ("dast", "beyond_standard", "never"),
    ]


async def test_project_evidence_from_its_records(client, db_factory, world) -> None:
    project = world.projects["a_team"]
    admin = world.people["group_admin"]
    await upload(client, project.id, admin, fx.GRYPE_CVE)
    await upload(client, project.id, admin, "gitleaks-8.30.1_git_empty.sarif")
    async with db_factory() as session:
        first = await make_scan(
            session, project=project, status="succeeded", scan_metadata={"release": "1.0"}
        )
        # The same label again, padded: still one release.
        await make_scan(
            session, project=project, status="succeeded", scan_metadata={"release": " 1.0 "}
        )
        await make_scan(
            session, project=project, status="succeeded", scan_metadata={"release": "2.0"}
        )
        session.add(
            ScanSchedule(
                organization_id=world.org.id,
                project_id=project.id,
                is_active=True,
                cadence="daily",
                hour=2,
                timezone="UTC",
            )
        )
        await session.commit()
        await _analyzed_finding(session, first.id)
    await update_row(db_factory, type(first), first.id, last_rematched_at=datetime.now(tz=UTC))

    body = await get_json(client, project_evidence_path(project.id), world.people["viewer"])

    assert states(body) == OUT_OF_SCOPE | {
        "4.1.4.2": "none",
        "4.1.5.1": "partial",
        "4.3.1.1": "recorded",
        "4.3.1.2": "recorded",
        "4.3.2.1": "recorded",
        "4.3.2.2": "recorded",
    }
    records = body["records"]
    assert (records["sca_state"], records["container_state"]) == ("covered", "never")
    assert records["schedule_active"] is True
    assert records["release_snapshot_count"] == 2
    assert records["last_rematched_at"] is not None
    assert records["last_analyzed_at"] is not None
    other = {c["check_type"]: c["state"] for c in body["other_checks"]}
    assert other["secret_detection"] == "covered"
    links = {
        (link["kind"], link["check_type"])
        for item in body["items"]
        if item["id"] == "4.3.2.1"
        for link in item["links"]
    }
    assert links == {
        ("security_check_runs", "sca"),
        ("security_check_runs", "container"),
        ("vulnerabilities", None),
    }


async def test_a_scan_without_a_release_is_partial_evidence(client, db_factory, world) -> None:
    project = world.projects["a_team"]
    async with db_factory() as session:
        await make_scan(session, project=project, status="succeeded")
        # A blank or non-string label is no release, and a failed scan keeps no SBOM.
        await make_scan(
            session, project=project, status="succeeded", scan_metadata={"release": " "}
        )
        await make_scan(session, project=project, status="succeeded", scan_metadata={"release": 4})
        await make_scan(session, project=project, status="failed", scan_metadata={"release": "3.0"})

    body = await get_json(client, project_evidence_path(project.id), world.people["viewer"])

    assert body["records"]["release_snapshot_count"] == 0
    assert body["records"]["latest_scan_at"] is not None
    assert {k: states(body)[k] for k in ("4.3.1.1", "4.3.1.2", "4.3.2.2")} == {
        "4.3.1.1": "none",
        "4.3.1.2": "partial",
        "4.3.2.2": "partial",
    }


async def test_a_superseded_scan_alone_is_no_evidence(client, db_factory, world) -> None:
    """A superseded scan is reclaimed after a grace period, so it gives no SBOM
    to point at."""
    project = world.projects["a_team"]
    async with db_factory() as session:
        await make_scan(
            session, project=project, status="succeeded", superseded_at=datetime.now(tz=UTC)
        )

    body = await get_json(client, project_evidence_path(project.id), world.people["viewer"])

    assert body["records"]["latest_scan_at"] is None
    assert (states(body)["4.3.1.2"], states(body)["4.3.2.2"]) == ("none", "none")


async def test_organization_evidence_counts_projects(client, db_factory, world) -> None:
    labelled = world.projects["a_team"]
    async with db_factory() as session:
        await make_scan(
            session, project=labelled, status="succeeded", scan_metadata={"release": "1.0"}
        )
        await make_scan(session, project=world.projects["a_org"], status="succeeded")

    body = await get_json(client, ORG_EVIDENCE, world.people["viewer"])

    items = {item["id"]: item for item in body["items"]}
    release = items["4.3.1.2"]
    assert (
        release["state"],
        release["recorded_project_count"],
        release["partial_project_count"],
        release["target_project_count"],
    ) == ("partial", 1, 1, 2)
    assert items["4.1.1"]["target_project_count"] is None
    assert items["4.1.1"]["organization_documents"][0]["agent"] == "03-policy-generator"
    assert body["state_totals"] == {"recorded": 0, "partial": 3, "none": 3, "out_of_scope": 5}
    assert body["notice"]["code"] == "not_a_certification"
    assert body["project_count"] == 2
    dashboard = await get_json(client, DASHBOARD, world.people["viewer"])
    assert dashboard["evidence"]["items"] == body["items"]


async def test_every_project_recorded_is_recorded(client, db_factory, world) -> None:
    async with db_factory() as session:
        for name in ("a_team", "a_org"):
            await make_scan(
                session,
                project=world.projects[name],
                status="succeeded",
                scan_metadata={"release": "1.0"},
            )

    body = await get_json(client, ORG_EVIDENCE, world.people["viewer"])

    release = next(item for item in body["items"] if item["id"] == "4.3.1.2")
    assert (release["state"], release["recorded_project_count"]) == ("recorded", 2)


async def test_a_very_long_project_list_gives_the_same_answer(
    client, db_factory, world, monkeypatch
) -> None:
    """Past ``_ID_INLINE_LIMIT`` ids every query takes one array parameter
    instead of an IN list. Forcing that path must not change a number."""
    project = world.projects["a_team"]
    admin = world.people["group_admin"]
    await upload(client, project.id, admin, fx.GRYPE_CVE, reported_outcome="failed")
    async with db_factory() as session:
        scan = await make_scan(
            session, project=project, status="succeeded", scan_metadata={"release": "1.0"}
        )
        await make_scan(session, project=project, kind="container", status="failed")
        await _analyzed_finding(session, scan.id)
    await declare_not_applicable(client, world.projects["a_org"].id, admin, "iac")

    def without_clock(body: dict[str, Any]) -> dict[str, Any]:
        body.pop("generated_at")
        body["evidence"].pop("generated_at")
        return body

    viewer = world.people["viewer"]
    inline = without_clock(await get_json(client, DASHBOARD, viewer))
    monkeypatch.setattr("services.dashboard_service._ID_INLINE_LIMIT", 0)
    array = without_clock(await get_json(client, DASHBOARD, viewer))

    assert array == inline
    assert inline["recent_failure_count"] == 1
    assert cells_of(inline, project.id)["container"] == "failed"
    assert inline["totals"]["not_applicable_cell_count"] == 1
    assert {i["id"]: i["state"] for i in inline["evidence"]["items"]}["4.3.2.2"] == "partial"


# ---------------------------------------------------------------------------
# Bounded reads
# ---------------------------------------------------------------------------


async def _run_at(
    factory: Any,
    project_id: uuid.UUID,
    check_type: str,
    *,
    days_ago: float,
    ok: bool,
) -> uuid.UUID:
    run_id = await seed_run(
        factory,
        project_id=project_id,
        principal=uuid.uuid4(),
        run_key=None,
        status="completed" if ok else "failed",
    )
    await update_row(
        factory,
        SecurityCheckRun,
        run_id,
        check_type=check_type,
        received_at=datetime.now(tz=UTC) - timedelta(days=days_ago),
    )
    return run_id


async def test_runs_older_than_the_bound_still_decide_a_quiet_check(
    client, db_factory, world
) -> None:
    """Grouped reads cover the last ``max(applied window, maturity age)``
    days (365 by default). A check with nothing newer is read from the older
    rows: an old success is ``stale`` and does not count toward maturity, an
    old failure is ``failed``, and only no row at all is ``never``."""
    project = world.projects["a_team"]
    old = 380
    await _run_at(db_factory, project.id, "secret_detection", days_ago=old, ok=True)
    await _run_at(db_factory, project.id, "iac", days_ago=old, ok=False)
    # Something newer decides: an old failure under a recent success is history.
    await _run_at(db_factory, project.id, "sca", days_ago=old, ok=False)
    await _run_at(db_factory, project.id, "sca", days_ago=1, ok=True)
    # And an old success under a recent failure leaves the check failed.
    await _run_at(db_factory, project.id, "dast", days_ago=old, ok=True)
    await _run_at(db_factory, project.id, "dast", days_ago=2, ok=False)
    # An old failure under a recent success, beyond the bound: not read at
    # all, so the reported failure time is empty. This is what keeps the
    # grouped read bounded.
    await _run_at(db_factory, project.id, "sast", days_ago=old, ok=False)
    await _run_at(db_factory, project.id, "sast", days_ago=3, ok=True)
    # The same two cases for a failed self scan: under a recent success it is
    # not read, and alone on another project it still makes the check failed.
    long_ago = datetime.now(tz=UTC) - timedelta(days=old)
    quiet = world.projects["a_org"]
    async with db_factory() as session:
        await make_scan(
            session, project=project, kind="container", status="failed", created_at=long_ago
        )
        await make_scan(
            session, project=quiet, kind="container", status="failed", created_at=long_ago
        )
    await _run_at(db_factory, project.id, "container", days_ago=3, ok=True)

    summary = await get_json(
        client, f"/v1/projects/{project.id}/security-checks", world.people["viewer"]
    )
    dashboard = await get_json(client, DASHBOARD, world.people["viewer"])

    gates = {g["check_type"]: g for g in summary["gates"]}
    assert {c: g["state"] for c, g in gates.items()} == {
        "secret_detection": "stale",
        "sast": "covered",
        "sca": "covered",
        "container": "covered",
        "iac": "failed",
        "dast": "failed",
    }
    assert gates["container"]["last_failure_at"] is None
    assert cells_of(dashboard, quiet.id)["container"] == "failed"
    assert cells_of(dashboard, project.id) == {c: g["state"] for c, g in gates.items()}
    # The stale secret detection is beyond the maturity age, so level 1.
    assert summary["maturity"]["level"] == 1
    assert summary["maturity"]["missing_for_next_level"] == ["secret_detection"]
    secret_success = datetime.fromisoformat(gates["secret_detection"]["last_success_at"])
    assert datetime.now(tz=UTC) - secret_success > timedelta(days=old - 1)
    assert gates["sast"]["last_failure_at"] is None
    assert gates["iac"]["last_failure_at"] is not None


async def test_the_bound_follows_the_longer_setting(client, db_factory, world, monkeypatch) -> None:
    """With the applied window above the maturity age, the window sets the
    bound: a success inside it stays ``covered``, and a failure inside it is
    read even under a newer success."""
    monkeypatch.setenv("DEVSECOPS_APPLIED_WINDOW_DAYS", "400")
    project = world.projects["a_team"]
    await _run_at(db_factory, project.id, "sast", days_ago=380, ok=True)
    await _run_at(db_factory, project.id, "iac", days_ago=380, ok=False)
    await _run_at(db_factory, project.id, "iac", days_ago=3, ok=True)

    body = await get_json(client, DASHBOARD, world.people["viewer"])
    summary = await get_json(
        client, f"/v1/projects/{project.id}/security-checks", world.people["viewer"]
    )

    assert cells_of(body, project.id)["sast"] == "covered"
    iac = next(g for g in summary["gates"] if g["check_type"] == "iac")
    assert iac["state"] == "covered"
    assert iac["last_failure_at"] is not None


async def test_one_dashboard_request_computes_coverage_and_evidence_once(
    client, world, monkeypatch
) -> None:
    calls: dict[str, int] = {"coverage": 0, "facts": 0, "evidence": 0}

    def counting(name: str, real: Any) -> Any:
        if asyncio.iscoroutinefunction(real):

            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                calls[name] += 1
                return await real(*args, **kwargs)

            return wrapper

        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            calls[name] += 1
            return real(*args, **kwargs)

        return sync_wrapper

    for name, attribute in (
        ("coverage", "coverage_for_projects"),
        ("facts", "load_facts"),
        ("evidence", "build_organization_evidence"),
    ):
        monkeypatch.setattr(
            dashboard_service, attribute, counting(name, getattr(dashboard_service, attribute))
        )

    await get_json(client, DASHBOARD, world.people["viewer"])

    assert calls == {"coverage": 1, "facts": 1, "evidence": 1}


async def test_a_project_archived_after_the_scope_read_is_left_out(
    client, db_factory, world, monkeypatch
) -> None:
    """The scope helper and the project read are two statements. A project
    archived or removed between them must not be counted by either route."""
    import services.iso18974_evidence_service as evidence_service
    from services.dashboard_service import _accessible_project_ids as real

    async def stale_scope(session: Any, *, actor: Any, include_archived: bool = False) -> Any:
        ids = await real(session, actor=actor, include_archived=True)
        return [*ids, uuid.uuid4()]

    monkeypatch.setattr(dashboard_service, "_accessible_project_ids", stale_scope)
    monkeypatch.setattr(evidence_service, "_accessible_project_ids", stale_scope)

    dashboard = await get_json(client, DASHBOARD, world.people["viewer"])
    org = await get_json(client, ORG_EVIDENCE, world.people["viewer"])

    assert matrix_ids(dashboard) == {str(world.projects[n].id) for n in TEAM_A}
    assert dashboard["project_count"] == org["project_count"] == 2


async def test_project_evidence_is_rate_limited_like_the_dashboard(
    client, world, monkeypatch
) -> None:
    monkeypatch.setenv("API_READ_RATE_LIMIT", "2/minute")
    user = world.people["viewer"]
    path = project_evidence_path(world.projects["a_team"].id)

    codes = [(await client.get(path, headers=auth(user))).status_code for _ in range(3)]
    third = await client.get(path, headers=auth(world.people["developer"]))

    assert codes[:2] == [200, 200]
    assert codes[2] == 429
    # The bucket is the caller's, not the route's.
    assert third.status_code == 200
