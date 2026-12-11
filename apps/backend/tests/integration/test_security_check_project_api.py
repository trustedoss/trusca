# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The project-side security check API.

Who may call each route, crossed with the project's state (hardening rule 1),
then what each route returns and writes. Writes are read back from a session
that saw none of them.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import gzip
import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import api.v1.security_checks as upload_module
import services.security_check_baseline_service as baseline_service
from api.v1.api_keys import router as api_keys_router
from api.v1.security_check_projects import router as project_router
from core.security import hash_password
from models import (
    APIKey,
    AuditLog,
    Project,
    ProjectSecurityCheckBaselineKey,
    ProjectSecurityCheckSetting,
    SecurityCheckRun,
    User,
)
from models.security_check_vocab import BASELINE_INELIGIBLE_API_REASONS
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
)
from tests._security_check_ingest import ingest_async
from tests._security_check_upload import (
    PROBLEMS,
    build_app,
    issue_key,
    jwt_for,
    post_upload,
    seed_run,
    update_row,
)
from tests._security_check_upload import (
    designate as seed_designation,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

DATA = (fx.FIXTURES / fx.SEMGREP).read_bytes()
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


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
    app.include_router(project_router)
    app.include_router(api_keys_router)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as instance:
        yield instance
    engine = getattr(app.state, "engine", None)
    if engine is not None:
        await engine.dispose()


@dataclass
class World:
    org: Any
    team: Any
    other_team: Any
    project: Any
    people: dict[str, User]
    key_id: uuid.UUID
    token: str


@functools.cache
def _one_password_hash() -> str:
    return hash_password("Sup3rSecret!nobody-signs-in-here")


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch) -> World:
    monkeypatch.setattr("tests._helpers.hash_password", lambda _plain: _one_password_hash())
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        other = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        people = {}
        for name, roles in (
            ("viewer", ((team, "viewer"),)),
            ("developer", ((team, "developer"),)),
            ("group_admin", ((team, "group_admin"),)),
            ("outsider", ((other, "group_admin"),)),
            # These pass the route's floor role because of the other team, so
            # only the per-project check can refuse them.
            ("viewer_admin_elsewhere", ((team, "viewer"), (other, "group_admin"))),
            ("developer_admin_elsewhere", ((team, "developer"), (other, "group_admin"))),
        ):
            user = await make_user(session, full_name=f"Person {name}")
            for where, role in roles:
                await make_membership(session, user=user, team=where, role=role)
            people[name] = user
        people["super_admin"] = await make_user(session, is_superuser=True)
    key_id, token = await issue_key(
        db_factory, issuer=people["group_admin"], project_id=project.id
    )
    return World(
        org=org,
        team=team,
        other_team=other,
        project=project,
        people=people,
        key_id=key_id,
        token=token,
    )


def base(project_id: uuid.UUID) -> str:
    return f"/v1/projects/{project_id}/security-checks"


def auth(user: User) -> dict[str, str]:
    return {"authorization": f"Bearer {jwt_for(user)}"}


async def upload(
    client: AsyncClient,
    world: World,
    token: str | None = None,
    document: bytes = DATA,
    **fields: str,
) -> uuid.UUID:
    response = await post_upload(
        client,
        world.project.id,
        token or world.token,
        fields={"check_type": "sast", "ref": "main", "trigger": "push", **fields},
        document=gzip.compress(document),
    )
    assert response.status_code == 202, response.text
    run_id = uuid.UUID(response.json()["run_id"])
    await ingest_async(run_id)
    return run_id


def designation_body(api_key_id: uuid.UUID, **overrides: Any) -> dict[str, Any]:
    return {
        "api_key_id": str(api_key_id),
        "declared_default_branch": True,
        "declared_full_scope": True,
        "declared_unfiltered": True,
        **overrides,
    }


async def designate(
    client: AsyncClient,
    world: World,
    api_key_id: uuid.UUID | None = None,
    *,
    who: str = "group_admin",
    check_type: str = "sast",
    **overrides: Any,
) -> Response:
    return await client.post(
        f"{base(world.project.id)}/{check_type}/baseline-keys",
        json=designation_body(api_key_id or world.key_id, **overrides),
        headers=auth(world.people[who]),
    )


async def revoke(
    client: AsyncClient,
    world: World,
    designation_id: str,
    *,
    who: str = "group_admin",
    reason: str | None = "rotated out",
) -> Response:
    return await client.post(
        f"{base(world.project.id)}/sast/baseline-keys/{designation_id}/revoke",
        json={} if reason is None else {"reason": reason},
        headers=auth(world.people[who]),
    )


async def designations(factory: Any, project_id: uuid.UUID) -> list[Any]:
    async with factory() as session:
        rows = await session.execute(
            select(ProjectSecurityCheckBaselineKey)
            .where(ProjectSecurityCheckBaselineKey.project_id == project_id)
            .order_by(ProjectSecurityCheckBaselineKey.designated_at)
        )
        return list(rows.scalars())


async def archive(factory: Any, project_id: uuid.UUID) -> None:
    await update_row(factory, Project, project_id, archived_at=datetime.now(tz=UTC))


# ---------------------------------------------------------------------------
# Permission x state
# ---------------------------------------------------------------------------

ROUTES = (
    "summary",
    "runs",
    "rules",
    "document",
    "upload-keys",
    "list-keys",
    "designate",
    "revoke",
    "settings",
)
_VIEW = {"summary", "runs", "rules"}
_EVIDENCE = _VIEW | {"document", "upload-keys", "list-keys"}
ALLOWED = {
    "viewer": _VIEW,
    "viewer_admin_elsewhere": _VIEW,
    "developer": _EVIDENCE,
    "developer_admin_elsewhere": _EVIDENCE,
    "group_admin": set(ROUTES),
    "super_admin": set(ROUTES),
}


async def call(
    client: AsyncClient,
    route: str,
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    designation_id: str,
    key_id: uuid.UUID,
    headers: dict[str, str],
) -> Response:
    root = base(project_id)
    if route == "settings":
        return await client.put(
            f"{root}/iac/settings",
            json={"not_applicable": True, "reason": "no infrastructure code"},
            headers=headers,
        )
    if route == "designate":
        return await client.post(
            f"{root}/iac/baseline-keys", json=designation_body(key_id), headers=headers
        )
    if route == "revoke":
        return await client.post(
            f"{root}/sast/baseline-keys/{designation_id}/revoke",
            json={"reason": "x"},
            headers=headers,
        )
    path = {
        "summary": root,
        "runs": f"{root}/runs",
        "rules": f"{root}/runs/{run_id}/rules",
        "document": f"{root}/runs/{run_id}/document",
        "upload-keys": f"{root}/upload-keys",
        "list-keys": f"{root}/sast/baseline-keys",
    }[route]
    return await client.get(path, headers=headers)


@pytest.mark.parametrize("state", ["active", "archived"])
@pytest.mark.parametrize("caller", [*ALLOWED, "outsider", "api-key"])
async def test_permission_comes_before_state_on_every_route(
    client, db_factory, world, caller, state
) -> None:
    run_id = await upload(client, world)
    first = await designate(client, world)
    assert first.status_code == 201, first.text
    designation_id = first.json()["id"]
    if state == "archived":
        await archive(db_factory, world.project.id)
    headers = (
        {"authorization": f"Bearer {world.token}"}
        if caller == "api-key"
        else auth(world.people[caller])
    )

    got = {}
    for route in ROUTES:
        response = await call(
            client, route, world.project.id, run_id, designation_id, world.key_id, headers
        )
        got[route] = response.status_code
        if response.status_code >= 400:
            assert response.headers["content-type"].startswith("application/problem+json")

    expected = {}
    for route in ROUTES:
        if caller == "api-key":
            expected[route] = 401
        elif caller == "outsider":
            expected[route] = 404
        elif route not in ALLOWED[caller]:
            expected[route] = 403
        elif route in ("designate", "settings"):
            ok = 201 if route == "designate" else 200
            expected[route] = 409 if state == "archived" else ok
        elif route == "revoke":
            expected[route] = 204
        else:
            expected[route] = 200
    assert got == expected
    # A refused write wrote nothing.
    if "designate" not in ALLOWED.get(caller, set()):
        rows = await designations(db_factory, world.project.id)
        assert [(r.check_type, r.revoked_at) for r in rows] == [("sast", None)]


@pytest.mark.parametrize("route", ROUTES)
async def test_a_hidden_project_and_a_missing_one_look_the_same(client, world, route) -> None:
    headers = auth(world.people["outsider"])
    args = (uuid.uuid4(), str(uuid.uuid4()), world.key_id, headers)

    hidden = await call(client, route, world.project.id, *args)
    missing = await call(client, route, uuid.uuid4(), *args)

    assert hidden.status_code == missing.status_code == 404
    strip = ("instance",)
    assert {k: v for k, v in hidden.json().items() if k not in strip} == {
        k: v for k, v in missing.json().items() if k not in strip
    }


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


async def summary(client: AsyncClient, world: World) -> dict[str, Any]:
    response = await client.get(base(world.project.id), headers=auth(world.people["viewer"]))
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


async def test_summary_of_a_project_with_nothing(client, world) -> None:
    body = await summary(client, world)

    assert [g["check_type"] for g in body["gates"]] == [
        "secret_detection",
        "sast",
        "sca",
        "container",
        "iac",
        "dast",
    ]
    assert {g["state"] for g in body["gates"]} == {"never"}
    assert {g["counts_basis"] for g in body["gates"]} == {"none"}
    assert body["maturity"]["level"] == 1
    assert body["maturity"]["missing_for_next_level"] == ["secret_detection", "sca"]
    assert set(body["gates"][0]["runs_30d_by_trigger"].values()) == {0}


async def test_summary_after_an_upload(client, world) -> None:
    run_id = await upload(client, world)

    body = await summary(client, world)

    sast = next(g for g in body["gates"] if g["check_type"] == "sast")
    assert sast["state"] == "covered"
    assert sast["last_success_source"] == "sarif_upload"
    assert sast["last_run"]["run_id"] == str(run_id)
    assert sast["tool_name"] == sast["last_run"]["tool_name"] is not None
    assert sast["counts_basis"] == "last_run"
    assert sast["counts"] == sast["last_run"]["counts"]
    assert sum(sast["counts"].values()) > 0
    assert sast["runs_30d_by_trigger"]["push"] == 1
    assert sast["baseline_key_count"] == 0


async def test_summary_sums_the_newest_baseline_run_of_each_unit(
    client, db_factory, world
) -> None:
    now = datetime.now(tz=UTC)

    async def run(family: str, target: str, high: int, hours: int, eligible: bool = True) -> None:
        run_id = await seed_run(
            db_factory,
            project_id=world.project.id,
            principal=uuid.uuid4(),
            run_key=None,
            status="completed",
        )
        await update_row(
            db_factory,
            SecurityCheckRun,
            run_id,
            tool_family=family,
            scan_target=target,
            high_count=high,
            result_count=high,
            received_at=now - timedelta(hours=hours),
            baseline_eligible=eligible,
            baseline_ineligible_reasons=[] if eligible else [BASELINE_INELIGIBLE_API_REASONS[0]],
        )

    await run("a", "", 50, hours=5)
    await run("a", "", 2, hours=4)  # replaces the 50 of the same unit
    await run("a", "web", 3, hours=6)
    await run("b", "", 7, hours=7)
    await run("b", "", 100, hours=1, eligible=False)  # newest, not evidence

    sast = next(g for g in (await summary(client, world))["gates"] if g["check_type"] == "sast")

    assert sast["counts_basis"] == "baseline_runs"
    assert sast["baseline_unit_count"] == 3
    assert sast["counts"]["high"] == 2 + 3 + 7


async def test_summary_counts_every_unit_and_lists_a_capped_number(
    client, db_factory, world, monkeypatch
) -> None:
    monkeypatch.setattr("services.security_check_read_service.BASELINE_UNIT_LIMIT", 2)
    monkeypatch.setenv("SECURITY_CHECK_TARGETS_WARN", "3")
    for index, target in enumerate(("d", "a", "c", "b")):
        run_id = await seed_run(
            db_factory,
            project_id=world.project.id,
            principal=uuid.uuid4(),
            run_key=None,
            status="completed",
        )
        await update_row(
            db_factory,
            SecurityCheckRun,
            run_id,
            scan_target=target,
            high_count=index + 1,
            result_count=index + 1,
            baseline_eligible=True,
            baseline_ineligible_reasons=[],
        )

    gates = {g["check_type"]: g for g in (await summary(client, world))["gates"]}

    sast = gates["sast"]
    assert sast["baseline_unit_count"] == 4
    assert sast["counts"]["high"] == 1 + 2 + 3 + 4
    assert [u["scan_target"] for u in sast["baseline_units"]] == ["a", "b"]
    assert sast["baseline_unit_warnings"] == ["too_many_targets", "many_new_targets"]
    assert gates["sca"]["baseline_unit_warnings"] == []


async def test_summary_shows_who_declared_a_check_not_applicable(
    client, db_factory, world
) -> None:
    admin = world.people["group_admin"]
    async with db_factory() as session:
        session.add(
            ProjectSecurityCheckSetting(
                project_id=world.project.id,
                check_type="dast",
                not_applicable=True,
                reason="no running service",
                updated_by_user_id=admin.id,
            )
        )
        await session.commit()

    response = await client.get(base(world.project.id), headers=auth(world.people["viewer"]))

    dast = next(g for g in response.json()["gates"] if g["check_type"] == "dast")
    assert dast["state"] == "not_applicable"
    assert dast["not_applicable"]["reason"] == "no running service"
    assert dast["not_applicable"]["declared_by_display_name"] == "Person group_admin"
    assert admin.email not in response.text


@pytest.mark.parametrize("status", ["failed", "cancelled"])
@pytest.mark.parametrize(("kind", "check_type"), [("source", "sca"), ("container", "container")])
async def test_a_failed_scan_of_the_portal_fails_the_check(
    client, db_factory, world, kind, check_type, status
) -> None:
    # A failed scan leaves no run row, so this comes from ``scans``.
    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        await make_scan(session, project=project, kind=kind, status=status)

    states = {g["check_type"]: g["state"] for g in (await summary(client, world))["gates"]}

    assert states[check_type] == "failed"
    assert [c for c, state in states.items() if state != "never"] == [check_type]


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------


async def test_history_pages_by_cursor_without_gaps(client, db_factory, world) -> None:
    same = datetime.now(tz=UTC) - timedelta(hours=1)
    ids = []
    for index in range(5):
        run_id = await seed_run(
            db_factory, project_id=world.project.id, principal=uuid.uuid4(), run_key=None
        )
        # Three of them share one arrival time: the id breaks the tie.
        await update_row(
            db_factory,
            SecurityCheckRun,
            run_id,
            received_at=same if index < 3 else same + timedelta(minutes=index),
        )
        ids.append(str(run_id))
    headers = auth(world.people["viewer"])

    seen: list[str] = []
    cursor = None
    for _ in range(5):
        params: dict[str, Any] = {"limit": 2, **({"cursor": cursor} if cursor else {})}
        page = (
            await client.get(f"{base(world.project.id)}/runs", params=params, headers=headers)
        ).json()
        seen += [item["run_id"] for item in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break

    assert seen[:2] == [ids[4], ids[3]]
    assert sorted(seen) == sorted(ids)
    assert len(seen) == 5


async def test_history_filters(client, db_factory, world) -> None:
    pushed = await upload(client, world)
    scheduled = await upload(client, world, trigger="schedule", ref="release")
    headers = auth(world.people["viewer"])

    async def ids(**params: Any) -> set[str]:
        response = await client.get(
            f"{base(world.project.id)}/runs", params=params, headers=headers
        )
        assert response.status_code == 200, response.text
        return {item["run_id"] for item in response.json()["items"]}

    assert await ids() == {str(pushed), str(scheduled)}
    assert await ids(trigger="schedule") == {str(scheduled)}
    assert await ids(ref="refs/heads/main") == {str(pushed)}
    assert await ids(check_type="iac") == set()
    assert await ids(baseline_eligible="true") == set()
    assert await ids(baseline_eligible="false") == {str(pushed), str(scheduled)}


def cursor_of(value: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


@pytest.mark.parametrize(
    "params",
    [
        {"cursor": "not-a-cursor"},
        {"cursor": "WyIyMDI2LTAxLTAxVDAwOjAwOjAwIiwgIngiXQ"},
        {"cursor": "W10"},
        {"cursor": cursor_of(["2026-01-01T00:00:00+00:00", 1])},
        {"cursor": cursor_of([1, str(uuid.UUID(int=1))])},
        {"cursor": cursor_of({"a": "b", "c": "d"})},
        {"cursor": cursor_of(["0001-01-01T00:00:00+23:59", str(uuid.UUID(int=1))])},
        {"cursor": cursor_of(["9999-12-31T23:59:59-23:59", str(uuid.UUID(int=1))])},
        {"limit": 0},
        {"limit": 101},
        {"check_type": "nope"},
    ],
)
async def test_history_rejects_a_bad_query(client, world, params) -> None:
    response = await client.get(
        f"{base(world.project.id)}/runs", params=params, headers=auth(world.people["viewer"])
    )

    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith("application/problem+json")


# ---------------------------------------------------------------------------
# Rule counts
# ---------------------------------------------------------------------------


async def test_rule_counts_add_up_to_the_run(client, world) -> None:
    run_id = await upload(
        client, world, document=(fx.FIXTURES / fx.CHECKOV).read_bytes(), check_type="iac"
    )
    headers = auth(world.people["viewer"])
    url = f"{base(world.project.id)}/runs"

    run = (await client.get(url, headers=headers)).json()["items"][0]
    page = (
        await client.get(f"{url}/{run_id}/rules", params={"page_size": 200}, headers=headers)
    ).json()

    assert page["total"] == len(page["items"]) > 1
    assert sum(i["result_count"] for i in page["items"]) == run["result_count"]
    for severity in SEVERITIES:
        assert sum(i["counts"][severity] for i in page["items"]) == run["counts"][severity]
    assert any(i["description"] for i in page["items"])
    ranks = [tuple(i["counts"][s] for s in SEVERITIES) for i in page["items"]]
    assert ranks == sorted(ranks, reverse=True)
    second = (
        await client.get(
            f"{url}/{run_id}/rules", params={"page_size": 1, "page": 2}, headers=headers
        )
    ).json()
    assert second["items"] == page["items"][1:2]


@pytest.mark.parametrize("route", ["rules", "document"])
async def test_a_run_of_another_project_is_not_found(client, db_factory, world, route) -> None:
    run_id = await upload(client, world)
    async with db_factory() as session:
        team = await session.get(type(world.team), world.team.id)
        neighbour = await make_project(session, team=team)

    response = await client.get(
        f"{base(neighbour.id)}/runs/{run_id}/{route}", headers=auth(world.people["developer"])
    )

    assert response.status_code == 404, response.text
    assert response.json()["title"] == "Run Not Found"


# ---------------------------------------------------------------------------
# Cleaned document
# ---------------------------------------------------------------------------


def stored_file(storage: Path) -> Path:
    (found,) = [p for p in storage.rglob("*") if p.is_file()]
    return found


async def download(client: AsyncClient, world: World, run_id: uuid.UUID) -> Response:
    return await client.get(
        f"{base(world.project.id)}/runs/{run_id}/document",
        headers=auth(world.people["developer"]),
    )


async def test_download_returns_the_verified_copy(client, db_factory, world, storage) -> None:
    run_id = await upload(client, world)
    async with db_factory() as session:
        run = await session.get(SecurityCheckRun, run_id)

    response = await download(client, world, run_id)

    assert response.status_code == 200, response.text
    assert response.content == stored_file(storage).read_bytes()
    assert response.headers["x-document-sha256"] == run.cleaned_document_sha256
    assert json.loads(gzip.decompress(response.content))["version"] == "2.1.0"
    assert response.headers["content-type"] == "application/gzip"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="security-check-sast-{run_id}.sarif.gz"'
    )
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "private, no-store"


@pytest.mark.parametrize(
    ("damage", "status"), [("changed", 500), ("linked", 500), ("removed", 404), ("none", 404)]
)
async def test_download_sends_nothing_it_cannot_verify(
    client, db_factory, world, storage, tmp_path, damage, status
) -> None:
    run_id = await upload(client, world)
    path = stored_file(storage)
    if damage == "changed":
        path.chmod(0o600)
        path.write_bytes(gzip.compress(b'{"planted": true}'))
    elif damage == "linked":
        outside = tmp_path / "outside"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)
    elif damage == "removed":
        path.unlink()
    else:
        await update_row(
            db_factory,
            SecurityCheckRun,
            run_id,
            document_path=None,
            cleaned_document_sha256=None,
        )

    response = await download(client, world, run_id)

    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "content-disposition" not in response.headers
    assert str(storage) not in response.text


# ---------------------------------------------------------------------------
# Upload keys and rejections
# ---------------------------------------------------------------------------


async def test_can_upload_is_what_an_upload_answers(client, db_factory, world) -> None:
    people = world.people
    keys = {"project": (world.key_id, world.token)}
    keys["developer"] = await issue_key(
        db_factory, issuer=people["developer"], project_id=world.project.id
    )
    keys["read_only"] = await issue_key(
        db_factory, issuer=people["group_admin"], project_id=world.project.id, breadth="read_only"
    )
    keys["viewer"] = await issue_key(
        db_factory, issuer=people["viewer"], project_id=world.project.id
    )
    keys["team"] = await issue_key(
        db_factory, issuer=people["group_admin"], scope="team", team_id=world.team.id
    )
    keys["expired"] = await issue_key(
        db_factory, issuer=people["group_admin"], project_id=world.project.id
    )
    await update_row(
        db_factory,
        APIKey,
        keys["expired"][0],
        expires_at=datetime.now(tz=UTC) - timedelta(days=1),
    )
    elsewhere = await issue_key(
        db_factory, issuer=people["outsider"], scope="team", team_id=world.other_team.id
    )

    answered = {}
    for name, (key_id, token) in keys.items():
        response = await post_upload(client, world.project.id, token)
        answered[str(key_id)] = response.status_code == 202
    listed = (
        await client.get(
            f"{base(world.project.id)}/upload-keys", headers=auth(people["group_admin"])
        )
    ).json()

    by_id = {item["id"]: item for item in listed["items"]}
    assert str(elsewhere[0]) not in by_id
    # A super admin sees every key, so only the scope filter keeps it out here.
    everything = (
        await client.get(
            f"{base(world.project.id)}/upload-keys", headers=auth(people["super_admin"])
        )
    ).json()
    assert str(elsewhere[0]) not in {i["id"] for i in everything["items"]}
    assert {k: v["can_upload"] for k, v in by_id.items()} == answered
    assert set(answered.values()) == {True, False}
    read_only = by_id[str(keys["read_only"][0])]
    assert [r["status_code"] for r in read_only["rejections_24h"]] == []
    viewer = by_id[str(keys["viewer"][0])]
    assert [(r["status_code"], r["count"]) for r in viewer["rejections_24h"]] == [(403, 1)]


async def test_upload_keys_shows_no_key_the_key_list_would_hide(client, world) -> None:
    listed = (
        await client.get(
            f"{base(world.project.id)}/upload-keys",
            headers=auth(world.people["developer"]),
        )
    ).json()
    own = (await client.get("/v1/api-keys", headers=auth(world.people["developer"]))).json()

    assert {i["id"] for i in listed["items"]} <= {i["id"] for i in own["items"]}
    assert listed["truncated"] is False


async def test_key_rejections_are_for_whoever_may_see_the_key(client, world) -> None:
    for _ in range(2):
        refused = await post_upload(client, uuid.uuid4(), world.token)
        assert refused.status_code == 404
    url = f"/v1/api-keys/{world.key_id}/upload-rejections"

    mine = await client.get(url, headers=auth(world.people["group_admin"]))
    theirs = await client.get(url, headers=auth(world.people["outsider"]))
    nothing = await client.get(
        f"/v1/api-keys/{uuid.uuid4()}/upload-rejections",
        headers=auth(world.people["outsider"]),
    )

    assert mine.status_code == 200, mine.text
    assert mine.json()["total"] == 2
    assert [i["status_code"] for i in mine.json()["items"]] == [404]
    assert "project_id" not in mine.text
    assert theirs.status_code == nothing.status_code == 404
    assert theirs.json()["title"] == nothing.json()["title"]


# ---------------------------------------------------------------------------
# Baseline keys
# ---------------------------------------------------------------------------


async def test_designating_is_committed_audited_and_counts_uploads(
    client, db_factory, world
) -> None:
    response = await designate(client, world, declaration_note="main job")

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["active"] is True and body["valid"] is True
    (row,) = await designations(db_factory, world.project.id)
    assert str(row.id) == body["id"]
    assert row.key_kind == "group_admin_issued"
    assert row.key_minted_by_user_id == world.people["group_admin"].id
    assert row.designated_by_user_id == world.people["group_admin"].id
    async with db_factory() as session:
        audit = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_table == "project_security_check_baseline_keys",
                    AuditLog.target_id == str(row.id),
                )
            )
        ).scalars()
        assert [(a.action, a.actor_user_id) for a in audit] == [
            ("create", world.people["group_admin"].id)
        ]
    await upload(client, world)
    sast = next(g for g in (await summary(client, world))["gates"] if g["check_type"] == "sast")
    assert sast["baseline_key_count"] == 1
    assert sast["counts_basis"] == "baseline_runs"


@pytest.mark.parametrize(
    "missing", ["declared_default_branch", "declared_full_scope", "declared_unfiltered"]
)
async def test_every_declaration_is_required(client, db_factory, world, missing) -> None:
    response = await designate(client, world, **{missing: False})

    assert response.status_code == 422, response.text
    assert response.json()["fields"] == [missing]
    assert await designations(db_factory, world.project.id) == []


@pytest.mark.parametrize(
    ("kind", "reason"),
    [("read_only", "key_not_usable"), ("developer_issuer", "issuer_role_insufficient")],
)
async def test_a_key_that_does_not_qualify(client, db_factory, world, kind, reason) -> None:
    key_id, _ = await issue_key(
        db_factory,
        issuer=world.people["developer" if kind == "developer_issuer" else "group_admin"],
        project_id=world.project.id,
        breadth="read_only" if kind == "read_only" else "read_write",
    )

    response = await designate(client, world, key_id)

    assert response.status_code == 422, response.text
    assert response.json()["type"] == PROBLEMS + "baseline-key-ineligible"
    assert response.json()["reason_code"] == reason
    assert await designations(db_factory, world.project.id) == []


async def test_a_key_the_actor_cannot_see_is_not_found(client, db_factory, world) -> None:
    hidden, _ = await issue_key(
        db_factory, issuer=world.people["outsider"], scope="team", team_id=world.other_team.id
    )

    response = await designate(client, world, hidden)

    assert response.status_code == 404, response.text
    unknown = await designate(client, world, uuid.uuid4())
    assert response.json()["title"] == unknown.json()["title"]


async def test_designate_revoke_designate_again(client, db_factory, world) -> None:
    first = (await designate(client, world)).json()

    again = await designate(client, world)
    assert again.status_code == 409, again.text
    assert again.json()["designation_id"] == first["id"]

    assert (await revoke(client, world, first["id"], reason="  moved job ")).status_code == 204
    (row,) = await designations(db_factory, world.project.id)
    assert (row.revoke_reason, row.revoke_note) == ("manual", "moved job")
    assert row.revoked_by_user_id == world.people["group_admin"].id

    twice = await revoke(client, world, first["id"])
    assert twice.status_code == 409, twice.text

    third = await designate(client, world)
    assert third.status_code == 201, third.text
    listed = (
        await client.get(
            f"{base(world.project.id)}/sast/baseline-keys",
            headers=auth(world.people["developer"]),
        )
    ).json()
    assert [(i["id"], i["active"], i["valid"]) for i in listed["items"]] == [
        (third.json()["id"], True, True),
        (first["id"], False, None),
    ]


@pytest.mark.parametrize("reason", [None, "", "   ", "x" * 501, "a\x00b"])
async def test_revoking_needs_a_reason(client, db_factory, world, reason) -> None:
    first = (await designate(client, world)).json()

    response = await revoke(client, world, first["id"], reason=reason)

    assert response.status_code == 422, response.text
    (row,) = await designations(db_factory, world.project.id)
    assert row.revoked_at is None


async def test_replacing_revokes_the_old_one_in_the_same_request(
    client, db_factory, world
) -> None:
    first = (await designate(client, world)).json()
    new_key, _ = await issue_key(
        db_factory, issuer=world.people["group_admin"], project_id=world.project.id
    )

    response = await designate(client, world, new_key, replaces=first["id"])

    assert response.status_code == 201, response.text
    old, new = await designations(db_factory, world.project.id)
    assert (old.revoke_reason, new.revoked_at) == ("replaced", None)
    stale = await designate(client, world, new_key, replaces=first["id"])
    assert stale.status_code == 409, stale.text
    unknown = await designate(client, world, new_key, replaces=str(uuid.uuid4()))
    assert unknown.status_code == 404, unknown.text


async def test_a_key_may_replace_its_own_designation(client, db_factory, world) -> None:
    first = (await designate(client, world)).json()

    response = await designate(client, world, replaces=first["id"], declaration_note="new job")

    assert response.status_code == 201, response.text
    old, new = await designations(db_factory, world.project.id)
    assert (old.revoke_reason, new.declaration_note) == ("replaced", "new job")


async def test_an_expired_key_leaves_the_designation_listed_as_invalid(
    client, db_factory, world
) -> None:
    await designate(client, world)
    await update_row(
        db_factory, APIKey, world.key_id, expires_at=datetime.now(tz=UTC) - timedelta(days=1)
    )

    listed = (
        await client.get(
            f"{base(world.project.id)}/sast/baseline-keys",
            headers=auth(world.people["developer"]),
        )
    ).json()

    assert [(i["active"], i["valid"]) for i in listed["items"]] == [(True, False)]


async def test_narrowing_a_key_revokes_its_designations(client, db_factory, world) -> None:
    await designate(client, world)
    await designate(client, world, check_type="iac")
    other_key, _ = await issue_key(
        db_factory, issuer=world.people["group_admin"], project_id=world.project.id
    )
    await designate(client, world, other_key)

    response = await client.patch(
        f"/v1/api-keys/{world.key_id}",
        json={"permission_breadth": "read_only"},
        headers=auth(world.people["group_admin"]),
    )

    assert response.status_code == 200, response.text
    rows = await designations(db_factory, world.project.id)
    state = {(r.api_key_id, r.check_type): r.revoke_reason for r in rows}
    assert state == {
        (world.key_id, "sast"): "key_narrowed_read_only",
        (world.key_id, "iac"): "key_narrowed_read_only",
        (other_key, "sast"): None,
    }
    async with db_factory() as session:
        updates = (
            await session.execute(
                select(AuditLog.action).where(
                    AuditLog.target_table == "project_security_check_baseline_keys",
                    AuditLog.target_id.in_([str(r.id) for r in rows]),
                    AuditLog.action == "update",
                )
            )
        ).all()
    assert len(updates) == 2


async def test_two_designations_of_one_key_at_once(
    client, db_factory, world, monkeypatch
) -> None:
    real = baseline_service._minted_by

    async def slow(session: Any, api_key: Any) -> Any:
        # Between the duplicate check and the insert: without the lock on the
        # key row both requests would pass the check.
        await asyncio.sleep(0.5)
        return await real(session, api_key)

    monkeypatch.setattr(baseline_service, "_minted_by", slow)

    responses = await asyncio.gather(designate(client, world), designate(client, world))

    assert sorted(r.status_code for r in responses) == [201, 409]
    assert len(await designations(db_factory, world.project.id)) == 1


async def test_narrowing_audits_each_revocation_under_its_projects_team(
    client, db_factory, world
) -> None:
    async with db_factory() as session:
        other_team = await session.get(type(world.other_team), world.other_team.id)
        elsewhere = await make_project(session, team=other_team)
    expected = {}
    for project, team_id in ((world.project, world.team.id), (elsewhere, world.other_team.id)):
        for check_type in ("sast", "iac"):
            row_id = await seed_designation(
                db_factory,
                project_id=project.id,
                api_key_id=world.key_id,
                check_type=check_type,
            )
            expected[str(row_id)] = team_id

    response = await client.patch(
        f"/v1/api-keys/{world.key_id}",
        json={"permission_breadth": "read_only"},
        headers=auth(world.people["group_admin"]),
    )

    assert response.status_code == 200, response.text
    async with db_factory() as session:
        rows = await session.execute(
            select(AuditLog.target_id, AuditLog.group_id).where(
                AuditLog.target_table == "project_security_check_baseline_keys",
                AuditLog.target_id.in_(expected),
                AuditLog.action == "update",
            )
        )
        got = rows.all()
    assert len(got) == 4
    assert dict(got) == expected


async def test_a_service_account_key_names_the_person_who_made_it(
    client, db_factory, world
) -> None:
    admin = world.people["group_admin"]
    async with db_factory() as session:
        account = await make_user(session)
        await make_membership(session, user=account, team=world.team, role="group_admin")
    await update_row(db_factory, User, account.id, is_service_account=True)
    key_id, _ = await issue_key(db_factory, issuer=account, project_id=world.project.id)
    async with db_factory() as session:
        session.add(
            AuditLog(
                actor_user_id=admin.id,
                target_table="api_keys",
                target_id=str(key_id),
                action="create",
                created_at=datetime.now(tz=UTC) - timedelta(days=1),
            )
        )
        await session.commit()

    response = await designate(client, world, key_id, who="super_admin")

    assert response.status_code == 201, response.text
    assert response.json()["key_kind"] == "service_account"
    assert response.json()["key_minted_by_user_id"] == str(admin.id)


# ---------------------------------------------------------------------------
# Not applicable declarations
# ---------------------------------------------------------------------------


async def declare(
    client: AsyncClient,
    world: World,
    check_type: str = "iac",
    *,
    not_applicable: bool = True,
    reason: Any = "no infrastructure code",
    who: str = "group_admin",
) -> Response:
    return await client.put(
        f"{base(world.project.id)}/{check_type}/settings",
        json={"not_applicable": not_applicable, "reason": reason},
        headers=auth(world.people[who]),
    )


async def setting_audits(factory: Any, project_id: uuid.UUID) -> list[Any]:
    async with factory() as session:
        rows = await session.execute(
            select(AuditLog)
            .where(
                AuditLog.target_table == "project_security_check_settings",
                AuditLog.target_id == str(project_id),
            )
            .order_by(AuditLog.created_at)
        )
        return list(rows.scalars())


async def test_declaring_and_withdrawing_is_committed_and_audited(
    client, db_factory, world
) -> None:
    admin = world.people["group_admin"]

    declared = await declare(client, world, reason="  no infrastructure code  ")

    assert declared.status_code == 200, declared.text
    assert declared.json()["declared_by_display_name"] == "Person group_admin"
    async with db_factory() as session:
        row = await session.get(ProjectSecurityCheckSetting, (world.project.id, "iac"))
        assert row is not None
        assert (row.not_applicable, row.reason, row.updated_by_user_id) == (
            True,
            "no infrastructure code",
            admin.id,
        )
    iac = next(g for g in (await summary(client, world))["gates"] if g["check_type"] == "iac")
    assert iac["state"] == "not_applicable"

    # Repeating the same declaration writes nothing.
    assert (await declare(client, world)).status_code == 200
    assert len(await setting_audits(db_factory, world.project.id)) == 1

    withdrawn = await declare(client, world, not_applicable=False, reason="added terraform")

    assert withdrawn.status_code == 200, withdrawn.text
    assert withdrawn.json()["reason"] is None
    created, updated = await setting_audits(db_factory, world.project.id)
    assert (created.action, updated.action) == ("create", "update")
    assert updated.group_id == world.team.id and updated.actor_user_id == admin.id
    # The key's second column is in the update diff: target_id is the project.
    assert updated.diff["check_type"] == "iac"
    assert updated.diff["reason"] == "added terraform"
    iac = next(g for g in (await summary(client, world))["gates"] if g["check_type"] == "iac")
    assert iac["state"] == "never" and iac["not_applicable"] is None


async def test_the_audit_keeps_a_reason_that_repeats_the_previous_one(
    client, db_factory, world
) -> None:
    await declare(client, world, reason="same words")
    await declare(client, world, not_applicable=False, reason="same words")

    _, updated = await setting_audits(db_factory, world.project.id)
    assert updated.diff["reason"] == "same words"


async def test_withdrawing_what_was_never_declared_writes_nothing(
    client, db_factory, world
) -> None:
    response = await declare(client, world, not_applicable=False)

    assert response.status_code == 200, response.text
    async with db_factory() as session:
        assert await session.get(ProjectSecurityCheckSetting, (world.project.id, "iac")) is None


@pytest.mark.parametrize("not_applicable", [True, False])
@pytest.mark.parametrize("check_type", ["secret_detection", "sca"])
async def test_secret_detection_and_sca_always_apply(
    client, world, check_type, not_applicable
) -> None:
    response = await declare(client, world, check_type, not_applicable=not_applicable)

    assert response.status_code == 422, response.text
    assert response.json()["type"] == PROBLEMS + "not-applicable-forbidden"


@pytest.mark.parametrize("check_type", ["secret_detection", "iac"])
@pytest.mark.parametrize(("who", "status"), [("outsider", 404), ("developer_admin_elsewhere", 403)])
async def test_permission_comes_before_the_check_type_rule(
    client, world, who, status, check_type
) -> None:
    response = await declare(client, world, check_type, who=who)

    assert response.status_code == status, response.text


@pytest.mark.parametrize("reason", [None, "", "   ", "x" * 501, "a\x00b"])
async def test_a_declaration_needs_a_reason(client, db_factory, world, reason) -> None:
    response = await declare(client, world, reason=reason)

    assert response.status_code == 422, response.text
    async with db_factory() as session:
        assert await session.get(ProjectSecurityCheckSetting, (world.project.id, "iac")) is None


async def test_an_archived_project_can_still_withdraw(client, db_factory, world) -> None:
    assert (await declare(client, world)).status_code == 200
    await archive(db_factory, world.project.id)

    again = await declare(client, world, reason="other")
    withdrawn = await declare(client, world, not_applicable=False)

    assert again.status_code == 409
    assert again.json()["type"] == PROBLEMS + "project-archived"
    assert withdrawn.status_code == 200, withdrawn.text


async def test_two_first_declarations_at_once(
    client, db_factory, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = AsyncSession.get

    # Hold the gap between "is there a row" and the insert open, so that
    # without the lock both requests insert.
    async def slow(self: AsyncSession, entity: Any, *args: Any, **kwargs: Any) -> Any:
        found = await real(self, entity, *args, **kwargs)
        if entity is ProjectSecurityCheckSetting:
            await asyncio.sleep(0.5)
        return found

    monkeypatch.setattr(AsyncSession, "get", slow)

    responses = await asyncio.gather(declare(client, world), declare(client, world))

    assert [r.status_code for r in responses] == [200, 200]
    assert len(await setting_audits(db_factory, world.project.id)) == 1


# ---------------------------------------------------------------------------
# What the screens read
# ---------------------------------------------------------------------------


async def test_summary_names_the_current_baseline_run_of_each_unit(
    client, db_factory, world
) -> None:
    assert (await designate(client, world)).status_code == 201
    await upload(client, world)
    newest = await upload(client, world, run_key="second")

    sast = next(g for g in (await summary(client, world))["gates"] if g["check_type"] == "sast")

    assert [u["run_id"] for u in sast["baseline_units"]] == [str(newest)]
    assert sast["baseline_units"][0]["ref"] == "main"
    assert sast["last_run"]["rules_listing"] is not None


@pytest.mark.parametrize(
    ("who", "shown"), [("group_admin", True), ("developer", True), ("outsider", False)]
)
async def test_key_list_shows_designations_of_visible_projects_only(
    client, db_factory, world, who, shown
) -> None:
    assert (await designate(client, world)).status_code == 201
    # A key its holder sees as its issuer, designated on a project they cannot.
    if who == "outsider":
        async with db_factory() as session:
            await session.execute(
                update(APIKey)
                .where(APIKey.id == world.key_id)
                .values(created_by_user_id=world.people[who].id)
            )
            await session.commit()

    response = await client.get("/v1/api-keys", headers=auth(world.people[who]))

    assert response.status_code == 200, response.text
    (item,) = [k for k in response.json()["items"] if k["id"] == str(world.key_id)]
    expected = (
        [
            {
                "project_id": str(world.project.id),
                "project_name": world.project.name,
                "check_type": "sast",
            }
        ]
        if shown
        else []
    )
    assert item["baseline_designations"] == expected
