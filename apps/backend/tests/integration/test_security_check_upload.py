"""The SARIF upload boundary against real Postgres and Redis.

Contract: upload contract version 1 (sections 1 to 4). Every assertion about a
write reads the committed row back through a session that did not write it.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException, Request
from httpx import AsyncClient, Response
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import selectinload

import api.v1.security_checks as api_module
import services.security_check_upload_service as upload_service
from core.security_check_auth import reauthenticate_uploader
from models import (
    APIKey,
    AuditLog,
    Membership,
    Project,
    SecurityCheckRun,
    SecurityCheckUploadRejection,
    User,
)
from models.security_check_vocab import PROCESSING_FAILURE_SERVER_CODES
from services.security_check_access import (
    assess_baseline,
    can_key_upload,
    key_meets_baseline_conditions,
    uploader_for_key,
)
from services.security_check_rejections import record_upload_rejection
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_upload import (
    PROBLEMS,
    SARIF,
    BodyProbe,
    build_body,
    designate,
    isolate_limit_counters,
    issue_key,
    jwt_for,
    multipart_headers,
    post_upload,
    principal_id_of,
    rejections_of,
    runs_of,
    seed_run,
    update_row,
    upload_client,
    upload_url,
    wait_for_room_in_the_hour,
)

pytestmark = pytest.mark.integration

OTHER_SARIF = SARIF.replace(b'"t"', b'"u"')


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def dispatched(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, str]]:
    """What the route publishes, captured. The real publish is exercised in
    ``test_security_check_dispatch``; here it would only leave messages behind."""
    sent: list[tuple[Any, str]] = []

    def capture(run_id: Any, task_id: str) -> bool:
        sent.append((run_id, task_id))
        return True

    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", capture)
    return sent


@pytest.fixture(autouse=True)
def _workspace_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    # The disk guard reads the real host; a full developer disk must not
    # decide these tests. The guard has its own tests.
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    return tmp_path


@pytest.fixture
async def one_hour_bucket(db_factory: async_sessionmaker[Any]) -> None:
    """For tests that expect several refusals to land in ONE counter row."""
    await wait_for_room_in_the_hour(db_factory)


@pytest.fixture
def private_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """For tests that expect a budget to stay spent."""
    isolate_limit_counters(monkeypatch)


@pytest.fixture
async def client_app() -> AsyncIterator[tuple[AsyncClient, Any]]:
    async with upload_client() as pair:
        yield pair


@pytest.fixture
def client(client_app: tuple[AsyncClient, Any]) -> AsyncClient:
    return client_app[0]


@dataclass
class World:
    org: Any
    team: Any
    project: Any
    other_project: Any
    developer: User
    admin: User
    viewer: User
    outsider: User


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> World:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        other_team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        other_project = await make_project(session, team=other_team)
        people = {}
        for name, role, where in (
            ("developer", "developer", team),
            ("admin", "group_admin", team),
            ("viewer", "viewer", team),
            ("outsider", "group_admin", other_team),
        ):
            user = await make_user(session)
            await make_membership(session, user=user, team=where, role=role)
            people[name] = user
    return World(org=org, team=team, project=project, other_project=other_project, **people)


async def _key(
    factory: async_sessionmaker[Any],
    world: World,
    issuer: User | None = None,
    **kwargs: Any,
) -> tuple[uuid.UUID, str]:
    kwargs.setdefault("project_id", world.project.id)
    return await issue_key(factory, issuer=issuer or world.developer, **kwargs)


def _incoming(workspace: Path) -> list[Path]:
    directory = workspace / "security-checks" / "incoming"
    return sorted(directory.glob("*")) if directory.exists() else []


def _assert_problem(response: Response, status: int, type_: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert {"type", "title", "status", "detail", "instance"} <= set(body)
    assert body["type"] == type_, body
    assert body["status"] == status
    return body


# ---------------------------------------------------------------------------
# Accepting
# ---------------------------------------------------------------------------


async def test_key_upload_commits_the_run_row_and_stores_the_document(
    client, db_factory, world, _workspace_dir
) -> None:
    key_id, token = await _key(db_factory, world)

    response = await post_upload(
        client,
        world.project.id,
        token,
        fields={
            "check_type": "container",
            "scan_target": "nginx:1.27",
            "commit_sha": "A" * 40,
            "executed_at": "2026-01-02T03:04:05+09:00",
            "trigger": "push",
            "run_key": "run-1",
            "ref": "refs/heads/main",
            "ci_run_url": "https://ci.example.com/1",
            "reported_outcome": "failed",
            "from_the_future": "x",
        },
        document=gzip.compress(SARIF),
    )

    assert response.status_code == 202, response.text
    [run] = await runs_of(db_factory, world.project.id)
    assert response.json() == {
        "contract_version": 1,
        "run_id": str(run.id),
        "replayed": False,
        "processing_status": "queued",
        "baseline_designated": False,
        "baseline_ineligible_reasons": ["not_designated_key"],
        "ignored_fields": ["from_the_future"],
        "status_url": f"/v1/security-check-runs/{run.id}",
    }
    assert (run.source, run.check_type, run.processing_status) == (
        "sarif_upload",
        "container",
        "queued",
    )
    assert (run.scan_target, run.scan_target_raw) == (
        "docker.io/library/nginx",
        "nginx:1.27",
    )
    assert (run.commit_sha, run.ref, run.run_key) == ("a" * 40, "main", "run-1")
    assert (run.trigger, run.reported_outcome) == ("push", "failed")
    assert run.ci_run_url == "https://ci.example.com/1"
    assert run.executed_at == datetime(2026, 1, 1, 18, 4, 5, tzinfo=UTC)
    assert run.document_sha256 == hashlib.sha256(SARIF).hexdigest()
    assert run.document_bytes == len(SARIF)
    assert (run.api_key_id, run.uploaded_by_user_id) == (key_id, world.developer.id)
    # Left for the normalizer.
    for column in (
        "tool_name",
        "tool_version",
        "tool_family",
        "rules_listing",
        "normalizer_version",
        "baseline_eligible",
        "document_path",
        "cleaned_document_sha256",
        "processing_failure_code",
        "processing_started_at",
    ):
        assert getattr(run, column) is None, column
    assert run.processing_attempts == 0

    [stored] = _incoming(_workspace_dir)
    assert stored.name == f"{run.id}.sarif.gz"
    assert gzip.decompress(stored.read_bytes()) == SARIF
    assert stored.stat().st_mode & 0o007 == 0


async def test_the_run_insert_is_audited_with_actor_and_team(client, db_factory, world) -> None:
    _, token = await _key(db_factory, world)
    response = await post_upload(client, world.project.id, token)
    run_id = response.json()["run_id"]

    async with db_factory() as session:
        rows = list(
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.target_table == "security_check_runs",
                        AuditLog.target_id == run_id,
                    )
                )
            ).scalars()
        )
    [row] = rows
    assert row.action == "create"
    assert row.actor_user_id == world.developer.id
    assert row.team_id == world.team.id
    assert row.request_id


async def test_jwt_upload_is_accepted_and_is_never_baseline_evidence(
    client, db_factory, world
) -> None:
    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": "sast", "trigger": "pull_request"},
    )

    assert response.status_code == 202, response.text
    assert response.json()["baseline_ineligible_reasons"] == [
        "jwt_upload",
        "pull_request_trigger",
    ]
    [run] = await runs_of(db_factory, world.project.id)
    assert (run.api_key_id, run.baseline_designation_id) == (None, None)
    assert run.uploaded_by_user_id == world.developer.id


@pytest.mark.parametrize(
    ("offset", "kept"), [(timedelta(days=2), False), (-timedelta(days=2), True)]
)
async def test_future_executed_at_becomes_the_receive_time(
    client, db_factory, world, offset, kept
) -> None:
    sent = (datetime.now(tz=UTC) + offset).replace(microsecond=0)

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": "sast", "executed_at": sent.isoformat()},
    )

    assert response.status_code == 202, response.text
    [run] = await runs_of(db_factory, world.project.id)
    assert run.executed_at == (sent if kept else run.received_at)


async def test_a_new_run_is_published_once_with_the_committed_task_id(
    client, db_factory, world, dispatched
) -> None:
    _, token = await _key(db_factory, world)
    fields = {"check_type": "sast", "run_key": "k-dispatch"}

    first = await post_upload(client, world.project.id, token, fields=fields)

    [run] = await runs_of(db_factory, world.project.id)
    assert run.processing_status == "queued"
    uuid.UUID(run.ingest_task_id)
    assert dispatched == [(run.id, run.ingest_task_id)]

    # A replay of a run still queued publishes nothing: reclaim covers a lost
    # message, and resending must not multiply messages.
    again = await post_upload(client, world.project.id, token, fields=fields)

    assert (first.status_code, again.status_code) == (202, 200)
    assert dispatched == [(run.id, run.ingest_task_id)]


# ---------------------------------------------------------------------------
# Response order: permission x state. 1 to 5 never read the body.
# ---------------------------------------------------------------------------

ROLE_TYPE = PROBLEMS + "role-insufficient"

DENIALS: dict[str, tuple[int, str]] = {
    "anonymous": (401, "about:blank"),
    "garbage-token": (401, "about:blank"),
    "unknown-key": (401, "about:blank"),
    "read-only-key": (403, "about:blank"),
    "read-only-key-of-outsider": (403, "about:blank"),
    "outsider-jwt": (404, "about:blank"),
    "outsider-org-key": (404, "about:blank"),
    "outsider-team-key": (404, "about:blank"),
    "other-project-key": (404, "about:blank"),
    "viewer-jwt": (403, ROLE_TYPE),
    "demoted-issuer-key": (403, ROLE_TYPE),
}


async def _credential(factory: async_sessionmaker[Any], world: World, actor: str) -> str | None:
    if actor == "anonymous":
        return None
    if actor == "garbage-token":
        return "not-a-token"
    if actor == "unknown-key":
        return "tos_0123abcd_" + "x" * 32
    if actor == "read-only-key":
        return (await _key(factory, world, breadth="read_only"))[1]
    if actor == "read-only-key-of-outsider":
        return (
            await _key(
                factory,
                world,
                world.outsider,
                breadth="read_only",
                project_id=world.other_project.id,
            )
        )[1]
    if actor == "outsider-jwt":
        return jwt_for(world.outsider)
    if actor == "outsider-org-key":
        return (await _key(factory, world, world.outsider, scope="org"))[1]
    if actor == "outsider-team-key":
        return (
            await _key(
                factory,
                world,
                world.outsider,
                scope="team",
                team_id=world.other_project.team_id,
            )
        )[1]
    if actor == "other-project-key":
        # The issuer is a member of BOTH teams, so only the key's scope hides it.
        async with factory() as session:
            both = await make_user(session)
            await make_membership(session, user=both, team=world.team, role="group_admin")
            session.add(
                Membership(
                    user_id=both.id,
                    team_id=world.other_project.team_id,
                    role="group_admin",
                )
            )
            await session.commit()
        return (await _key(factory, world, both, project_id=world.other_project.id))[1]
    if actor == "viewer-jwt":
        return jwt_for(world.viewer)
    if actor == "demoted-issuer-key":
        return (await _key(factory, world, world.viewer))[1]
    raise AssertionError(actor)


async def _put_in_state(
    factory: async_sessionmaker[Any], world: World, state: str, token: str | None
) -> tuple[bytes, tuple[int, str] | None]:
    """Prepare the project for this caller; return the body to send and the 409
    a permitted caller gets. A run_key belongs to its uploader, so the stored
    run is seeded under the caller's own principal."""
    body = build_body({"check_type": "sast", "run_key": "shared"}, OTHER_SARIF)
    if state == "plain":
        return body, None
    await seed_run(
        factory,
        project_id=world.project.id,
        principal=await principal_id_of(factory, token),
        run_key="shared",
    )
    if state == "run-key-conflict":
        return body, (409, PROBLEMS + "run-key-conflict")
    await update_row(factory, Project, world.project.id, archived_at=datetime.now(tz=UTC))
    return body, (409, PROBLEMS + "project-archived")


@pytest.mark.parametrize("state", ["plain", "archived", "run-key-conflict"])
@pytest.mark.parametrize("actor", sorted(DENIALS))
async def test_permission_is_decided_before_state_and_before_the_body(
    client, db_factory, world, _workspace_dir, actor, state
) -> None:
    token = await _credential(db_factory, world, actor)
    body, _ = await _put_in_state(db_factory, world, state, token)
    runs_before = len(await runs_of(db_factory, world.project.id))
    probe = BodyProbe(body)

    response = await post_upload(client, world.project.id, token, probe)

    status, type_ = DENIALS[actor]
    payload = _assert_problem(response, status, type_)
    assert "run_id" not in payload
    assert probe.served == 0, "the body was read for a refused caller"
    assert len(await runs_of(db_factory, world.project.id)) == runs_before


@pytest.mark.parametrize("state", ["archived", "run-key-conflict"])
@pytest.mark.parametrize("principal", ["jwt", "key"])
async def test_a_permitted_caller_does_reach_the_409(
    client, db_factory, world, state, principal
) -> None:
    """The positive control for the matrix above."""
    token = jwt_for(world.developer) if principal == "jwt" else (await _key(db_factory, world))[1]
    body, expected = await _put_in_state(db_factory, world, state, token)
    assert expected is not None
    probe = BodyProbe(body)

    response = await post_upload(client, world.project.id, token, probe)

    payload = _assert_problem(response, *expected)
    assert probe.served == len(body)
    if state == "run-key-conflict":
        [first] = await runs_of(db_factory, world.project.id)
        assert payload["run_id"] == str(first.id)


async def test_every_hidden_404_has_the_same_body(client, db_factory, world) -> None:
    missing = uuid.uuid4()
    cases = [
        (missing, jwt_for(world.developer)),
        (world.project.id, jwt_for(world.outsider)),
        (world.other_project.id, (await _key(db_factory, world))[1]),
        (missing, (await _key(db_factory, world))[1]),
    ]
    bodies = []
    for project_id, token in cases:
        response = await post_upload(client, project_id, token)
        payload = _assert_problem(response, 404, "about:blank")
        assert payload.pop("instance") == upload_url(project_id)
        bodies.append(payload)

    assert bodies == [bodies[0]] * len(cases)


@pytest.mark.parametrize("cause", ["expired", "revoked", "wrong-secret", "deactivated"])
async def test_every_401_has_the_same_body(client, db_factory, world, cause) -> None:
    key_id, token = await _key(db_factory, world)
    if cause == "expired":
        await update_row(db_factory, APIKey, key_id, expires_at=datetime.now(tz=UTC) - timedelta(1))
    elif cause == "revoked":
        await update_row(db_factory, APIKey, key_id, revoked_at=datetime.now(tz=UTC))
    elif cause == "wrong-secret":
        token = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")
    else:
        await update_row(db_factory, User, world.developer.id, is_active=False)
    probe = BodyProbe(build_body())

    response = await post_upload(client, world.project.id, token, probe)

    payload = _assert_problem(response, 401, "about:blank")
    assert payload["detail"] == "Authentication required"
    assert probe.served == 0


# ---------------------------------------------------------------------------
# Who holds the role (group cascade, key scope)
# ---------------------------------------------------------------------------


@pytest.fixture
async def tree(db_factory) -> dict[str, Any]:
    """parent > child, with a project in the child."""
    async with db_factory() as session:
        org = await make_organization(session)
        parent = await make_team(session, organization=org)
        child = await make_team(session, organization=org, parent=parent)
        project = await make_project(session, team=child)
        user = await make_user(session)
    return {"parent": parent, "child": child, "project": project, "user": user}


@pytest.mark.parametrize("scope", ["project", "team-parent", "team-child", "org", "jwt"])
@pytest.mark.parametrize(
    ("parent_role", "child_role", "cascade", "expected"),
    [
        ("developer", None, True, 202),
        ("developer", None, False, 404),
        ("group_admin", "viewer", True, 403),
        ("viewer", "developer", True, 202),
        (None, "developer", True, 202),
        (None, "developer", False, 202),
        (None, None, True, 404),
    ],
)
async def test_role_is_the_issuers_current_role_on_the_projects_team(
    client, db_factory, tree, monkeypatch, scope, parent_role, child_role, cascade, expected
) -> None:
    monkeypatch.setenv("GROUP_CASCADE_ENABLED", "true" if cascade else "false")
    user, project = tree["user"], tree["project"]
    async with db_factory() as session:
        for where, role in (("parent", parent_role), ("child", child_role)):
            if role:
                await make_membership(session, user=user, team=tree[where], role=role)
    if scope == "jwt":
        token, key_id = jwt_for(user), None
    else:
        key_id, token = await issue_key(
            db_factory,
            issuer=user,
            scope=scope.split("-")[0],
            team_id=tree[scope.split("-")[1]].id if scope.startswith("team") else None,
            project_id=project.id,
        )
    # A key scoped to the parent group does not reach a child with cascade off.
    if scope == "team-parent" and not cascade:
        expected = 404

    response = await post_upload(client, project.id, token)

    assert response.status_code == expected, response.text
    if key_id is not None:
        # Hardening rule 2: can_upload and the real response agree.
        async with db_factory() as session:
            api_key = await session.get(APIKey, key_id)
            assert await can_key_upload(session, api_key, project.id) is (expected == 202)


@pytest.mark.parametrize("scope", ["project", "team"])
async def test_a_super_admins_scoped_key_stays_inside_its_scope(
    client, db_factory, world, scope
) -> None:
    async with db_factory() as session:
        root = await make_user(session, is_superuser=True)
    _, token = await issue_key(
        db_factory,
        issuer=root,
        scope=scope,
        team_id=world.team.id,
        project_id=world.project.id,
    )

    inside = await post_upload(client, world.project.id, token)
    outside = await post_upload(client, world.other_project.id, token)

    assert inside.status_code == 202, inside.text
    _assert_problem(outside, 404, "about:blank")


@pytest.mark.parametrize(
    "change", ["none", "read_only", "revoked", "expired", "deactivated", "viewer"]
)
async def test_can_key_upload_matches_the_upload_response(
    client, db_factory, world, change
) -> None:
    key_id, token = await _key(db_factory, world)
    if change == "read_only":
        await update_row(db_factory, APIKey, key_id, permission_breadth="read_only")
    elif change == "revoked":
        await update_row(db_factory, APIKey, key_id, revoked_at=datetime.now(tz=UTC))
    elif change == "expired":
        await update_row(db_factory, APIKey, key_id, expires_at=datetime.now(tz=UTC) - timedelta(1))
    elif change == "deactivated":
        await update_row(db_factory, User, world.developer.id, is_active=False)
    elif change == "viewer":
        async with db_factory() as session:
            await session.execute(
                text("UPDATE memberships SET role='viewer' WHERE user_id=:u"),
                {"u": world.developer.id},
            )
            await session.commit()

    response = await post_upload(client, world.project.id, token)

    async with db_factory() as session:
        api_key = await session.get(APIKey, key_id)
        allowed = await can_key_upload(session, api_key, world.project.id)
    assert allowed is (response.status_code == 202)
    assert allowed is (change == "none")


# ---------------------------------------------------------------------------
# Baseline designation and API-stage reason codes (spec 4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("issuer_role", "service_account", "valid"),
    [
        ("developer", True, True),
        ("group_admin", True, True),
        ("developer", False, False),
        ("group_admin", False, True),
        ("super_admin", False, True),
    ],
)
async def test_designation_is_rechecked_against_the_issuer_now(
    client, db_factory, world, issuer_role, service_account, valid
) -> None:
    async with db_factory() as session:
        issuer = await make_user(session, is_superuser=issuer_role == "super_admin")
        if issuer_role != "super_admin":
            await make_membership(session, user=issuer, team=world.team, role=issuer_role)
    if service_account:
        await update_row(db_factory, User, issuer.id, is_service_account=True)
    key_id, token = await _key(db_factory, world, issuer)
    designation = await designate(db_factory, project_id=world.project.id, api_key_id=key_id)

    response = await post_upload(client, world.project.id, token)

    assert response.status_code == 202, response.text
    assert response.json()["baseline_designated"] is valid
    assert response.json()["baseline_ineligible_reasons"] == (
        [] if valid else ["designation_invalid"]
    )
    [run] = await runs_of(db_factory, world.project.id)
    # The row names the designation even when the key no longer qualifies.
    assert run.baseline_designation_id == designation
    assert run.baseline_eligible is None, "eligibility is decided after processing"
    async with db_factory() as session:
        api_key = await session.get(APIKey, key_id)
        project = await session.get(Project, world.project.id)
        assert await key_meets_baseline_conditions(session, api_key, project) is valid


async def test_baseline_conditions_refuse_a_key_that_cannot_upload(db_factory, world) -> None:
    """Conditions 1 and 2, which authentication already enforces on upload."""
    cases: list[dict[str, Any]] = [
        {"permission_breadth": "read_only"},
        {"revoked_at": datetime.now(tz=UTC)},
        {"expires_at": datetime.now(tz=UTC) - timedelta(1)},
        {},
    ]
    for change in cases:
        key_id, _ = await _key(db_factory, world, world.admin)
        if change:
            await update_row(db_factory, APIKey, key_id, **change)
        async with db_factory() as session:
            api_key = await session.get(APIKey, key_id)
            project = await session.get(Project, world.project.id)
            other = await session.get(Project, world.other_project.id)
            assert await key_meets_baseline_conditions(session, api_key, project) is (
                not change
            ), change
            assert await key_meets_baseline_conditions(session, api_key, other) is False


@pytest.mark.parametrize(
    ("designation", "check_type", "trigger", "designated", "reasons"),
    [
        ("active", "sast", "push", True, []),
        ("active", "sast", "pull_request", True, ["pull_request_trigger"]),
        ("active", "iac", "push", False, ["not_designated_key"]),
        ("revoked", "sast", "push", False, ["not_designated_key"]),
        (
            "none",
            "sast",
            "pull_request",
            False,
            ["not_designated_key", "pull_request_trigger"],
        ),
    ],
)
async def test_api_stage_reason_codes(
    client, db_factory, world, designation, check_type, trigger, designated, reasons
) -> None:
    key_id, token = await _key(db_factory, world, world.admin)
    row_id = None
    if designation != "none":
        row_id = await designate(
            db_factory,
            project_id=world.project.id,
            api_key_id=key_id,
            revoked=designation == "revoked",
        )

    response = await post_upload(
        client,
        world.project.id,
        token,
        fields={"check_type": check_type, "trigger": trigger},
    )

    assert response.json()["baseline_designated"] is designated
    assert response.json()["baseline_ineligible_reasons"] == reasons
    [run] = await runs_of(db_factory, world.project.id)
    assert run.baseline_ineligible_reasons == reasons
    assert run.baseline_designation_id == (row_id if designated else None)


# ---------------------------------------------------------------------------
# run_key (spec 3.3): lifecycle
# ---------------------------------------------------------------------------


async def test_resend_returns_the_first_run_and_a_new_document_conflicts(
    client, db_factory, world, _workspace_dir
) -> None:
    key_id, token = await _key(db_factory, world, world.admin)
    await designate(db_factory, project_id=world.project.id, api_key_id=key_id)
    fields = {"check_type": "sast", "run_key": "k1", "trigger": "push"}
    first = await post_upload(
        client, world.project.id, token, fields=fields, document=gzip.compress(SARIF, mtime=1)
    )
    run_id = first.json()["run_id"]
    [stored] = _incoming(_workspace_dir)
    original = stored.read_bytes()
    # The normalizer finishes between the two sends and adds its own codes.
    await update_row(
        db_factory,
        SecurityCheckRun,
        uuid.UUID(run_id),
        processing_status="failed",
        processing_failure_code="document_invalid",
        baseline_eligible=False,
        baseline_ineligible_reasons=["processing_failed"],
    )
    stored.unlink()

    again = await post_upload(
        client,
        world.project.id,
        token,
        fields={**fields, "trigger": "pull_request", "ref": "other"},
        document=gzip.compress(SARIF, mtime=2),
    )
    changed = await post_upload(
        client, world.project.id, token, fields=fields, document=OTHER_SARIF
    )

    assert again.status_code == 200, again.text
    assert again.json() == {
        **first.json(),
        "replayed": True,
        "processing_status": "failed",
    }
    body = _assert_problem(changed, 409, PROBLEMS + "run-key-conflict")
    assert body["run_id"] == run_id
    [run] = await runs_of(db_factory, world.project.id)
    assert (run.trigger, run.ref) == ("push", None)
    assert run.document_sha256 == hashlib.sha256(SARIF).hexdigest()
    assert _incoming(_workspace_dir) == [], "a resend or a conflict wrote a file"
    assert original


async def test_a_resend_of_a_run_just_removed_is_accepted_as_new(
    client, db_factory, world, monkeypatch
) -> None:
    """Retention can remove an old failed run between the lookup and the lock."""
    token = jwt_for(world.developer)
    fields = {"check_type": "sast", "run_key": "gone"}
    first = await post_upload(client, world.project.id, token, fields=fields)
    run_id = uuid.UUID(first.json()["run_id"])
    await update_row(
        db_factory,
        SecurityCheckRun,
        run_id,
        processing_status="failed",
        processing_failure_code=PROCESSING_FAILURE_SERVER_CODES[0],
        baseline_eligible=False,
        baseline_ineligible_reasons=["processing_failed"],
    )
    find = upload_service._find_by_run_key

    async def find_then_remove(*args, **kwargs):
        found = await find(*args, **kwargs)
        if found is not None:
            async with db_factory() as session:
                await session.execute(
                    delete(SecurityCheckRun).where(SecurityCheckRun.id == found.id)
                )
                await session.commit()
        return found

    monkeypatch.setattr(upload_service, "_find_by_run_key", find_then_remove)

    again = await post_upload(client, world.project.id, token, fields=fields)

    assert again.status_code == 202, again.text
    [run] = await runs_of(db_factory, world.project.id)
    assert str(run.id) == again.json()["run_id"] != str(run_id)
    assert run.processing_status == "queued"


async def test_run_key_is_scoped_to_project_and_check_type_and_optional(
    client, db_factory, world
) -> None:
    token = jwt_for(world.developer)
    for fields in (
        {"check_type": "sast", "run_key": "same"},
        {"check_type": "iac", "run_key": "same"},
        {"check_type": "sast"},
        {"check_type": "sast"},
    ):
        response = await post_upload(client, world.project.id, token, fields=fields)
        assert response.status_code == 202, response.text
    other = await post_upload(
        client,
        world.other_project.id,
        jwt_for(world.outsider),
        fields={"check_type": "sast", "run_key": "same"},
        document=OTHER_SARIF,
    )

    assert other.status_code == 202, other.text
    assert len(await runs_of(db_factory, world.project.id)) == 4


@pytest.mark.parametrize("same_document", [True, False])
async def test_two_uploads_racing_on_one_run_key_make_one_run(
    client, db_factory, world, monkeypatch, _workspace_dir, same_document
) -> None:
    """Both pass the lookup before either inserts, so the unique index decides."""
    arrived: list[None] = []
    both = asyncio.Event()
    original = assess_baseline

    async def meet(*args, **kwargs):
        arrived.append(None)
        if len(arrived) == 2:
            both.set()
        await asyncio.wait_for(both.wait(), 20)
        return await original(*args, **kwargs)

    monkeypatch.setattr(upload_service, "assess_baseline", meet)
    token = jwt_for(world.developer)
    fields = {"check_type": "sast", "run_key": "race"}

    first, second = await asyncio.gather(
        post_upload(client, world.project.id, token, fields=fields),
        post_upload(
            client,
            world.project.id,
            token,
            fields=fields,
            document=SARIF if same_document else OTHER_SARIF,
        ),
    )

    assert len(arrived) == 2, "the race was not set up"
    expected = [200, 202] if same_document else [202, 409]
    assert sorted([first.status_code, second.status_code]) == expected, (
        first.text,
        second.text,
    )
    [run] = await runs_of(db_factory, world.project.id)
    [stored] = _incoming(_workspace_dir)
    assert hashlib.sha256(gzip.decompress(stored.read_bytes())).hexdigest() == (run.document_sha256)


# ---------------------------------------------------------------------------
# Row and file stay together
# ---------------------------------------------------------------------------


async def test_a_failed_file_write_leaves_no_row(
    client, db_factory, world, monkeypatch, _workspace_dir
) -> None:
    def full(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("os.replace", full)

    response = await post_upload(client, world.project.id, jwt_for(world.developer))

    _assert_problem(response, 503, "about:blank")
    assert await runs_of(db_factory, world.project.id) == []
    assert _incoming(_workspace_dir) == [], "the temporary file was left behind"
    assert await rejections_of(db_factory, user_id=world.developer.id) == []


async def test_a_failed_commit_removes_the_file(
    client, db_factory, world, monkeypatch, _workspace_dir
) -> None:
    written: list[Path] = []
    original = upload_service._write_document

    def write_then_break(run_id, content):
        original(run_id, content)
        written.append(upload_service.incoming_document_path(run_id))

        async def broken_commit(self):
            raise RuntimeError("commit failed")

        monkeypatch.setattr("sqlalchemy.ext.asyncio.AsyncSession.commit", broken_commit)

    monkeypatch.setattr(upload_service, "_write_document", write_then_break)

    response = await post_upload(client, world.project.id, jwt_for(world.developer))
    monkeypatch.undo()

    assert response.status_code == 500, response.text
    assert written, "the failure was not injected after the write"
    assert not written[0].exists()
    assert await runs_of(db_factory, world.project.id) == []


# ---------------------------------------------------------------------------
# The body takes as long as the caller likes
# ---------------------------------------------------------------------------


async def test_no_database_connection_is_held_while_the_body_arrives(
    client_app, db_factory, world
) -> None:
    client, app = client_app
    held: list[int] = []

    async def look() -> None:
        held.append(app.state.engine.pool.checkedout())

    for token in ((await _key(db_factory, world))[1], jwt_for(world.developer)):
        probe = BodyProbe(build_body(), on_start=look)
        response = await post_upload(client, world.project.id, token, probe)
        assert response.status_code == 202, response.text

    assert held == [0, 0]


@pytest.mark.parametrize(
    ("change", "status", "type_"),
    [
        ("revoked", 401, "about:blank"),
        ("expired", 401, "about:blank"),
        ("narrowed", 403, "about:blank"),
        ("issuer-deactivated", 401, "about:blank"),
        ("demoted", 403, ROLE_TYPE),
        ("removed", 404, "about:blank"),
        ("project-deleted", 404, "about:blank"),
        ("archived", 409, PROBLEMS + "project-archived"),
    ],
)
async def test_access_is_judged_again_after_the_body(
    client, db_factory, world, _workspace_dir, change, status, type_
) -> None:
    # A project key is deleted with its project, which would answer 401 for
    # that reason; a team key survives and shows what the project check says.
    scoping: dict[str, Any] = (
        {"scope": "team", "team_id": world.team.id} if change == "project-deleted" else {}
    )
    key_id, token = await _key(db_factory, world, **scoping)

    async def meanwhile() -> None:
        if change == "revoked":
            await update_row(db_factory, APIKey, key_id, revoked_at=datetime.now(tz=UTC))
        elif change == "expired":
            await update_row(
                db_factory,
                APIKey,
                key_id,
                expires_at=datetime.now(tz=UTC) - timedelta(1),
            )
        elif change == "narrowed":
            await update_row(db_factory, APIKey, key_id, permission_breadth="read_only")
        elif change == "issuer-deactivated":
            await update_row(db_factory, User, world.developer.id, is_active=False)
        elif change == "archived":
            await update_row(
                db_factory, Project, world.project.id, archived_at=datetime.now(tz=UTC)
            )
        else:
            # Literal statements only: nothing here builds SQL from a value.
            statement = {
                "demoted": text("UPDATE memberships SET role='viewer' WHERE user_id=:u"),
                "removed": text("DELETE FROM memberships WHERE user_id=:u"),
                "project-deleted": text("DELETE FROM projects WHERE id=:p"),
            }[change]
            values = (
                {"p": world.project.id}
                if change == "project-deleted"
                else {"u": world.developer.id}
            )
            async with db_factory() as session:
                await session.execute(statement, values)
                await session.commit()

    probe = BodyProbe(build_body(), on_start=meanwhile)

    response = await post_upload(client, world.project.id, token, probe)

    assert probe.errors == []
    _assert_problem(response, status, type_)
    assert await runs_of(db_factory, world.project.id) == []
    assert _incoming(_workspace_dir) == []
    # A revoked or expired key leaves no record, and a deleted team key takes
    # nothing with it. A caller who lost sight of the project must not have it
    # named, although it was visible when the upload began.
    recorded = [
        (row.status_code, row.project_id)
        for row in await rejections_of(db_factory, api_key_id=key_id)
    ]
    expected: dict[str, list[tuple[int, uuid.UUID | None]]] = {
        "revoked": [],
        "expired": [],
        "narrowed": [(403, None)],
        "issuer-deactivated": [(401, None)],
        "demoted": [(403, world.project.id)],
        "removed": [(404, None)],
        "project-deleted": [(404, None)],
        "archived": [(409, world.project.id)],
    }
    assert recorded == expected[change]


async def test_a_jwt_user_deactivated_during_the_body_is_refused(client, db_factory, world) -> None:
    async def meanwhile() -> None:
        await update_row(db_factory, User, world.developer.id, is_active=False)

    probe = BodyProbe(build_body(), on_start=meanwhile)

    response = await post_upload(client, world.project.id, jwt_for(world.developer), probe)

    _assert_problem(response, 401, "about:blank")
    assert await runs_of(db_factory, world.project.id) == []


@pytest.mark.parametrize("change", ["revoked", "issuer-deactivated"])
async def test_the_second_judgement_ignores_objects_the_session_still_holds(
    db_factory, world, change
) -> None:
    """Over HTTP the earlier objects are usually garbage collected before the
    second judgement, which hides a missing identity-map reset. Hold them."""
    key_id, _ = await _key(db_factory, world)
    async with db_factory() as session:
        held_key = await session.get(APIKey, key_id)
        held_user = (
            await session.execute(
                select(User)
                .where(User.id == world.developer.id)
                .options(selectinload(User.memberships))
            )
        ).scalar_one()
        uploader = await uploader_for_key(session, held_key)
        assert uploader is not None
        await session.commit()
        if change == "revoked":
            await update_row(db_factory, APIKey, key_id, revoked_at=datetime.now(tz=UTC))
        else:
            await update_row(db_factory, User, world.developer.id, is_active=False)
        request = Request({"type": "http", "method": "POST", "headers": [], "path": "/"})

        with pytest.raises(HTTPException) as raised:
            await reauthenticate_uploader(request, session, uploader)

        assert raised.value.status_code == 401
        assert held_key is not None and held_user is not None


# ---------------------------------------------------------------------------
# Rate limit (order 5)
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("private_limits")
@pytest.mark.parametrize("principal", ["key", "jwt"])
async def test_rate_limit_answers_before_the_body_and_records_once_a_minute(
    client, db_factory, world, monkeypatch, principal
) -> None:
    monkeypatch.setattr(upload_service, "security_check_upload_rate_limit", lambda: "2/minute")
    if principal == "key":
        key_id, token = await _key(db_factory, world)
        who: dict[str, Any] = {"api_key_id": key_id}
    else:
        token, who = jwt_for(world.developer), {"user_id": world.developer.id}
    for _ in range(2):
        assert (await post_upload(client, world.project.id, token)).status_code == 202

    refused = []
    for _ in range(3):
        probe = BodyProbe(build_body())
        refused.append(await post_upload(client, world.project.id, token, probe))
        assert probe.served == 0

    for response in refused:
        _assert_problem(response, 429, PROBLEMS + "rate-limited")
        assert 1 <= int(response.headers["retry-after"]) <= 60
    [row] = await rejections_of(db_factory, **who)
    assert (row.status_code, row.rejected_count) == (429, 1)
    assert row.project_id == world.project.id
    # Another principal has its own budget.
    _, other = await _key(db_factory, world)
    assert (await post_upload(client, world.project.id, other)).status_code == 202


@pytest.mark.usefixtures("private_limits")
async def test_a_caller_who_cannot_upload_is_never_told_about_the_rate_limit(
    client, db_factory, world, monkeypatch
) -> None:
    monkeypatch.setattr(upload_service, "security_check_upload_rate_limit", lambda: "1/minute")
    for token, status in ((jwt_for(world.viewer), 403), (jwt_for(world.outsider), 404)):
        for _ in range(3):
            response = await post_upload(client, world.project.id, token)
            assert response.status_code == status, response.text


def test_the_application_counts_with_a_fixed_window_on_fail_open_redis() -> None:
    """What the tests with private limit counters stand in for."""
    from limits.strategies import FixedWindowRateLimiter

    from core.ratelimit import FailOpenRedisStorage, limiter

    assert type(limiter.limiter) is FixedWindowRateLimiter
    assert type(limiter.limiter.storage) is FailOpenRedisStorage


def test_the_default_budget_is_sixty_a_minute() -> None:
    from core.config import security_check_upload_rate_limit

    assert security_check_upload_rate_limit() == "60/minute"


def test_the_default_byte_limits() -> None:
    from core.config import (
        security_check_document_max_bytes,
        security_check_upload_max_bytes,
    )

    assert security_check_upload_max_bytes() == 10 * 1024 * 1024
    assert security_check_document_max_bytes() == 64 * 1024 * 1024


# ---------------------------------------------------------------------------
# Body refusals (orders 6 to 8), recorded against the project
# ---------------------------------------------------------------------------


async def test_declared_length_over_the_limit_is_refused_without_reading(
    client, db_factory, world, monkeypatch
) -> None:
    monkeypatch.setattr(api_module, "security_check_upload_max_bytes", lambda: 500)
    probe = BodyProbe(build_body())

    # Also not multipart: 413 comes before 415.
    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        probe,
        headers={"content-length": "501", "content-type": "application/json"},
    )

    body = _assert_problem(response, 413, PROBLEMS + "payload-too-large")
    assert (body["limit_name"], body["limit_bytes"]) == ("upload_bytes", 500)
    assert probe.served == 0


async def test_reading_stops_at_the_limit_when_nothing_was_declared(
    client, db_factory, world, monkeypatch
) -> None:
    monkeypatch.setattr(api_module, "security_check_upload_max_bytes", lambda: 2000)
    probe = BodyProbe(build_body(document=b'{"a":"' + b"x" * 100_000 + b'"}'), chunk=500)

    response = await post_upload(client, world.project.id, jwt_for(world.developer), probe)

    body = _assert_problem(response, 413, PROBLEMS + "payload-too-large")
    assert body["limit_name"] == "upload_bytes"
    assert probe.served <= 2500, "the body was drained past the limit"
    assert await runs_of(db_factory, world.project.id) == []


async def test_decompressed_limit_is_enforced_over_http(
    client, db_factory, world, monkeypatch
) -> None:
    monkeypatch.setattr(api_module, "security_check_document_max_bytes", lambda: 1000)
    document = gzip.compress(b'{"a":"' + b"x" * 5000 + b'"}')

    response = await post_upload(
        client, world.project.id, jwt_for(world.developer), document=document
    )

    body = _assert_problem(response, 413, PROBLEMS + "payload-too-large")
    assert body["limit_name"] == "document_bytes"


@pytest.mark.parametrize(
    ("kwargs", "status", "slug", "field"),
    [
        ({"content_type": "text/plain"}, 415, "unsupported-media-type", None),
        (
            {"fields": {"check_type": "sast", "trigger": "merge_request"}},
            422,
            "invalid-field",
            "trigger",
        ),
        ({"fields": {}}, 422, "multipart-order", None),
        (
            {"fields": [("check_type", "sast"), ("ref", "a"), ("ref", "b")]},
            422,
            "duplicate-field",
            "ref",
        ),
        (
            {"fields": [(f"x{i}", "1") for i in range(33)]},
            422,
            "too-many-parts",
            None,
        ),
        ({"document": b"[1]"}, 422, "not-json-object", None),
        ({"document": b'{"a":' + b"[" * 64}, 422, "nesting-too-deep", None),
        (
            {"fields": {"check_type": "sast", "future": "x" * 5000}},
            413,
            "payload-too-large",
            None,
        ),
    ],
)
async def test_body_refusals_are_problems_and_counted_on_the_project(
    client, db_factory, world, _workspace_dir, kwargs, status, slug, field
) -> None:
    key_id, token = await _key(db_factory, world)
    # Archived as well: content is judged before state.
    await update_row(db_factory, Project, world.project.id, archived_at=datetime.now(tz=UTC))

    response = await post_upload(client, world.project.id, token, **kwargs)

    body = _assert_problem(response, status, PROBLEMS + slug)
    assert body.get("field") == field
    [row] = await rejections_of(db_factory, api_key_id=key_id)
    assert (row.status_code, row.problem_type) == (status, PROBLEMS + slug)
    assert (row.project_id, row.user_id) == (world.project.id, None)
    assert await runs_of(db_factory, world.project.id) == []
    assert _incoming(_workspace_dir) == []


async def test_a_non_multipart_request_is_415(client, db_factory, world) -> None:
    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        headers={"content-type": "application/sarif+json"},
    )

    _assert_problem(response, 415, PROBLEMS + "unsupported-media-type")


async def test_the_document_is_never_logged(client, db_factory, world, capsys) -> None:
    marker = "SECRET-MARKER-7f3a"
    _, token = await _key(db_factory, world)
    for document in (f'{{"a":"{marker}"}}'.encode(), f"[{marker}]".encode()):
        await post_upload(
            client,
            world.project.id,
            token,
            fields={"check_type": "sast", "future": marker},
            document=document,
        )

    output = capsys.readouterr()
    assert "security_check.upload" in output.out + output.err, "no log was captured"
    assert marker not in output.out + output.err
    assert token.split("_", 2)[2] not in output.out + output.err


# ---------------------------------------------------------------------------
# Rejection records (spec 3.4)
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("one_hour_bucket")
@pytest.mark.parametrize("cause", ["deactivated", "deleted"])
async def test_invalid_issuer_401_is_counted_against_the_key(
    client, db_factory, world, cause
) -> None:
    key_id, token = await _key(db_factory, world)
    if cause == "deactivated":
        await update_row(db_factory, User, world.developer.id, is_active=False)
    else:
        await update_row(db_factory, APIKey, key_id, created_by_user_id=None)

    for _ in range(3):
        assert (await post_upload(client, world.project.id, token)).status_code == 401

    [row] = await rejections_of(db_factory, api_key_id=key_id)
    assert (row.status_code, row.problem_type, row.rejected_count) == (401, "about:blank", 3)
    assert (row.user_id, row.project_id) == (None, None)
    assert row.bucket_start == row.last_rejected_at.astimezone(UTC).replace(
        minute=0, second=0, microsecond=0
    )


@pytest.mark.parametrize("cause", ["expired", "revoked", "wrong-secret"])
async def test_expired_revoked_and_wrong_keys_leave_no_record(
    client, db_factory, world, cause
) -> None:
    key_id, token = await _key(db_factory, world)
    if cause == "expired":
        await update_row(db_factory, APIKey, key_id, expires_at=datetime.now(tz=UTC) - timedelta(1))
    elif cause == "revoked":
        await update_row(db_factory, APIKey, key_id, revoked_at=datetime.now(tz=UTC))
    else:
        token = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")

    assert (await post_upload(client, world.project.id, token)).status_code == 401

    assert await rejections_of(db_factory, api_key_id=key_id) == []


@pytest.mark.usefixtures("one_hour_bucket")
async def test_read_only_403_is_counted_without_a_project(client, db_factory, world) -> None:
    key_id, token = await _key(db_factory, world, breadth="read_only")

    for _ in range(2):
        assert (await post_upload(client, world.project.id, token)).status_code == 403

    [row] = await rejections_of(db_factory, api_key_id=key_id)
    assert (row.status_code, row.rejected_count, row.project_id) == (403, 2, None)


@pytest.mark.usefixtures("one_hour_bucket")
async def test_a_hidden_404_never_records_the_project_asked_for(client, db_factory, world) -> None:
    key_id, token = await _key(db_factory, world)
    await post_upload(client, world.other_project.id, token)
    await post_upload(client, uuid.uuid4(), token)
    await post_upload(client, world.project.id, jwt_for(world.outsider))

    [by_key] = await rejections_of(db_factory, api_key_id=key_id)
    [by_user] = await rejections_of(db_factory, user_id=world.outsider.id)
    assert (by_key.status_code, by_key.project_id, by_key.rejected_count) == (404, None, 2)
    assert (by_user.status_code, by_user.project_id, by_user.api_key_id) == (404, None, None)


async def test_role_and_state_refusals_name_the_visible_project(client, db_factory, world) -> None:
    await post_upload(client, world.project.id, jwt_for(world.viewer))
    token = jwt_for(world.developer)
    fields = {"check_type": "sast", "run_key": "k"}
    await post_upload(client, world.project.id, token, fields=fields)
    await post_upload(client, world.project.id, token, fields=fields, document=OTHER_SARIF)
    await update_row(db_factory, Project, world.project.id, archived_at=datetime.now(tz=UTC))
    await post_upload(client, world.project.id, token)

    [role] = await rejections_of(db_factory, user_id=world.viewer.id)
    states = await rejections_of(db_factory, user_id=world.developer.id)
    assert (role.status_code, role.problem_type, role.project_id) == (
        403,
        ROLE_TYPE,
        world.project.id,
    )
    # Two kinds of 409 are two rows.
    assert sorted(row.problem_type for row in states) == [
        PROBLEMS + "project-archived",
        PROBLEMS + "run-key-conflict",
    ]
    assert {row.project_id for row in states} == {world.project.id}


async def test_a_new_hour_starts_a_new_row(db_factory, world) -> None:
    async with db_factory() as session:
        await record_upload_rejection(
            session,
            api_key_id=None,
            user_id=world.developer.id,
            project_id=None,
            status_code=422,
            problem_type="p",
        )
        await session.execute(
            text(
                "UPDATE security_check_upload_rejections SET bucket_start = "
                "bucket_start - interval '1 hour' WHERE user_id = :u"
            ),
            {"u": world.developer.id},
        )
        await session.commit()
        await record_upload_rejection(
            session,
            api_key_id=None,
            user_id=world.developer.id,
            project_id=None,
            status_code=422,
            problem_type="p",
        )

    rows = await rejections_of(db_factory, user_id=world.developer.id)
    assert [row.rejected_count for row in rows] == [1, 1]


@pytest.mark.parametrize("status", [401, 404])
async def test_the_recorder_itself_drops_the_project_for_hidden_statuses(
    db_factory, world, status
) -> None:
    async with db_factory() as session:
        await record_upload_rejection(
            session,
            api_key_id=None,
            user_id=world.developer.id,
            project_id=world.project.id,
            status_code=status,
            problem_type="about:blank",
        )

    [row] = await rejections_of(db_factory, user_id=world.developer.id)
    assert row.project_id is None


async def test_the_recorder_commits_nothing_else_and_never_raises(db_factory, world) -> None:
    async with db_factory() as session:
        project = await session.get(Project, world.project.id)
        project.name = "must not be committed"
        await record_upload_rejection(
            session,
            api_key_id=None,
            user_id=world.developer.id,
            project_id=None,
            status_code=422,
            problem_type="p",
        )
        # A principal that does not exist violates the foreign key.
        await record_upload_rejection(
            session,
            api_key_id=None,
            user_id=uuid.uuid4(),
            project_id=None,
            status_code=422,
            problem_type="p",
        )

    async with db_factory() as session:
        assert (await session.get(Project, world.project.id)).name == world.project.name
    assert len(await rejections_of(db_factory, user_id=world.developer.id)) == 1


async def test_rejection_rows_are_not_audited_even_through_the_orm(
    client_app, db_factory, world
) -> None:
    """The exclusion matters when someone writes a counter with ``add``."""
    from core.db import _ensure_state

    factory = _ensure_state(client_app[1])
    async with factory() as session:
        now = datetime.now(tz=UTC)
        row = SecurityCheckUploadRejection(
            user_id=world.developer.id,
            status_code=422,
            problem_type="orm",
            bucket_start=now.replace(minute=0, second=0, microsecond=0),
            last_rejected_at=now,
        )
        session.add(row)
        await session.commit()
        row.rejected_count = 2
        await session.commit()
        row_id = str(row.id)

    async with db_factory() as session:
        audited = await session.scalar(
            # This row only: audit rows cannot be deleted, so older runs against
            # the same database may have left some.
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.target_table == "security_check_upload_rejections",
                (AuditLog.target_id == row_id)
                | (AuditLog.diff["problem_type"].astext == "orm")
                & (AuditLog.diff["user_id"].astext == str(world.developer.id)),
            )
        )
    assert audited == 0


async def test_a_credential_in_ci_run_url_would_not_reach_the_audit_log(
    client_app, db_factory, world
) -> None:
    """Second layer: the parser refuses userinfo, the audit writer strips it."""
    from core.db import _ensure_state

    factory = _ensure_state(client_app[1])
    async with factory() as session:
        run = SecurityCheckRun(
            project_id=world.project.id,
            check_type="sast",
            source="sarif_upload",
            document_sha256="0" * 64,
            document_bytes=1,
            ci_run_url="https://user:hunter2@ci.example.com/1",
        )
        session.add(run)
        await session.commit()
        run_id = str(run.id)

    async with db_factory() as session:
        diff = await session.scalar(select(AuditLog.diff).where(AuditLog.target_id == run_id))
    assert "ci.example.com" in diff["ci_run_url"]
    assert "hunter2" not in diff["ci_run_url"]


async def test_headers_of_a_refused_request_are_not_stored(db_factory) -> None:
    columns = {c.name for c in SecurityCheckUploadRejection.__table__.columns}
    assert columns == {
        "id",
        "api_key_id",
        "user_id",
        "project_id",
        "status_code",
        "problem_type",
        "bucket_start",
        "rejected_count",
        "last_rejected_at",
    }
    assert multipart_headers("x")["authorization"] == "Bearer x"
