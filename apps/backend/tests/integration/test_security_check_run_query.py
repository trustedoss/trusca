# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``GET /v1/security-check-runs/{run_id}`` (upload contract 1 and 3.1).

Who may read a run, crossed with the state the run and its project are in: a
refusal is the same 404 in every state (hardening rule 1).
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
from httpx import AsyncClient, Response
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import async_sessionmaker

import api.v1.security_checks as api_module
from core.security import hash_password
from models import APIKey, Membership, Project, User
from schemas.security_check import SecurityCheckRunRead
from services import security_check_ingest_service as service
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_project, make_team, make_user
from tests._security_check_ingest import ingest_async
from tests._security_check_upload import (
    issue_key,
    jwt_for,
    post_upload,
    rejections_of,
    update_row,
    upload_client,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

DATA = (fx.FIXTURES / fx.SEMGREP).read_bytes()
NOT_FOUND = {
    "type": "about:blank",
    "title": "Run Not Found",
    "status": 404,
    "detail": "security check run not found",
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", lambda *_a: True)
    return tmp_path


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    async with upload_client() as (instance, _app):
        yield instance


@dataclass
class World:
    team: Any
    project: Any
    people: dict[str, User]
    key_id: uuid.UUID
    token: str


@functools.cache
def _one_password_hash() -> str:
    return hash_password("Sup3rSecret!nobody-signs-in-here")


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch) -> World:
    # Seven people per test, and none of them signs in with a password: every
    # request carries a token or an API key. One bcrypt hash (cost 12) serves
    # the module instead of seven per test.
    monkeypatch.setattr("tests._helpers.hash_password", lambda _plain: _one_password_hash())
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        other = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        people = {}
        for name, role, where in (
            ("viewer", "viewer", team),
            ("developer", "developer", team),
            ("group_admin", "group_admin", team),
            ("outsider", "group_admin", other),
            ("uploader", "developer", team),
        ):
            user = await make_user(session)
            await make_membership(session, user=user, team=where, role=role)
            people[name] = user
        people["nobody"] = await make_user(session)
        people["super_admin"] = await make_user(session, is_superuser=True)
    key_id, token = await issue_key(
        db_factory, issuer=people["uploader"], project_id=project.id
    )
    return World(team=team, project=project, people=people, key_id=key_id, token=token)


async def upload(client: AsyncClient, world: World, token: str | None = None) -> uuid.UUID:
    response = await post_upload(
        client,
        world.project.id,
        token or world.token,
        fields={"check_type": "sast", "ref": "main"},
        document=gzip.compress(DATA),
    )
    assert response.status_code == 202, response.text
    return uuid.UUID(response.json()["run_id"])


async def get(client: AsyncClient, run_id: uuid.UUID, token: str | None) -> Response:
    headers = {} if token is None else {"authorization": f"Bearer {token}"}
    return await client.get(f"/v1/security-check-runs/{run_id}", headers=headers)


STATES = ("queued", "processing", "completed", "failed", "project-archived")


async def put_in_state(db_factory: Any, world: World, run_id: uuid.UUID, state: str) -> None:
    if state == "completed":
        await ingest_async(run_id)
    elif state == "failed":
        await asyncio.to_thread(service.fail_run, run_id, "storage_error")
    elif state == "processing":
        await asyncio.to_thread(service.claim_run, run_id)
    elif state == "project-archived":
        await update_row(db_factory, Project, world.project.id, archived_at=datetime.now(tz=UTC))


async def _other_key(db_factory: Any, world: World) -> str:
    _, token = await issue_key(
        db_factory, issuer=world.people["uploader"], project_id=world.project.id
    )
    return token


async def _other_project_key(db_factory: Any, world: World) -> str:
    async with db_factory() as session:
        project = await make_project(session, team=await session.get(
            type(world.team), world.team.id))
    _, token = await issue_key(
        db_factory, issuer=world.people["group_admin"], project_id=project.id
    )
    return token


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize(
    "caller", ["viewer", "developer", "group_admin", "super_admin", "uploading-key"]
)
async def test_who_may_read_in_every_state(client, db_factory, world, caller, state) -> None:
    run_id = await upload(client, world)
    await put_in_state(db_factory, world, run_id, state)
    token = world.token if caller == "uploading-key" else jwt_for(world.people[caller])

    response = await get(client, run_id, token)

    assert response.status_code == 200, response.text
    expected = "queued" if state == "project-archived" else state
    assert response.json()["processing_status"] == expected


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize(
    "caller",
    ["outsider", "nobody", "another-key-of-the-project", "another-projects-key"],
)
async def test_a_refusal_is_the_same_404_in_every_state(
    client, db_factory, world, caller, state
) -> None:
    run_id = await upload(client, world)
    if caller == "another-key-of-the-project":
        token = await _other_key(db_factory, world)
    elif caller == "another-projects-key":
        token = await _other_project_key(db_factory, world)
    else:
        token = jwt_for(world.people[caller])
    await put_in_state(db_factory, world, run_id, state)
    missing_id = uuid.uuid4()

    refused = await get(client, run_id, token)
    missing = await get(client, missing_id, token)

    for response, asked in ((refused, run_id), (missing, missing_id)):
        assert response.status_code == 404, response.text
        assert response.headers["content-type"].startswith("application/problem+json")
        body = response.json()
        assert body.pop("instance") == f"/v1/security-check-runs/{asked}"
        assert {k: v for k, v in body.items() if k in NOT_FOUND} == NOT_FOUND
        assert set(body) == set(NOT_FOUND)


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ("issuer-removed-from-team", 404),
        ("issuer-demoted-to-viewer", 200),
        ("key-narrowed-read-only", 200),
        ("key-revoked", 401),
        ("key-expired", 401),
        ("issuer-deactivated", 401),
    ],
)
async def test_the_uploading_key_is_judged_as_it_is_now(
    client, db_factory, world, change, expected
) -> None:
    run_id = await upload(client, world)
    uploader = world.people["uploader"]
    async with db_factory() as session:
        if change == "issuer-removed-from-team":
            await session.execute(delete(Membership).where(Membership.user_id == uploader.id))
        elif change == "issuer-demoted-to-viewer":
            await session.execute(
                update(Membership).where(Membership.user_id == uploader.id).values(role="viewer")
            )
        elif change == "key-narrowed-read-only":
            await session.execute(
                update(APIKey)
                .where(APIKey.id == world.key_id)
                .values(permission_breadth="read_only")
            )
        elif change == "key-revoked":
            await session.execute(
                update(APIKey)
                .where(APIKey.id == world.key_id)
                .values(revoked_at=datetime.now(tz=UTC))
            )
        elif change == "key-expired":
            await session.execute(
                update(APIKey)
                .where(APIKey.id == world.key_id)
                .values(expires_at=datetime.now(tz=UTC) - timedelta(minutes=1))
            )
        else:
            await session.execute(
                update(User).where(User.id == uploader.id).values(is_active=False)
            )
        await session.commit()

    response = await get(client, run_id, world.token)

    assert response.status_code == expected, response.text


@pytest.mark.parametrize("token", [None, "nonsense", "tos_nonexistent_secret"])
async def test_without_a_valid_credential_it_is_401(client, world, token) -> None:
    run_id = await upload(client, world)

    for asked in (run_id, uuid.uuid4()):
        response = await get(client, asked, token)
        assert response.status_code == 401, response.text


async def test_reading_records_no_upload_rejection(client, db_factory, world) -> None:
    run_id = await upload(client, world)
    await update_row(db_factory, User, world.people["uploader"].id, is_active=False)

    assert (await get(client, run_id, world.token)).status_code == 401

    assert await rejections_of(db_factory, api_key_id=world.key_id) == []


async def test_a_queued_run_has_no_verdict_yet(client, world) -> None:
    run_id = await upload(client, world)

    body = (await get(client, run_id, world.token)).json()

    assert set(body) == set(SecurityCheckRunRead.model_fields)
    assert body == {
        "contract_version": 1,
        "run_id": str(run_id),
        "replayed": False,
        "processing_status": "queued",
        "baseline_designated": False,
        "baseline_ineligible_reasons": ["not_designated_key"],
        "ignored_fields": [],
        "status_url": f"/v1/security-check-runs/{run_id}",
        "processing_error": None,
        "baseline_eligible": None,
        **{f"{s}_count": 0 for s in ("critical", "high", "medium", "low", "info", "unknown")},
        "result_count": 0,
        "tool_notification_count": 0,
    }


async def test_a_completed_run_reports_counts_and_processing_codes(client, world) -> None:
    from tests._security_check_ingest import get_run

    document = fx.load(fx.SEMGREP_PARSE_ERROR)
    document["runs"][0]["invocations"][0]["executionSuccessful"] = False
    response = await post_upload(
        client, world.project.id, world.token, fields={"check_type": "sast"},
        document=fx.encode(document),
    )
    run_id = uuid.UUID(response.json()["run_id"])
    await ingest_async(run_id)

    body = (await get(client, run_id, world.token)).json()

    run = get_run(run_id)
    assert body["baseline_eligible"] is False
    assert body["baseline_ineligible_reasons"] == [
        "not_designated_key",
        "tool_execution_failed",
    ]
    assert body["tool_notification_count"] == run.tool_notification_count > 0
    assert body["result_count"] == run.result_count
    for severity in ("critical", "high", "medium", "low", "info", "unknown"):
        assert body[f"{severity}_count"] == getattr(run, f"{severity}_count")


async def test_a_failed_run_says_why(client, world) -> None:
    response = await post_upload(
        client, world.project.id, world.token, fields={"check_type": "sast"},
        document=b'{"version": "9", "runs": []}',
    )
    run_id = uuid.UUID(response.json()["run_id"])
    await ingest_async(run_id)

    body = (await get(client, run_id, world.token)).json()

    assert body["processing_status"] == "failed"
    assert body["processing_error"] == "Only SARIF 2.1.0 is supported."
    assert body["baseline_eligible"] is False
    assert body["baseline_ineligible_reasons"] == ["not_designated_key", "processing_failed"]
