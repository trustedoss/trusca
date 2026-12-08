"""
The upload APIs judge the caller before they read the body.

The ingress lets large bodies through on these paths, so a caller who may not
upload must be refused with the body still unread. The refusals keep the
endpoint's own status codes, and the caller is judged again once the body has
arrived.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, text

from core.security import create_access_token
from models import Membership, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

#: path suffix -> (form field, lowest role that may upload)
UPLOADS = {
    "sbom-ingest": ("sbom", "developer"),
    "source-archive": ("upload", "developer"),
    "vex/import": ("upload", "group_admin"),
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _factory() -> Any:
    from core.db import _ensure_state
    from main import app

    return _ensure_state(app)


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=None)}"}


async def _seed(role: str, *, archived: bool = False) -> tuple[User, uuid.UUID]:
    async with _factory()() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        if role == "outsider":
            other = await make_team(session, organization=org)
            await make_membership(session, user=user, team=other, role="group_admin")
        else:
            await make_membership(session, user=user, team=team, role=role)
        project = await make_project(session, team=team)
        if archived:
            project.archived_at = datetime.now(tz=UTC)
            await session.commit()
        return user, project.id


async def _post(
    client: AsyncClient,
    path: str,
    headers: dict[str, str],
    chunks: AsyncIterator[bytes],
) -> Any:
    return await client.post(
        path,
        headers={"Content-Type": "multipart/form-data; boundary=x", **headers},
        content=chunks,
    )


@pytest.mark.parametrize(
    ("upload", "caller", "expected"),
    [
        ("sbom-ingest", "anonymous", 401),
        ("sbom-ingest", "bad-token", 401),
        ("sbom-ingest", "bad-api-key", 401),
        ("sbom-ingest", "outsider", 403),
        ("sbom-ingest", "unknown-project", 404),
        ("sbom-ingest", "archived", 409),
        ("source-archive", "anonymous", 401),
        ("source-archive", "bad-token", 401),
        ("source-archive", "outsider", 404),
        ("source-archive", "unknown-project", 404),
        ("vex/import", "anonymous", 401),
        ("vex/import", "bad-token", 401),
        ("vex/import", "outsider", 404),
        ("vex/import", "unknown-project", 404),
        ("vex/import", "developer", 403),
    ],
)
async def test_refused_caller_body_is_not_read(
    client: AsyncClient, upload: str, caller: str, expected: int
) -> None:
    headers: dict[str, str] = {}
    project_id = uuid.uuid4()
    if caller == "bad-token":
        headers = {"Authorization": "Bearer not-a-token"}
    elif caller == "bad-api-key":
        headers = {"Authorization": "Bearer tos_00000000_notakey"}
    elif caller != "anonymous":
        role = {"outsider": "outsider", "developer": "developer"}.get(caller, "group_admin")
        user, seeded = await _seed(role, archived=caller == "archived")
        headers = _bearer(user)
        if caller != "unknown-project":
            project_id = seeded
    read: list[bool] = []

    async def body() -> AsyncIterator[bytes]:
        read.append(True)
        yield b"x" * (8 * 1024 * 1024)

    response = await _post(client, f"/v1/projects/{project_id}/{upload}", headers, body())

    assert response.status_code == expected, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert read == []


@pytest.mark.parametrize("upload", UPLOADS)
async def test_permission_is_judged_again_after_the_body(
    client: AsyncClient, upload: str
) -> None:
    """Access withdrawn while the body arrives does not get the upload in, and
    no transaction stays open meanwhile."""
    field, role = UPLOADS[upload]
    user, project_id = await _seed(role)
    idle_in_transaction: list[int] = []

    async def body() -> AsyncIterator[bytes]:
        async with _factory()() as session:
            idle_in_transaction.append(
                await session.scalar(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE datname = current_database() "
                        "AND state = 'idle in transaction'"
                    )
                )
            )
            await session.execute(delete(Membership).where(Membership.user_id == user.id))
            await session.commit()
        yield (
            f'--x\r\nContent-Disposition: form-data; name="{field}"; '
            'filename="a.zip"\r\nContent-Type: application/zip\r\n\r\n'
        ).encode()
        yield b"PK\x03\x04\r\n--x--\r\n"

    response = await _post(
        client, f"/v1/projects/{project_id}/{upload}", _bearer(user), body()
    )

    assert idle_in_transaction == [0]
    assert response.status_code == (403 if upload == "sbom-ingest" else 404), response.text


@pytest.mark.parametrize(
    ("upload", "variable"),
    [
        ("sbom-ingest", "SBOM_INGEST_MAX_BYTES"),
        ("source-archive", "SOURCE_ARCHIVE_MAX_BYTES"),
        ("vex/import", "VEX_IMPORT_MAX_BYTES"),
    ],
)
async def test_body_without_a_length_stops_at_the_cap(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    upload: str,
    variable: str,
) -> None:
    monkeypatch.setenv(variable, "1024")
    field, role = UPLOADS[upload]
    user, project_id = await _seed(role)
    sent: list[int] = []

    async def body() -> AsyncIterator[bytes]:
        yield (
            f'--x\r\nContent-Disposition: form-data; name="{field}"; '
            'filename="a.zip"\r\n\r\n'
        ).encode()
        for _ in range(32):
            sent.append(1)
            yield b"x" * (512 * 1024)
        yield b"\r\n--x--\r\n"

    response = await _post(
        client, f"/v1/projects/{project_id}/{upload}", _bearer(user), body()
    )

    assert response.status_code == 413, response.text
    assert len(sent) < 8


@pytest.mark.parametrize("allowed", [True, False])
async def test_sbom_ingest_spends_the_rate_limit_once_per_request(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, allowed: bool
) -> None:
    """Refused or not, each request counts once, and past the limit the body is
    not read."""
    monkeypatch.setenv("SCAN_TRIGGER_RATE_LIMIT", "2/minute")
    user, project_id = await _seed("developer" if allowed else "outsider")
    path = f"/v1/projects/{project_id}/sbom-ingest"
    statuses: list[int] = []
    read: list[int] = []

    async def body() -> AsyncIterator[bytes]:
        read.append(len(statuses))
        yield b"--x--\r\n"

    for _ in range(3):
        statuses.append((await _post(client, path, _bearer(user), body())).status_code)

    first = 422 if allowed else 403
    assert statuses == [first, first, 429]
    assert read == ([0, 1] if allowed else [])
