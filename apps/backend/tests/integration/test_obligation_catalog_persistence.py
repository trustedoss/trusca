"""The read endpoints that fill the obligation catalog must commit what they fill.

``GET /v1/projects/{id}/obligations``, ``GET /v1/projects/{id}/compliance``
and ``GET /v1/projects/{id}/notice`` call ``sync_catalog_obligations`` to insert
catalog obligation rows for the licenses a scan observed. The request session
from ``core.db.get_db`` closes without committing, so before the fix the rows
were rolled back at the end of the request: the list named obligation ids that
did not exist and the drawer for them answered 404.

Each test drives the real route, then reads the rows back through a session on
a separate engine (a different connection than the app's), and for the two
lists opens the drawer for every id the list returned. The public read-only
demo is covered too: the NOTICE route commits elsewhere only outside the demo,
so with ``DEMO_READ_ONLY`` on it depends on this fix alone.

The catalog lookup is pointed at a license created per test, so the rows under
test can only come from this request and never from an earlier run.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine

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

pytestmark = pytest.mark.integration

_CATALOG_KINDS = ("attribution", "patent")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def app():
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture(params=[False, True], ids=["normal", "demo-read-only"])
def demo_mode(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> bool:
    monkeypatch.setenv("DEMO_READ_ONLY", "true" if request.param else "false")
    return bool(request.param)


def _bearer_for(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}


def _app_factory(client: AsyncClient) -> Any:
    from core.db import _ensure_state

    return _ensure_state(client._transport.app)  # type: ignore[attr-defined]


async def _seed(client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A member, a project with one succeeded scan, and one license the scan
    observed whose SPDX id the catalog answers for, with no obligation rows."""
    from models import Component, ComponentVersion, License, LicenseFinding

    factory = _app_factory(client)
    suffix = uuid.uuid4().hex[:10]
    spdx_id = f"LicenseRef-persist-{suffix}"
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="developer")
        project = await make_project(session, team=team)
        scan = await make_scan(session, project=project, status="succeeded")
        project.latest_scan_id = scan.id
        project.updated_at = datetime.now(tz=UTC)

        component = Component(
            purl=f"pkg:npm/persist-{suffix}", package_type="npm", name=f"persist-{suffix}"
        )
        lic = License(spdx_id=spdx_id, name=f"Persist {suffix}", category="allowed")
        session.add_all([component, lic])
        await session.flush()
        cv = ComponentVersion(
            component_id=component.id,
            version="1.0.0",
            purl_with_version=f"pkg:npm/persist-{suffix}@1.0.0",
        )
        session.add(cv)
        await session.flush()
        session.add(
            LicenseFinding(
                scan_id=scan.id,
                component_version_id=cv.id,
                license_id=lic.id,
                kind="concluded",
                source_path=f"path/{suffix}",
                raw_data={},
            )
        )
        await session.commit()
        seeded = {
            "user": user,
            "project_id": project.id,
            "license_id": lic.id,
        }

    from services.obligation_catalog import obligations_for as real_obligations_for

    def _catalog(spdx: str | None, *, reference_url: str | None = None):
        if spdx == spdx_id:
            return [(kind, f"{kind} obligation for {spdx_id}", None) for kind in _CATALOG_KINDS]
        return real_obligations_for(spdx, reference_url=reference_url)

    # ``obligation_service`` imported the name, so patch it where it is looked up.
    monkeypatch.setattr("services.obligation_service.obligations_for", _catalog)
    return seeded


async def _persisted_obligations(license_id: uuid.UUID) -> dict[str, uuid.UUID]:
    """Read the license's obligation rows on a connection the app never used."""
    from core.config import database_url
    from models import Obligation

    engine = create_async_engine(database_url())
    try:
        async with engine.connect() as conn:
            rows = (
                await conn.execute(
                    select(Obligation.kind, Obligation.id).where(
                        Obligation.license_id == license_id
                    )
                )
            ).all()
    finally:
        await engine.dispose()
    return {kind: ob_id for kind, ob_id in rows}


async def _assert_drawers_open(client: AsyncClient, seeded: dict[str, Any], ids: list[str]) -> None:
    assert len(ids) == len(_CATALOG_KINDS), ids
    for ob_id in ids:
        response = await client.get(
            f"/v1/projects/{seeded['project_id']}/obligations/{ob_id}",
            headers=_bearer_for(seeded["user"]),
        )
        assert response.status_code == 200, response.text


async def test_obligation_list_commits_catalog_rows(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, demo_mode: bool
) -> None:
    seeded = await _seed(client, monkeypatch)
    assert await _persisted_obligations(seeded["license_id"]) == {}

    response = await client.get(
        f"/v1/projects/{seeded['project_id']}/obligations",
        headers=_bearer_for(seeded["user"]),
    )
    assert response.status_code == 200, response.text
    ids = [item["id"] for item in response.json()["items"]]

    persisted = await _persisted_obligations(seeded["license_id"])
    assert set(persisted) == set(_CATALOG_KINDS)
    assert sorted(ids) == sorted(str(ob_id) for ob_id in persisted.values())
    await _assert_drawers_open(client, seeded, ids)


async def test_compliance_list_commits_catalog_rows(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, demo_mode: bool
) -> None:
    seeded = await _seed(client, monkeypatch)

    response = await client.get(
        f"/v1/projects/{seeded['project_id']}/compliance",
        params={"has_obligations": "true"},
        headers=_bearer_for(seeded["user"]),
    )
    assert response.status_code == 200, response.text
    ids = [ob["obligation_id"] for item in response.json()["items"] for ob in item["obligations"]]

    persisted = await _persisted_obligations(seeded["license_id"])
    assert set(persisted) == set(_CATALOG_KINDS)
    assert sorted(ids) == sorted(str(ob_id) for ob_id in persisted.values())
    await _assert_drawers_open(client, seeded, ids)


async def test_notice_commits_catalog_rows(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, demo_mode: bool
) -> None:
    seeded = await _seed(client, monkeypatch)

    response = await client.get(
        f"/v1/projects/{seeded['project_id']}/notice",
        headers=_bearer_for(seeded["user"]),
    )
    assert response.status_code == 200, response.text
    assert response.headers["X-Notice-Obligation-Count"] == str(len(_CATALOG_KINDS))

    persisted = await _persisted_obligations(seeded["license_id"])
    assert set(persisted) == set(_CATALOG_KINDS)


async def test_concurrent_first_reads_insert_each_row_once(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two requests racing to fill the same scan both succeed and agree."""
    seeded = await _seed(client, monkeypatch)
    url = f"/v1/projects/{seeded['project_id']}/obligations"
    headers = _bearer_for(seeded["user"])

    first, second = await asyncio.gather(
        client.get(url, headers=headers), client.get(url, headers=headers)
    )
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text

    persisted = await _persisted_obligations(seeded["license_id"])
    assert set(persisted) == set(_CATALOG_KINDS)
    expected = sorted(str(ob_id) for ob_id in persisted.values())
    assert sorted(item["id"] for item in first.json()["items"]) == expected
    assert sorted(item["id"] for item in second.json()["items"]) == expected
