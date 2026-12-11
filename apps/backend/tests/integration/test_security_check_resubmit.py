# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Resending a ``run_key`` after the run failed, through the route and the task.

A run that failed because of the server is queued again by the same document;
one that failed because of the document is answered as it is. Lifecycle
sequences (upload, fail, resend, complete) are what this file is about
(hardening rule 5).
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import and_, delete
from sqlalchemy.ext.asyncio import async_sessionmaker

import api.v1.security_checks as api_module
import services.security_check_upload_service as upload_service
from models import APIKey, AuditLog, ProjectSecurityCheckBaselineKey, SecurityCheckRun, User
from models.security_check_vocab import (
    PROCESSING_FAILURE_DOCUMENT_CODES,
    PROCESSING_FAILURE_SERVER_CODES,
)
from services import security_check_files as files
from services import security_check_ingest_service as service
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_organization, make_project, make_team, make_user
from tests._security_check_ingest import (
    get_run,
    ingest_async,
    original_exists,
    results_of,
    set_run,
)
from tests._security_check_upload import (
    PROBLEMS,
    designate,
    issue_key,
    post_upload,
    runs_of,
    update_row,
    upload_client,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

DATA = (fx.FIXTURES / fx.SEMGREP).read_bytes()
OTHER_DATA = (fx.FIXTURES / fx.SEMGREP_SHIFT).read_bytes()
FIELDS = {"check_type": "sast", "run_key": "k1", "trigger": "push"}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    return tmp_path


@pytest.fixture(autouse=True)
def dispatched(monkeypatch: pytest.MonkeyPatch) -> list[tuple[uuid.UUID, str]]:
    sent: list[tuple[uuid.UUID, str]] = []

    def capture(run_id: uuid.UUID, task_id: str) -> bool:
        sent.append((run_id, task_id))
        return True

    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", capture)
    return sent


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    async with upload_client() as (instance, _app):
        yield instance


@dataclass
class World:
    project: Any
    admin: User
    key_id: uuid.UUID
    token: str


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> World:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        admin = await make_user(session)
        await make_membership(session, user=admin, team=team, role="group_admin")
    key_id, token = await issue_key(
        db_factory, issuer=admin, scope="project", project_id=project.id
    )
    return World(project=project, admin=admin, key_id=key_id, token=token)


async def send(
    client: AsyncClient, world: World, data: bytes = DATA, **fields: str
) -> Response:
    return await post_upload(
        client,
        world.project.id,
        world.token,
        fields={**FIELDS, **fields},
        document=gzip.compress(data),
    )


async def failed_with(
    client: AsyncClient, world: World, db_factory: Any, code: str
) -> uuid.UUID:
    """Upload, then put the run where a failure of ``code`` leaves it."""
    response = await send(client, world)
    assert response.status_code == 202, response.text
    run_id = uuid.UUID(response.json()["run_id"])
    run = get_run(run_id)
    await asyncio.to_thread(service.fail_run, run_id, code, message="why")
    assert get_run(run_id).processing_failure_code == code
    assert not original_exists(run_id)
    assert run.received_at is not None
    return run_id


# ---------------------------------------------------------------------------
# Which failures are queued again
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("code", PROCESSING_FAILURE_SERVER_CODES)
async def test_a_server_side_failure_is_queued_again(
    client, db_factory, world, dispatched, code
) -> None:
    run_id = await failed_with(client, world, db_factory, code)
    # An attempt counter and a start time, as a processed run has.
    set_run(run_id, processing_attempts=3, processing_started_at=datetime.now(tz=UTC))
    before = get_run(run_id)
    dispatched.clear()

    again = await send(
        client, world, ref="another", commit_sha="b" * 40, trigger="schedule",
        executed_at="2026-01-01T00:00:00Z",
    )

    assert again.status_code == 202, again.text
    assert again.json()["run_id"] == str(run_id)
    assert again.json()["replayed"] is False
    assert again.json()["processing_status"] == "queued"
    [run] = await runs_of(db_factory, world.project.id)
    assert run.id == run_id
    assert (run.processing_status, run.processing_attempts) == ("queued", 0)
    assert (
        run.processing_started_at,
        run.processing_error,
        run.processing_failure_code,
        run.baseline_eligible,
        run.document_path,
    ) == (None, None, None, None, None)
    assert run.baseline_ineligible_reasons == ["not_designated_key"]
    # The order key does not move, and the resend's own fields are not used.
    assert run.received_at == before.received_at
    assert (run.ref, run.commit_sha, run.trigger, run.executed_at) == (
        None,
        None,
        "push",
        None,
    )
    assert run.ingest_task_id != before.ingest_task_id
    assert run.updated_at > before.updated_at
    assert dispatched == [(run_id, run.ingest_task_id)]
    stored = files.incoming_document_path(run_id)
    assert gzip.decompress(stored.read_bytes()) == DATA


@pytest.mark.parametrize("code", PROCESSING_FAILURE_DOCUMENT_CODES)
async def test_a_failure_of_the_document_is_replayed_as_it_is(
    client, db_factory, world, dispatched, code
) -> None:
    run_id = await failed_with(client, world, db_factory, code)
    before = get_run(run_id)
    dispatched.clear()

    again = await send(client, world)

    assert again.status_code == 200, again.text
    assert (again.json()["replayed"], again.json()["processing_status"]) == (True, "failed")
    after = get_run(run_id)
    assert (after.processing_status, after.updated_at) == ("failed", before.updated_at)
    assert dispatched == []
    assert not original_exists(run_id)


@pytest.mark.parametrize(
    "code", [PROCESSING_FAILURE_SERVER_CODES[0], PROCESSING_FAILURE_DOCUMENT_CODES[0]]
)
async def test_another_document_still_conflicts_after_a_failure(
    client, db_factory, world, dispatched, code
) -> None:
    run_id = await failed_with(client, world, db_factory, code)
    dispatched.clear()

    changed = await send(client, world, OTHER_DATA)

    assert changed.status_code == 409, changed.text
    assert changed.json()["type"] == PROBLEMS + "run-key-conflict"
    assert get_run(run_id).processing_status == "failed"
    assert dispatched == [] and not original_exists(run_id)


@pytest.mark.parametrize("status", ["queued", "processing", "completed"])
async def test_a_run_that_did_not_fail_is_replayed(
    client, db_factory, world, dispatched, status
) -> None:
    first = await send(client, world)
    run_id = uuid.UUID(first.json()["run_id"])
    if status == "completed":
        await ingest_async(run_id)
    elif status == "processing":
        set_run(run_id, processing_status="processing", processing_attempts=1)
    dispatched.clear()

    again = await send(client, world)

    assert (again.status_code, again.json()["processing_status"]) == (200, status)
    assert dispatched == []


async def test_another_uploader_does_not_revive_the_run(
    client, db_factory, world, dispatched
) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")
    _, other_token = await issue_key(
        db_factory, issuer=world.admin, scope="project", project_id=world.project.id
    )

    response = await post_upload(
        client, world.project.id, other_token, fields=FIELDS, document=gzip.compress(DATA)
    )

    assert response.status_code == 202
    assert response.json()["run_id"] != str(run_id)
    assert get_run(run_id).processing_status == "failed"


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------


async def test_upload_lose_the_original_resend_and_complete(
    client, db_factory, world, workspace
) -> None:
    """After a restore: the backup leaves the originals out."""
    first = await send(client, world)
    run_id = uuid.UUID(first.json()["run_id"])
    files.incoming_document_path(run_id).unlink()
    assert (await ingest_async(run_id))["failure_code"] == "original_missing"

    again = await send(client, world)
    assert again.status_code == 202
    assert (await ingest_async(run_id))["status"] == "completed"

    run = get_run(run_id)
    assert (run.processing_status, run.processing_attempts) == ("completed", 1)
    assert results_of(run_id)
    assert not original_exists(run_id)
    assert (workspace / "security-checks" / run.document_path).exists()
    # Third send: completed now, so a replay.
    assert (await send(client, world)).status_code == 200


async def test_a_late_delete_after_the_failure_cannot_remove_the_new_original(
    client, db_factory, world, monkeypatch
) -> None:
    """The worker commits ``failed``, the CI resends, and only then does the
    worker reach its delete."""
    first = await send(client, world)
    run_id = uuid.UUID(first.json()["run_id"])
    with monkeypatch.context() as slow_worker:
        slow_worker.setattr(service, "discard_original", lambda _id: False)
        await asyncio.to_thread(service.fail_run, run_id, "storage_error")
    assert (await send(client, world)).status_code == 202
    assert original_exists(run_id)

    removed = await asyncio.to_thread(service.discard_original, run_id)

    assert removed is False
    assert original_exists(run_id)


async def test_a_leftover_temporary_file_does_not_block_the_resend(
    client, db_factory, world
) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")
    temporary = files.temporary_path(files.incoming_document_path(run_id))
    temporary.parent.mkdir(parents=True, exist_ok=True)
    temporary.write_bytes(b"half a write")

    again = await send(client, world)

    assert again.status_code == 202, again.text
    assert original_exists(run_id) and not temporary.exists()


async def test_a_write_failure_leaves_the_run_failed_and_revivable(
    client, db_factory, world, monkeypatch, dispatched
) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")
    before = get_run(run_id)
    dispatched.clear()
    real = upload_service._write_document

    def refuse(*_args: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(upload_service, "_write_document", refuse)
    refused = await send(client, world)

    assert refused.status_code == 503, refused.text
    after = get_run(run_id)
    assert (after.processing_status, after.processing_failure_code) == (
        "failed",
        "storage_error",
    )
    assert after.ingest_task_id == before.ingest_task_id
    assert dispatched == []
    monkeypatch.setattr(upload_service, "_write_document", real)
    assert (await send(client, world)).status_code == 202


async def test_the_backlog_cap_applies_to_a_resubmission(
    client, db_factory, world, monkeypatch
) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")
    assert (await send(client, world, run_key="k2")).status_code == 202
    monkeypatch.setattr(upload_service, "security_check_max_pending_runs_per_project", lambda: 1)

    refused = await send(client, world)

    assert refused.status_code == 503, refused.text
    assert get_run(run_id).processing_status == "failed"
    assert not original_exists(run_id)


async def test_an_archived_project_refuses_before_looking_at_the_run(
    client, db_factory, world
) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")
    async with db_factory() as session:
        project = await session.get(type(world.project), world.project.id)
        project.archived_at = datetime.now(tz=UTC)
        await session.commit()

    response = await send(client, world)

    assert response.status_code == 409
    assert response.json()["type"] == PROBLEMS + "project-archived"
    assert get_run(run_id).processing_status == "failed"


async def test_concurrent_resends_queue_and_publish_once(
    client, db_factory, world, monkeypatch, dispatched
) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")
    dispatched.clear()
    writes: list[uuid.UUID] = []
    real = upload_service._write_document

    def slow_write(target: uuid.UUID, content: bytes) -> None:
        writes.append(target)
        # Holds the row lock while the other request arrives.
        time.sleep(1.0)
        real(target, content)

    monkeypatch.setattr(upload_service, "_write_document", slow_write)
    reached: list[int] = []
    real_resubmit = upload_service._resubmit

    async def counted(*args: Any) -> Any:
        reached.append(1)
        return await real_resubmit(*args)

    monkeypatch.setattr(upload_service, "_resubmit", counted)

    responses = await asyncio.gather(*(send(client, world) for _ in range(4)))

    assert len(reached) >= 2, "the requests did not overlap; the test proves nothing"
    codes = sorted(r.status_code for r in responses)
    assert codes == [200, 200, 200, 202], [r.text for r in responses]
    assert writes == [run_id]
    assert len(dispatched) == 1
    assert get_run(run_id).ingest_task_id == dispatched[0][1]
    assert len(await runs_of(db_factory, world.project.id)) == 1


async def test_the_resubmission_is_audited_with_the_team(client, db_factory, world) -> None:
    run_id = await failed_with(client, world, db_factory, "storage_error")

    await send(client, world)

    async with db_factory() as session:
        from sqlalchemy import select

        rows = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_id == str(run_id), AuditLog.action == "update"
                )
            )
        ).scalars()
        resubmitted = [r for r in rows if r.diff.get("processing_status") == "queued"]
    [row] = resubmitted
    assert row.group_id == world.project.team_id
    assert row.actor_user_id == world.admin.id


# ---------------------------------------------------------------------------
# Baseline designation at resubmission
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("first", "now", "reasons", "designated"),
    [
        ("designated", "designated", [], True),
        ("designated", "revoked", ["not_designated_key"], False),
        ("none", "designated", ["not_designated_key"], False),
        ("none", "none", ["not_designated_key"], False),
        ("designated", "demoted", ["designation_invalid"], False),
        ("invalid", "designated", ["designation_invalid"], False),
        ("designated", "redesignated", [], True),
    ],
)
async def test_eligibility_needs_a_designation_then_and_now(
    client, db_factory, world, first, now, reasons, designated
) -> None:
    from sqlalchemy import select, update

    from models import Membership

    async def role(value: str) -> None:
        async with db_factory() as session:
            await session.execute(
                update(Membership)
                .where(Membership.user_id == world.admin.id)
                .values(role=value)
            )
            await session.commit()

    row_id = None
    if first in ("designated", "invalid"):
        row_id = await designate(
            db_factory, project_id=world.project.id, api_key_id=world.key_id
        )
    if first == "invalid":
        # A person's key stops qualifying below group_admin.
        await role("developer")
    run_id = await failed_with(client, world, db_factory, "storage_error")
    if first == "invalid":
        await role("group_admin")
    if now in ("revoked", "redesignated"):
        await update_row(
            db_factory,
            ProjectSecurityCheckBaselineKey,
            row_id,
            revoked_at=datetime.now(tz=UTC),
            revoke_reason="manual",
        )
    if now == "redesignated" or (first == "none" and now == "designated"):
        row_id = await designate(
            db_factory, project_id=world.project.id, api_key_id=world.key_id
        )
    if now == "demoted":
        await role("developer")

    again = await send(client, world)

    assert again.status_code == 202, again.text
    assert again.json()["baseline_ineligible_reasons"] == reasons
    assert again.json()["baseline_designated"] is designated
    await ingest_async(run_id)
    run = get_run(run_id)
    assert run.baseline_ineligible_reasons == reasons
    assert run.baseline_eligible is (not reasons)
    if designated:
        assert run.baseline_designation_id == row_id
    async with db_factory() as session:
        assert (
            await session.scalar(select(APIKey.id).where(APIKey.id == world.key_id))
        ) is not None


async def test_a_designation_lost_once_is_not_regained_by_a_later_resend(
    client, db_factory, world
) -> None:
    row_id = await designate(db_factory, project_id=world.project.id, api_key_id=world.key_id)
    run_id = await failed_with(client, world, db_factory, "storage_error")
    await update_row(
        db_factory,
        ProjectSecurityCheckBaselineKey,
        row_id,
        revoked_at=datetime.now(tz=UTC),
        revoke_reason="manual",
    )
    await send(client, world)
    await asyncio.to_thread(service.fail_run, run_id, "storage_error")
    await designate(db_factory, project_id=world.project.id, api_key_id=world.key_id)

    again = await send(client, world)

    assert again.json()["baseline_ineligible_reasons"] == ["not_designated_key"]
    assert again.json()["baseline_designated"] is False


async def test_a_jwt_resubmission_stays_a_jwt_upload(client, db_factory, world) -> None:
    from tests._security_check_upload import jwt_for

    body = gzip.compress(DATA)
    token = jwt_for(world.admin)
    first = await post_upload(
        client, world.project.id, token, fields=FIELDS, document=body
    )
    run_id = uuid.UUID(first.json()["run_id"])
    await asyncio.to_thread(service.fail_run, run_id, "internal_error")

    again = await post_upload(
        client, world.project.id, token, fields=FIELDS, document=body
    )

    assert again.status_code == 202
    assert again.json()["baseline_ineligible_reasons"] == ["jwt_upload"]
    assert get_run(run_id).document_sha256 == hashlib.sha256(DATA).hexdigest()


async def test_a_pull_request_run_stays_one(client, db_factory, world) -> None:
    await designate(db_factory, project_id=world.project.id, api_key_id=world.key_id)
    first = await send(client, world, trigger="pull_request")
    run_id = uuid.UUID(first.json()["run_id"])
    await asyncio.to_thread(service.fail_run, run_id, "internal_error")

    again = await send(client, world, trigger="push")

    assert again.json()["baseline_ineligible_reasons"] == ["pull_request_trigger"]
    async with db_factory() as session:
        run = await session.get(SecurityCheckRun, run_id)
        assert run.trigger == "pull_request"


# ---------------------------------------------------------------------------
# Publishing from the route
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["new-upload", "resubmission"])
async def test_no_database_connection_is_held_while_publishing(
    db_factory, world, monkeypatch, path
) -> None:
    """A publish can take the whole wait, and the pool is small."""
    held: list[int] = []
    async with upload_client() as (client, app):
        if path == "resubmission":
            await failed_with(client, world, db_factory, "storage_error")

        def look(_run_id: uuid.UUID, _task_id: str) -> bool:
            held.append(app.state.engine.pool.checkedout())
            return True

        monkeypatch.setattr(api_module, "enqueue_security_check_ingest", look)

        response = await send(client, world)

    assert response.status_code == 202, response.text
    assert held == [0]



async def test_a_publish_that_hangs_does_not_hold_the_upload(
    client, db_factory, world, monkeypatch
) -> None:
    import threading

    import services.security_check_capacity as capacity

    release = threading.Event()
    threads: list[str] = []

    def hang(_run_id: uuid.UUID, _task_id: str) -> bool:
        threads.append(threading.current_thread().name)
        release.wait(30)
        return True

    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", hang)
    monkeypatch.setattr(capacity, "security_check_dispatch_wait_seconds", lambda: 0.5)
    try:
        started = time.monotonic()
        response = await send(client, world)
        elapsed = time.monotonic() - started
    finally:
        release.set()

    assert response.status_code == 202, response.text
    assert elapsed < 10
    assert threads and threads[0].startswith("security-check-dispatch")
    assert get_run(uuid.UUID(response.json()["run_id"])).processing_status == "queued"


async def test_a_broker_failure_still_answers_202_and_reclaim_can_send_it(
    client, db_factory, world, monkeypatch
) -> None:
    """The real publish helper, with the task's own publish raising."""
    # What other modules can leave behind: more lost runs than one pass sends,
    # all older than this one.
    async with older_lost_runs(db_factory, count=201):
        await _broker_failure_then_reclaim(client, db_factory, world, monkeypatch)


@asynccontextmanager
async def older_lost_runs(db_factory: Any, *, count: int) -> AsyncIterator[None]:
    """``count`` lost runs of another project, older than any made now."""
    async with db_factory() as session:
        project = await make_project(
            session, team=await make_team(session, organization=await make_organization(session))
        )
        old = datetime(2020, 1, 1, tzinfo=UTC)
        session.add_all(
            SecurityCheckRun(
                project_id=project.id,
                check_type="sast",
                source="sarif_upload",
                document_sha256="0" * 64,
                document_bytes=1,
                received_at=old,
                updated_at=old,
            )
            for _ in range(count)
        )
        await session.commit()
    try:
        yield
    finally:
        # Leave none of it for the next test.
        async with db_factory() as session:
            await session.execute(
                delete(SecurityCheckRun).where(SecurityCheckRun.project_id == project.id)
            )
            await session.commit()


async def _broker_failure_then_reclaim(
    client: AsyncClient, db_factory: Any, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tasks
    import tasks.security_check_reclaim as reclaim
    from tasks.security_check_ingest import security_check_ingest_task
    from tests._security_check_ingest import age_run

    monkeypatch.setattr(
        api_module, "enqueue_security_check_ingest", tasks.enqueue_security_check_ingest
    )

    def unreachable(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("broker down")

    monkeypatch.setattr(security_check_ingest_task, "apply_async", unreachable)

    response = await send(client, world)

    assert response.status_code == 202, response.text
    run_id = uuid.UUID(response.json()["run_id"])
    run = get_run(run_id)
    assert run.processing_status == "queued" and run.ingest_task_id
    assert original_exists(run_id)

    sent: list[tuple[uuid.UUID, str]] = []
    monkeypatch.setattr(reclaim, "broker_known_task_ids", set)
    # A pass looks at every pending run in the database, oldest first, and
    # sends a limited number. Keep it to this test's project.
    stale = reclaim._stale
    monkeypatch.setattr(
        reclaim,
        "_stale",
        lambda: and_(stale(), SecurityCheckRun.project_id == world.project.id),
    )

    def capture(target: uuid.UUID, task_id: str) -> bool:
        sent.append((target, task_id))
        return True

    monkeypatch.setattr(reclaim, "enqueue_security_check_ingest", capture)
    age_run(run_id, minutes=31)
    reclaim.resend_lost_runs()

    assert sent == [(run_id, get_run(run_id).ingest_task_id)]
