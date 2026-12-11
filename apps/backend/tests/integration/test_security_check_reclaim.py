# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_reclaim`` and the publish it relies on.

Real Postgres and a real Redis broker: whether the broker still holds a
message is the whole question, so nothing here stubs the inventory except the
test of what happens when it cannot be read.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

import tasks.security_check_reclaim as reclaim
from core.config import redis_url
from core.db import get_sync_session_factory, sync_session_scope
from services import security_check_files as files
from tasks import enqueue_security_check_ingest
from tasks._broker_inventory import broker_known_task_ids
from tasks.celery_app import celery_app
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import (
    age_run,
    get_run,
    ingest_run,
    seed_upload,
    workspace_files,
    write_original,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

QUEUE = "trustedoss.security_check"
DATA = (fx.FIXTURES / fx.SEMGREP).read_bytes()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    return tmp_path


@pytest.fixture(autouse=True)
def _no_pending_runs_of_others() -> None:
    """The reclaim pass looks at every pending run in the database. Finish the
    ones earlier tests left, so a pass here sends only what this test made."""
    with sync_session_scope() as session:
        session.execute(
            text(
                "UPDATE security_check_runs SET processing_status = 'failed', "
                "processing_failure_code = 'internal_error', baseline_eligible = false, "
                "baseline_ineligible_reasons = '[\"processing_failed\"]'::jsonb "
                "WHERE processing_status IN ('queued', 'processing')"
            )
        )
        session.commit()


@pytest.fixture
def broker() -> Iterator[Any]:
    """The security_check queue, emptied before and after."""
    client = redis.Redis.from_url(redis_url(), decode_responses=True)
    client.delete(QUEUE, "unacked", "unacked_index")
    yield client
    # Only what publishing created; the index must end as it began.
    client.delete(QUEUE, "unacked", "unacked_index", f"_kombu.binding.{QUEUE}")
    client.close()


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def _known() -> set[str]:
    known = broker_known_task_ids()
    assert known is not None, "the broker could not be read"
    return known


def _lost(project_id: uuid.UUID, *, minutes: float = 31) -> uuid.UUID:
    """A queued run whose message the broker never got."""
    run_id = seed_upload(project_id, DATA)
    age_run(run_id, minutes=minutes)
    return run_id


# ---------------------------------------------------------------------------
# The publish
# ---------------------------------------------------------------------------


def test_the_publish_lands_on_the_dedicated_queue_with_the_committed_id(
    project, broker
) -> None:
    run_id = seed_upload(project.id, DATA)
    task_id = get_run(run_id).ingest_task_id

    assert enqueue_security_check_ingest(run_id, task_id) is True

    assert broker.llen(QUEUE) == 1
    message = broker.lindex(QUEUE, 0)
    assert task_id in message and "trustedoss.security_check_ingest" in message
    assert task_id in _known()
    # Nothing is written to the result backend for it.
    assert not broker.exists(f"celery-task-meta-{task_id}")


def test_a_publish_the_broker_refuses_returns_quickly_and_says_so(
    project, monkeypatch
) -> None:
    monkeypatch.setitem(celery_app.conf, "broker_url", "redis://127.0.0.1:1/0")
    run_id = seed_upload(project.id, DATA)
    with celery_app.connection_for_write("redis://127.0.0.1:1/0") as dead:
        from tasks.security_check_ingest import security_check_ingest_task

        real = security_check_ingest_task.apply_async
        monkeypatch.setattr(
            security_check_ingest_task,
            "apply_async",
            lambda *a, **k: real(*a, connection=dead, **k),
        )
        started = time.monotonic()

        sent = enqueue_security_check_ingest(run_id, str(uuid.uuid4()))

    assert sent is False
    assert time.monotonic() - started < 15
    assert get_run(run_id).processing_status == "queued"


# ---------------------------------------------------------------------------
# Which runs are sent again
# ---------------------------------------------------------------------------


def test_a_lost_queued_run_is_sent_again_under_a_new_committed_id(project, broker) -> None:
    # What a scan or notification test can leave on the same broker.
    broker.lpush("trustedoss.default", '{"headers": {"id": "somebody-elses-message"}}')
    run_id = _lost(project.id)
    old = get_run(run_id).ingest_task_id

    assert reclaim.resend_lost_runs() == [str(run_id)]

    run = get_run(run_id)
    assert run.ingest_task_id != old
    # The inventory covers every queue of the broker; others may hold messages.
    assert run.ingest_task_id in _known() and old not in _known()
    assert (run.processing_status, run.processing_attempts) == ("queued", 0)
    # And the next pass leaves it alone: the broker holds it now.
    age_run(run_id, minutes=31)
    assert reclaim.resend_lost_runs() == []
    assert broker.llen(QUEUE) == 1


@pytest.mark.parametrize("where", ["waiting-in-the-queue", "delivered-not-acked"])
def test_a_run_whose_message_the_broker_holds_is_not_sent_again(project, broker, where) -> None:
    run_id = seed_upload(project.id, DATA)
    task_id = get_run(run_id).ingest_task_id
    assert enqueue_security_check_ingest(run_id, task_id)
    if where == "delivered-not-acked":
        message = broker.rpop(QUEUE)
        broker.hset("unacked", "tag", f'[{message}, "", "{QUEUE}"]')
    age_run(run_id, minutes=600)

    assert reclaim.resend_lost_runs() == []

    assert get_run(run_id).ingest_task_id == task_id


@pytest.mark.parametrize(
    ("status", "column", "minutes", "sent"),
    [
        ("queued", "updated_at", 29, False),
        ("queued", "updated_at", 31, True),
        # Twice the 660 s hard limit is 22 minutes.
        ("processing", "processing_started_at", 21, False),
        ("processing", "processing_started_at", 23, True),
    ],
)
def test_staleness_per_status(project, broker, status, column, minutes, sent) -> None:
    columns: dict[str, Any] = {}
    if status == "processing":
        columns = {"processing_status": "processing", "processing_attempts": 1}
    run_id = seed_upload(project.id, DATA, **columns)
    age_run(run_id, minutes=minutes, column=column)

    assert (reclaim.resend_lost_runs() == [str(run_id)]) is sent


def test_the_stale_minutes_are_read_when_the_pass_runs(project, broker, monkeypatch) -> None:
    run_id = _lost(project.id, minutes=6)
    assert reclaim.resend_lost_runs() == []
    monkeypatch.setenv("SECURITY_CHECK_INGEST_STALE_MINUTES", "5")

    assert reclaim.resend_lost_runs() == [str(run_id)]


@pytest.mark.parametrize("status", ["completed", "failed"])
def test_finished_runs_are_never_sent(project, broker, status) -> None:
    run_id = seed_upload(project.id, DATA)
    if status == "completed":
        ingest_run(run_id)
    else:
        files.incoming_document_path(run_id).unlink()
        ingest_run(run_id)
    age_run(run_id, minutes=600)
    assert get_run(run_id).processing_status == status

    assert reclaim.resend_lost_runs() == []


def test_when_the_broker_cannot_be_read_nothing_is_sent_or_changed(
    project, broker, monkeypatch
) -> None:
    run_id = _lost(project.id)
    old = get_run(run_id).ingest_task_id
    monkeypatch.setattr(reclaim, "broker_known_task_ids", lambda: None)

    assert reclaim.resend_lost_runs() == []

    assert get_run(run_id).ingest_task_id == old
    assert broker.llen(QUEUE) == 0


def test_a_locked_run_is_skipped(project, broker) -> None:
    run_id = _lost(project.id)
    with get_sync_session_factory()() as holder:
        holder.execute(
            text("SELECT 1 FROM security_check_runs WHERE id = :i FOR UPDATE"), {"i": run_id}
        )

        assert reclaim.resend_lost_runs() == []

        holder.rollback()


def test_a_failed_send_is_tried_again_by_a_later_pass(project, broker, monkeypatch) -> None:
    first, second = _lost(project.id), _lost(project.id)
    attempts: list[uuid.UUID] = []

    def refuse(run_id: uuid.UUID, _task_id: str) -> bool:
        attempts.append(run_id)
        return False

    with monkeypatch.context() as broker_down:
        broker_down.setattr(reclaim, "enqueue_security_check_ingest", refuse)
        assert reclaim.resend_lost_runs() == []

    assert len(attempts) == 1, "a refusing broker is not asked for the others"
    # The one whose send failed had its row touched, so it waits its turn again.
    age_run(attempts[0], minutes=31)
    assert sorted(reclaim.resend_lost_runs()) == sorted([str(first), str(second)])


def test_the_cap_applies_after_the_broker_filter(project, broker, monkeypatch) -> None:
    """A long backlog of waiting runs must not hide a lost one behind it."""
    waiting = [_lost(project.id) for _ in range(3)]
    for run_id in waiting:
        assert enqueue_security_check_ingest(run_id, get_run(run_id).ingest_task_id)
    lost = _lost(project.id)
    monkeypatch.setattr(reclaim, "_MAX_RESENT_PER_PASS", 2)

    assert reclaim.resend_lost_runs() == [str(lost)]


def test_the_broker_inventory_reads_the_security_check_queue(broker) -> None:
    broker.lpush(QUEUE, '{"headers": {"id": "only-on-this-queue"}}')

    assert "only-on-this-queue" in _known()


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

HOUR = 3600.0


def _file(path: Path, *, age: float) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
    stamp = time.time() - age
    os.utime(path, (stamp, stamp))
    return path


@pytest.mark.parametrize(("age", "removed"), [(HOUR - 60, False), (HOUR + 60, True)])
@pytest.mark.parametrize("temporary", [False, True])
def test_incoming_files_without_a_row_wait_out_the_upload_window(age, removed, temporary) -> None:
    path = files.incoming_document_path(uuid.uuid4())
    if temporary:
        path = files.temporary_path(path)
    _file(path, age=age)

    reclaim.sweep_incoming()

    assert path.exists() is not removed


@pytest.mark.parametrize("status", ["queued", "processing"])
def test_the_original_of_a_pending_run_is_kept_however_old(project, status) -> None:
    run_id = seed_upload(project.id, DATA, processing_status=status)
    original = files.incoming_document_path(run_id)
    os.utime(original, (0, 0))
    stale_tmp = _file(files.temporary_path(original), age=HOUR + 60)

    reclaim.sweep_incoming()

    assert original.exists()
    assert not stale_tmp.exists()


def test_the_original_of_a_finished_run_goes_at_any_age(project) -> None:
    """Left by a crash between the commit and the delete. It may hold secrets."""
    run_id = seed_upload(project.id, DATA)
    ingest_run(run_id)
    original = write_original(run_id, DATA)

    assert reclaim.sweep_incoming() >= 1

    assert not original.exists()


def test_the_original_of_a_locked_failed_run_is_left_for_later(project) -> None:
    """A resubmission holds the lock while it writes the new original."""
    run_id = seed_upload(project.id, DATA, write_file=False)
    ingest_run(run_id)
    original = write_original(run_id, DATA)
    os.utime(original, (0, 0))
    with get_sync_session_factory()() as holder:
        holder.execute(
            text("SELECT 1 FROM security_check_runs WHERE id = :i FOR UPDATE"), {"i": run_id}
        )

        reclaim.sweep_incoming()

        holder.rollback()
    assert original.exists()


def test_a_run_queued_again_after_the_sweep_looked_keeps_its_original(
    project, monkeypatch
) -> None:
    run_id = seed_upload(project.id, DATA)
    stale = {run_id: reclaim._RunState(project.id, "failed", None)}
    monkeypatch.setattr(reclaim, "_states", lambda _ids: stale)

    reclaim.sweep_incoming()

    assert files.incoming_document_path(run_id).exists()


def test_other_files_and_links_are_left_alone(tmp_path: Path) -> None:
    directory = files.incoming_directory()
    names = ["notes.txt", f"{uuid.uuid4()}.json", f"{uuid.uuid4().hex}.sarif.gz", "x.sarif.gz"]
    kept = [_file(directory / name, age=10 * HOUR) for name in names]
    target = _file(tmp_path / "outside", age=10 * HOUR)
    link = files.incoming_document_path(uuid.uuid4())
    link.symlink_to(target)
    nested = files.incoming_document_path(uuid.uuid4())
    nested.mkdir()

    assert reclaim.sweep_incoming() == 0

    assert all(path.exists() for path in kept)
    assert link.is_symlink() and target.exists() and nested.is_dir()


def test_cleaned_copies_stay_only_while_a_completed_run_points_at_them(
    project, workspace
) -> None:
    day = 24 * HOUR
    completed = seed_upload(project.id, DATA)
    ingest_run(completed)
    failed = seed_upload(project.id, DATA, write_file=False)
    ingest_run(failed)
    secret = seed_upload(project.id, DATA, check_type="secret_detection")
    ingest_run(secret)
    queued = seed_upload(project.id, DATA)

    def copy(run_id: uuid.UUID, age: float, project_id: uuid.UUID | None = None) -> Path:
        path = files.cleaned_document_path(project_id or project.id, run_id)
        if path.exists():
            stamp = time.time() - age
            os.utime(path, (stamp, stamp))
            return path
        return _file(path, age=age)

    keep = [copy(completed, 2 * day), copy(queued, 2 * day), copy(uuid.uuid4(), day - 60)]
    gone_project = uuid.uuid4()
    remove = [
        copy(failed, day + 60),
        copy(secret, day + 60),
        copy(uuid.uuid4(), day + 60),
        copy(uuid.uuid4(), day + 60, gone_project),
        # A real run's id under a directory that is not its project's.
        copy(completed, day + 60, gone_project),
        _file(files.temporary_path(files.cleaned_document_path(project.id, completed)),
              age=HOUR + 60),
    ]

    assert reclaim.sweep_cleaned_copies() == len(remove)

    assert [p for p in keep if not p.exists()] == []
    assert [p for p in remove if p.exists()] == []


def test_a_cleaned_copy_whose_run_is_locked_is_left(project) -> None:
    failed = seed_upload(project.id, DATA, write_file=False)
    ingest_run(failed)
    path = _file(files.cleaned_document_path(project.id, failed), age=48 * HOUR)
    with get_sync_session_factory()() as holder:
        holder.execute(
            text("SELECT 1 FROM security_check_runs WHERE id = :i FOR UPDATE"), {"i": failed}
        )
        reclaim.sweep_cleaned_copies()
        holder.rollback()

    assert path.exists()


def test_the_sweeps_do_nothing_without_a_workspace() -> None:
    assert (reclaim.sweep_incoming(), reclaim.sweep_cleaned_copies()) == (0, 0)


# ---------------------------------------------------------------------------
# The task
# ---------------------------------------------------------------------------


def test_the_beat_task_commits_the_new_id_and_removes_leftovers(
    project, broker, workspace
) -> None:
    lost = _lost(project.id)
    old = get_run(lost).ingest_task_id
    orphan = _file(files.incoming_document_path(uuid.uuid4()), age=2 * HOUR)

    outcome = reclaim.security_check_reclaim_task.apply()

    assert outcome.successful(), outcome.traceback
    assert outcome.result["resent"] == [str(lost)]
    assert outcome.result["removed_incoming"] == 1
    assert get_run(lost).ingest_task_id != old
    assert not orphan.exists()
    assert workspace_files(workspace) == [f"incoming/{lost}.sarif.gz"]


def test_one_failing_pass_does_not_stop_the_others(monkeypatch) -> None:
    orphan = _file(files.incoming_document_path(uuid.uuid4()), age=2 * HOUR)

    def broken() -> list[str]:
        raise RuntimeError("sensitive-value")

    monkeypatch.setattr(reclaim, "resend_lost_runs", broken)

    outcome = reclaim.security_check_reclaim_task.apply()

    assert outcome.failed()
    assert "resent" in str(outcome.result)
    assert "sensitive-value" not in str(outcome.result)
    assert "sensitive-value" not in str(outcome.traceback)
    assert outcome.result.__context__ is None and outcome.result.__cause__ is None
    assert not orphan.exists()
