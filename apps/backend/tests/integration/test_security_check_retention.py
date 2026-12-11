# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_retention`` against real Postgres and files.

The task is executed and every assertion reads committed rows through a session
of its own. Runs are made by the real ingestion of a recorded tool output, then
moved into the past, so results, rules, findings and cleaned copies are the
ones production would have. Most assertions are about what must still be there.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import (
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityCheckUploadRejection,
    SecurityFinding,
)
from services import security_check_files as files
from services import security_check_ingest_service as ingest_service
from services import security_check_retention as retention
from tasks.security_check_retention import security_check_retention_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team, make_user
from tests._security_check_ingest import (
    findings_of,
    get_run,
    ingest_run,
    results_of,
    seed_upload,
    set_run,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

DOCUMENT = (fx.FIXTURES / fx.SEMGREP).read_bytes()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "security-checks").mkdir()
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    # Short windows, so that "older than the window" and "inside the 90 days a
    # verdict unit stays active" can both be true of one run.
    monkeypatch.setenv("SECURITY_CHECK_RESULT_RETENTION_DAYS", "7")
    monkeypatch.setenv("SECURITY_CHECK_RESULT_KEEP_RUNS", "2")
    monkeypatch.setenv("SECURITY_CHECK_RUN_RETENTION_DAYS", "30")
    monkeypatch.setenv("SECURITY_CHECK_TARGET_RETIRE_DAYS", "90")


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def ago(days: float) -> datetime:
    return datetime.now(tz=UTC) - timedelta(days=days)


def upload(
    project_id: uuid.UUID,
    *,
    days: float,
    baseline: bool = False,
    check_type: str = "sast",
    data: bytes = DOCUMENT,
    **columns: Any,
) -> uuid.UUID:
    """A processed upload received ``days`` ago."""
    run_id = seed_upload(
        project_id,
        data,
        check_type=check_type,
        reasons=() if baseline else ("not_designated_key",),
        received_at=ago(days),
        **columns,
    )
    ingest_run(run_id)
    assert get_run(run_id).processing_status == "completed"
    assert get_run(run_id).baseline_eligible is baseline
    return run_id


def run_task() -> dict[str, Any]:
    summary: dict[str, Any] = security_check_retention_task.apply().get()
    return summary


def exists_run(run_id: uuid.UUID) -> bool:
    with sync_session_scope() as session:
        return session.get(SecurityCheckRun, run_id) is not None


def copy_of(project_id: uuid.UUID, run_id: uuid.UUID) -> Path:
    return files.cleaned_document_path(project_id, run_id)


def rules_of(project_id: uuid.UUID) -> int:
    with sync_session_scope() as session:
        return session.execute(
            select(func.count())
            .select_from(SecurityCheckRule)
            .where(SecurityCheckRule.project_id == project_id)
        ).scalar_one()


def intact(project_id: uuid.UUID, run_id: uuid.UUID) -> bool:
    run = get_run(run_id)
    return (
        bool(results_of(run_id))
        and run.document_path is not None
        and copy_of(project_id, run_id).is_file()
    )


def emptied(project_id: uuid.UUID, run_id: uuid.UUID) -> bool:
    run = get_run(run_id)
    return (
        not results_of(run_id)
        and run.document_path is None
        and run.cleaned_document_sha256 is None
        and not copy_of(project_id, run_id).exists()
    )


def test_old_runs_lose_results_and_copy_but_not_the_baseline(project) -> None:
    baseline = upload(project.id, days=20, baseline=True)
    old = [upload(project.id, days=d) for d in (19, 18)]
    newest = [upload(project.id, days=d) for d in (17, 16)]
    other_ref = upload(project.id, days=19, ref="refs/heads/other")
    before = len(findings_of(project.id))
    assert all(intact(project.id, r) for r in (baseline, other_ref, *old, *newest))

    run_task()

    assert all(emptied(project.id, r) for r in old)
    # The rows of those runs stay: only their content goes.
    assert all(exists_run(r) for r in old)
    # Current baseline run (older than all), the newest two, another ref.
    assert all(intact(project.id, r) for r in (baseline, other_ref, *newest))
    assert len(findings_of(project.id)) == before
    assert rules_of(project.id) > 0


def test_young_runs_keep_their_results_however_many(project) -> None:
    runs = [upload(project.id, days=d) for d in (6, 5, 4, 3, 2)]

    run_task()

    assert all(intact(project.id, r) for r in runs)


def test_old_run_rows_are_removed_except_what_a_unit_stands_on(project) -> None:
    active = upload(project.id, days=60, baseline=True, scan_target="app")
    retired = upload(project.id, days=100, baseline=True, scan_target="gone")
    plain = upload(project.id, days=40)
    young = upload(project.id, days=20)
    failed = seed_upload(project.id, DOCUMENT, check_type="sast", received_at=ago(40))
    set_run(
        failed,
        processing_status="failed",
        processing_failure_code="document_invalid",
        baseline_eligible=False,
        baseline_ineligible_reasons=["processing_failed"],
    )
    queued = seed_upload(project.id, DOCUMENT, received_at=ago(40))

    run_task()

    assert intact(project.id, active)
    assert exists_run(young)
    assert exists_run(queued)
    for gone in (retired, plain, failed):
        assert not exists_run(gone)
        assert not copy_of(project.id, gone).exists()


def test_a_run_row_that_decides_the_current_run_stays(project) -> None:
    """Without ``second``, the old commit built again would count as current."""
    first = upload(project.id, days=62, baseline=True, commit_sha="a" * 40)
    second = upload(project.id, days=61, baseline=True, commit_sha="b" * 40)
    rebuilt = upload(project.id, days=50, baseline=True, commit_sha="a" * 40)
    late = upload(project.id, days=49, baseline=True, commit_sha="c" * 40, executed_at=ago(51))

    run_task()
    run_task()

    assert all(exists_run(r) for r in (first, second, rebuilt, late))
    assert intact(project.id, late)


def test_a_unit_that_only_rebuilds_an_old_commit_stays_protected(project) -> None:
    upload(project.id, days=120, baseline=True, commit_sha="a" * 40)
    current = upload(project.id, days=110, baseline=True, commit_sha="b" * 40)
    for days in (20, 10):
        upload(project.id, days=days, baseline=True, commit_sha="a" * 40)

    run_task()

    assert intact(project.id, current)


@pytest.mark.parametrize("failed_after", [False, True])
def test_a_long_silent_check_keeps_what_its_state_is_read_from(
    project, failed_after: bool
) -> None:
    older = upload(project.id, days=60)
    success = upload(project.id, days=50)
    failed = None
    if failed_after:
        failed = seed_upload(project.id, DOCUMENT, check_type="sast", received_at=ago(40))
        set_run(
            failed,
            processing_status="failed",
            processing_failure_code="document_invalid",
            baseline_eligible=False,
            baseline_ineligible_reasons=["processing_failed"],
        )

    run_task()

    assert not exists_run(older)
    assert exists_run(success)
    assert failed is None or exists_run(failed)


def test_needed_rows_do_not_hide_the_ones_after_them(
    project, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(retention, "RUN_BATCH", 1)
    upload(project.id, days=62, baseline=True, commit_sha="a" * 40)
    second = upload(project.id, days=61, baseline=True, commit_sha="b" * 40)
    upload(project.id, days=50, baseline=True, commit_sha="a" * 40)
    upload(project.id, days=49, baseline=True, commit_sha="c" * 40, executed_at=ago(51))
    plain = upload(project.id, days=40)
    upload(project.id, days=5)

    run_task()

    assert exists_run(second)
    assert not exists_run(plain)


def test_the_newest_record_of_the_portals_own_scans_stays(project) -> None:
    """Their scan rows are long gone: ``scan_id`` is null."""

    def record(days: float) -> uuid.UUID:
        run_id = uuid.uuid4()
        with sync_session_scope() as session:
            session.add(
                SecurityCheckRun(
                    id=run_id,
                    project_id=project.id,
                    check_type="sca",
                    source="self_scan",
                    received_at=ago(days),
                    processing_status="completed",
                    baseline_eligible=False,
                    baseline_ineligible_reasons=["self_scan"],
                )
            )
            session.commit()
        return run_id

    older, newest = record(80), record(50)

    run_task()

    assert not exists_run(older)
    assert exists_run(newest)


def test_findings_are_removed_by_the_two_rules_only(project) -> None:
    run_id = upload(project.id, days=1)
    template = findings_of(project.id)[0]

    def finding(*, days: float, baseline: bool = False, secret: bool = False, **extra: Any):
        values = {
            column.name: getattr(template, column.name)
            for column in SecurityFinding.__table__.columns
        }
        values.update(
            id=uuid.uuid4(),
            fingerprint=uuid.uuid4().hex * 2,
            first_seen_at=ago(days),
            last_seen_at=ago(days),
            first_seen_run_id=None,
            last_seen_run_id=None,
            last_seen_baseline_run_id=None,
            first_seen_baseline_at=ago(days) if baseline else None,
            last_seen_baseline_at=ago(days) if baseline else None,
            secret_category=secret,
            snippet_sha256=None,
            **extra,
        )
        with sync_session_scope() as session:
            session.add(SecurityFinding(**values))
            session.commit()
        return values["id"]

    gone = [finding(days=8), finding(days=31, baseline=True)]
    kept = [
        finding(days=6),
        finding(days=29, baseline=True),
        finding(days=400, secret=True),
        finding(days=400, check_type="secret_detection"),
    ]
    # Old by its dates, but a stored occurrence still points at it.
    with sync_session_scope() as session:
        session.execute(
            update(SecurityFinding)
            .where(SecurityFinding.id == template.id)
            .values(last_seen_at=ago(400))
        )
        session.commit()

    run_task()

    with sync_session_scope() as session:
        left = set(
            session.execute(
                select(SecurityFinding.id).where(SecurityFinding.project_id == project.id)
            ).scalars()
        )
    assert not left & set(gone)
    assert set(kept) <= left
    assert template.id in left
    assert results_of(run_id)


def test_rule_rows_go_when_nothing_points_at_them(project) -> None:
    run_id = upload(project.id, days=1)
    with sync_session_scope() as session:
        used = rules_of(project.id)
        stray = SecurityCheckRule(
            project_id=project.id, check_type="sast", content_sha256="a" * 64
        )
        session.add(stray)
        session.commit()
        stray_id = stray.id
    assert used > 0

    run_task()

    assert rules_of(project.id) == used
    with sync_session_scope() as session:
        assert session.get(SecurityCheckRule, stray_id) is None
    assert results_of(run_id)


def test_nothing_is_removed_while_ingestion_holds_the_lock(
    project, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = upload(project.id, days=40)
    upload(project.id, days=1)  # so that ``old`` is not the newest of anything
    with sync_session_scope() as session:
        session.add(
            SecurityCheckRule(project_id=project.id, check_type="sast", content_sha256="b" * 64)
        )
        session.commit()
    rules = rules_of(project.id)
    monkeypatch.setattr(ingest_service, "security_check_ingest_lock_timeout_seconds", lambda: 1)

    with sync_session_scope() as holder:
        ingest_service.acquire_judgment_lock(holder, project.id, "sast")
        with pytest.raises(RuntimeError, match="retention failed"):
            run_task()
        assert intact(project.id, old)
        assert rules_of(project.id) == rules
        holder.rollback()

    run_task()
    assert not exists_run(old)


def test_rows_stay_when_the_storage_is_not_there(
    project, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = upload(project.id, days=40)
    upload(project.id, days=1)  # so that ``old`` is not the newest of anything
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "not-mounted"))

    with pytest.raises(RuntimeError, match="retention failed"):
        run_task()

    assert get_run(old).document_path is not None
    assert results_of(old)


async def test_rejection_counters_older_than_two_days_go(project, db_factory) -> None:
    async with db_factory() as session:
        user = await make_user(session)
    hour = datetime.now(tz=UTC).replace(minute=0, second=0, microsecond=0)

    def rejection(hours: int) -> uuid.UUID:
        row = SecurityCheckUploadRejection(
            id=uuid.uuid4(),
            user_id=user.id,
            project_id=project.id,
            status_code=422,
            problem_type="about:blank",
            bucket_start=hour - timedelta(hours=hours),
            last_rejected_at=hour - timedelta(hours=hours),
        )
        with sync_session_scope() as session:
            session.add(row)
            session.commit()
            return row.id

    old, recent = rejection(50), rejection(30)

    run_task()

    with sync_session_scope() as session:
        assert session.get(SecurityCheckUploadRejection, old) is None
        assert session.get(SecurityCheckUploadRejection, recent) is not None
        session.execute(
            delete(SecurityCheckUploadRejection).where(
                SecurityCheckUploadRejection.id == recent
            )
        )
        session.commit()
