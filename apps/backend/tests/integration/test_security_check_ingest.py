# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``trustedoss.security_check_ingest`` against real Postgres.

The task is executed, and every assertion about a write reads the committed
rows through a session that did not write them (hardening rule 6). Documents
are the recorded outputs of the real tools (rule 3).
"""

from __future__ import annotations

import gzip
import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import get_sync_session_factory, sync_session_scope
from integrations.sarif import NormalizerLimits, SarifError, normalize_sarif
from integrations.sarif.cleaned import write_cleaned_sarif
from models import (
    AuditLog,
    Project,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityFinding,
)
from services import security_check_files as files
from services import security_check_ingest_service as service
from tasks.security_check_ingest import security_check_ingest_task
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import (
    findings_of,
    get_run,
    ingest_run,
    original_exists,
    processing_audits,
    results_of,
    seed_upload,
    set_run,
    workspace_files,
    write_original,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    return tmp_path


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def _diff(row: AuditLog) -> dict[str, Any]:
    assert row.diff is not None
    return row.diff


def document(name: str) -> bytes:
    return (fx.FIXTURES / name).read_bytes()


def changed(name: str, change: Any) -> bytes:
    loaded = fx.load(name)
    change(loaded)
    return fx.encode(loaded)


SEMGREP_BYTES = document(fx.SEMGREP)


def _effective(run_id: uuid.UUID) -> dict[str, tuple[str, str | None, list[str]]]:
    """``(message, help_uri, tags)`` per fingerprint, joined in the database."""
    with sync_session_scope() as session:
        rows = session.execute(
            text(
                "SELECT r.fingerprint, coalesce(r.message, m.description), i.help_uri, "
                "coalesce(i.tags, '[]'::jsonb) || r.tags "
                "FROM security_check_results r "
                "LEFT JOIN security_check_rules i ON i.id = r.rule_info_id "
                "LEFT JOIN security_check_rules m ON m.id = r.message_rule_id "
                "WHERE r.run_id = :run"
            ),
            {"run": run_id},
        ).all()
    return {row[0]: (row[1], row[2], row[3]) for row in rows}


def _rules_of(project_id: uuid.UUID) -> list[SecurityCheckRule]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(SecurityCheckRule).where(SecurityCheckRule.project_id == project_id)
            ).scalars()
        )
        session.expunge_all()
    return rows


# ---------------------------------------------------------------------------
# The whole path
# ---------------------------------------------------------------------------


def test_the_task_commits_rows_audit_and_cleaned_copy(project, workspace) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    expected = normalize_sarif(SEMGREP_BYTES, check_type="sast")
    assert expected.results

    # Through Celery's own call path, not the helper the task body uses.
    outcome = security_check_ingest_task.apply(args=(str(run_id),))

    assert outcome.successful(), outcome.traceback
    assert outcome.result == {"run_id": str(run_id), "status": "completed"}
    run = get_run(run_id)
    assert (run.processing_status, run.processing_attempts) == ("completed", 1)
    assert run.processing_started_at is not None
    assert (run.processing_error, run.processing_failure_code) == (None, None)
    assert (run.baseline_eligible, run.baseline_ineligible_reasons) == (True, [])
    for name, value in expected.run.run_columns().items():
        if name not in ("evaluated_rule_ids", "tool_notification_uris"):
            assert getattr(run, name) == value, name
    assert run.evaluated_rule_ids == expected.run.run_columns()["evaluated_rule_ids"]

    results = results_of(run_id)
    findings = {f.id: f for f in findings_of(project.id)}
    assert {r.fingerprint for r in results} == {r.fingerprint for r in expected.results}
    assert len(results) == len(findings) == len(expected.results)
    for row in results:
        finding = findings[row.finding_id]
        assert finding.fingerprint == row.fingerprint
        assert (finding.rule_id, finding.severity) == (row.rule_id, row.severity)
        assert finding.seen_run_count == 1
        assert (finding.first_seen_run_id, finding.last_seen_run_id) == (run_id, run_id)
        assert finding.last_seen_baseline_run_id == run_id
        assert finding.first_seen_at == finding.last_seen_at == run.received_at
        assert finding.first_seen_baseline_at == finding.last_seen_baseline_at == run.received_at

    [audit] = processing_audits(run_id)
    assert (audit.action, audit.target_table) == ("update", "security_check_runs")
    assert (audit.actor_user_id, audit.group_id) == (None, project.team_id)
    assert _diff(audit)["previous_status"] == "processing"
    assert _diff(audit)["new_status"] == "completed"
    assert _diff(audit)["baseline_eligible"] is True
    assert _diff(audit)["result_count"] == run.result_count
    assert _diff(audit)["high_count"] == run.high_count
    assert _diff(audit)["document_sha256"] == run.document_sha256
    assert _diff(audit)["task_id"] == run.ingest_task_id is not None

    assert run.document_path == f"{project.id}/{run_id}.sarif.gz"
    stored = workspace / "security-checks" / run.document_path
    assert stored.stat().st_mode & 0o777 & ~0o640 == 0
    cleaned = json.loads(gzip.decompress(stored.read_bytes()))
    assert len(cleaned["runs"][0]["results"]) == run.result_count
    assert '"snippet"' not in json.dumps(cleaned)
    assert workspace_files(workspace) == [f"{project.id}/{run_id}.sarif.gz"]


@pytest.mark.parametrize(("name", "gate"), sorted(fx.ALL_FIXTURES.items()))
def test_every_recorded_tool_output_is_processed(project, workspace, name, gate) -> None:
    data = document(name)
    run_id = seed_upload(project.id, data, check_type=gate)
    expected = normalize_sarif(data, check_type=gate)

    assert ingest_run(run_id)["status"] == "completed"

    run = get_run(run_id)
    assert run.results_stored == len(results_of(run_id)) == len(expected.results)
    assert not original_exists(run_id)
    # What a reader gets back through the rule rows is what was normalized.
    assert _effective(run_id) == {
        row.fingerprint: (row.message, row.help_uri, row.tags) for row in expected.results
    }
    if gate == "secret_detection":
        assert run.document_path is None
        assert workspace_files(workspace) == []
    else:
        assert run.document_path is not None
        stored = workspace / "security-checks" / run.document_path
        json.loads(gzip.decompress(stored.read_bytes()))
    # JSON null would pass for NULL in Python and fail the array CHECKs later.
    with sync_session_scope() as session:
        for table, column, key in (
            ("security_check_runs", "evaluated_rule_ids", "id"),
            ("security_check_runs", "tool_notification_uris", "id"),
            ("security_check_results", "raw_inputs", "run_id"),
            ("security_check_results", "tool_fingerprints", "run_id"),
            ("security_findings", "raw_inputs", "first_seen_run_id"),
            ("security_findings", "tool_fingerprints", "first_seen_run_id"),
        ):
            count = session.execute(
                text(
                    f"SELECT count(*) FROM {table} WHERE {key} = :id "  # noqa: S608
                    f"AND {column} = 'null'::jsonb"
                ),
                {"id": run_id},
            ).scalar_one()
            assert count == 0, (table, column)


def test_results_larger_than_one_batch_are_all_stored(project, monkeypatch) -> None:
    monkeypatch.setattr(service, "BATCH_SIZE", 3)
    expected = normalize_sarif(SEMGREP_BYTES, check_type="sast")
    assert len(expected.results) > 3, "the fixture no longer spans two batches"
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    ingest_run(run_id)

    assert len(results_of(run_id)) == len(findings_of(project.id)) == len(expected.results)


def test_the_configured_rule_list_cap_reaches_the_normalizer(project, monkeypatch) -> None:
    monkeypatch.setenv("SECURITY_CHECK_RULES_MAX", "2")
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    ingest_run(run_id)

    run = get_run(run_id)
    assert len(run.evaluated_rule_ids) == 2
    assert run.rules_listing == "fired_only"


# ---------------------------------------------------------------------------
# Eligibility and processing-stage reason codes (spec 4.3, 4.4)
# ---------------------------------------------------------------------------


def _tool_failed(doc: dict[str, Any]) -> None:
    doc["runs"][0]["invocations"][0]["executionSuccessful"] = False


def _results_missing(doc: dict[str, Any]) -> None:
    del doc["runs"][0]["results"]


@pytest.mark.parametrize("api_reasons", [(), ("jwt_upload", "pull_request_trigger")])
@pytest.mark.parametrize(
    ("case", "added"),
    [
        ("clean", []),
        ("tool_failed", ["tool_execution_failed"]),
        ("results_missing", ["results_missing"]),
        ("truncated", ["truncated"]),
    ],
)
def test_eligibility_joins_arrival_and_processing_codes(
    project, monkeypatch, api_reasons, case, added
) -> None:
    data = SEMGREP_BYTES
    if case == "tool_failed":
        data = changed(fx.SEMGREP, _tool_failed)
    elif case == "results_missing":
        data = changed(fx.SEMGREP, _results_missing)
    elif case == "truncated":
        monkeypatch.setattr(
            service, "_limits", lambda: NormalizerLimits(max_stored_results_per_run=2)
        )
    run_id = seed_upload(project.id, data, reasons=api_reasons)

    ingest_run(run_id)

    run = get_run(run_id)
    assert run.processing_status == "completed"
    assert run.baseline_ineligible_reasons == [*api_reasons, *added]
    assert run.baseline_eligible is (not api_reasons and not added)
    seen_as_baseline = [f for f in findings_of(project.id) if f.first_seen_baseline_at]
    assert bool(seen_as_baseline) is bool(run.baseline_eligible and run.results_stored)


# ---------------------------------------------------------------------------
# The finding layer: order key (spec 5.3)
# ---------------------------------------------------------------------------

BASE = datetime(2026, 5, 1, tzinfo=UTC)


def _lines(run_id: uuid.UUID) -> dict[str, int | None]:
    return {r.fingerprint: r.start_line for r in results_of(run_id)}


@pytest.mark.parametrize("processing_order", ["older-first", "newer-first"])
@pytest.mark.parametrize(
    ("newer", "older"),
    [
        # (executed_at offset, received_at offset) in hours.
        pytest.param((5, 6), (1, 7), id="executed_at-beats-later-arrival"),
        pytest.param((None, 9), (8, 10), id="missing-executed_at-uses-received_at"),
        pytest.param((5, 9), (5, 8), id="tie-on-executed_at-by-received_at"),
        pytest.param((20, 9), (8, 10), id="future-executed_at-uses-received_at"),
    ],
)
def test_the_latest_observation_follows_the_order_key(
    project, processing_order, newer, older
) -> None:
    """The two Semgrep fixtures hold the same findings on shifted lines."""

    def seed(spec: tuple[int | None, int], name: str) -> uuid.UUID:
        executed, received = spec
        return seed_upload(
            project.id,
            document(name),
            executed_at=None if executed is None else BASE + timedelta(hours=executed),
            received_at=BASE + timedelta(hours=received),
        )

    newer_id = seed(newer, fx.SEMGREP_SHIFT)
    older_id = seed(older, fx.SEMGREP)
    order = [older_id, newer_id]
    if processing_order == "newer-first":
        order.reverse()

    for run_id in order:
        ingest_run(run_id)

    newer_lines, older_lines = _lines(newer_id), _lines(older_id)
    shared = set(newer_lines) & set(older_lines)
    moved = {f for f in shared if newer_lines[f] != older_lines[f]}
    assert moved, "the fixtures no longer share a finding on different lines"
    received = {newer_id: get_run(newer_id).received_at, older_id: get_run(older_id).received_at}
    first_id = min(received, key=lambda key: received[key])
    for finding in findings_of(project.id):
        if finding.fingerprint not in shared:
            continue
        assert finding.last_seen_run_id == newer_id
        assert finding.last_seen_at == received[newer_id]
        assert finding.start_line == newer_lines[finding.fingerprint]
        assert finding.last_seen_baseline_run_id == newer_id
        assert finding.last_seen_baseline_at == received[newer_id]
        # First observation is the earliest arrival, whatever the order key says.
        assert finding.first_seen_run_id == first_id
        assert finding.first_seen_at == received[first_id]
        assert finding.first_seen_baseline_at == received[first_id]
        assert finding.seen_run_count == 2


@pytest.mark.parametrize("processing_order", ["baseline-first", "baseline-last"])
def test_baseline_columns_move_only_with_baseline_runs(project, processing_order) -> None:
    baseline = seed_upload(project.id, SEMGREP_BYTES, received_at=BASE + timedelta(hours=2))
    earlier = seed_upload(
        project.id, SEMGREP_BYTES, reasons=("jwt_upload",), received_at=BASE + timedelta(hours=1)
    )
    later = seed_upload(
        project.id, SEMGREP_BYTES, reasons=("jwt_upload",), received_at=BASE + timedelta(hours=3)
    )
    order = [baseline, earlier, later]
    if processing_order == "baseline-last":
        order = [later, earlier, baseline]

    for run_id in order:
        ingest_run(run_id)

    for finding in findings_of(project.id):
        assert finding.last_seen_run_id == later
        assert finding.first_seen_run_id == earlier
        assert finding.last_seen_baseline_run_id == baseline
        assert finding.first_seen_baseline_at == BASE + timedelta(hours=2)
        assert finding.last_seen_baseline_at == BASE + timedelta(hours=2)
        assert finding.seen_run_count == 3


def test_an_older_baseline_run_does_not_move_the_baseline_pointer(project) -> None:
    new = seed_upload(project.id, SEMGREP_BYTES, received_at=BASE + timedelta(hours=5))
    old = seed_upload(project.id, SEMGREP_BYTES, received_at=BASE + timedelta(hours=1))
    ingest_run(new)

    ingest_run(old)

    for finding in findings_of(project.id):
        assert finding.last_seen_baseline_run_id == new
        assert finding.first_seen_baseline_at == BASE + timedelta(hours=1)


def test_a_pruned_last_run_leaves_its_time_to_compare_with(project) -> None:
    """``last_seen_run_id`` goes NULL when retention deletes the run."""
    stored = seed_upload(project.id, SEMGREP_BYTES, received_at=BASE + timedelta(hours=5))
    ingest_run(stored)
    with sync_session_scope() as session:
        session.execute(text("DELETE FROM security_check_runs WHERE id = :i"), {"i": stored})
        session.commit()
    assert {f.last_seen_run_id for f in findings_of(project.id)} == {None}
    older = seed_upload(project.id, SEMGREP_BYTES, received_at=BASE + timedelta(hours=1))

    ingest_run(older)

    assert {f.last_seen_run_id for f in findings_of(project.id)} == {None}
    newer = seed_upload(project.id, SEMGREP_BYTES, received_at=BASE + timedelta(hours=9))
    ingest_run(newer)
    assert {f.last_seen_run_id for f in findings_of(project.id)} == {newer}


def test_another_projects_findings_are_separate(project, db_factory) -> None:
    with sync_session_scope() as session:
        other = Project(
            team_id=project.team_id, name="other", slug=f"other-{uuid.uuid4().hex[:8]}"
        )
        session.add(other)
        session.commit()
        other_id = other.id
    first = seed_upload(project.id, SEMGREP_BYTES)
    second = seed_upload(other_id, SEMGREP_BYTES)

    ingest_run(first)
    ingest_run(second)

    assert {f.seen_run_count for f in findings_of(project.id)} == {1}
    assert {f.seen_run_count for f in findings_of(other_id)} == {1}
    assert {r.project_id for r in results_of(second)} == {other_id}


# ---------------------------------------------------------------------------
# Redelivery
# ---------------------------------------------------------------------------


def _snapshot(project_id: uuid.UUID, run_id: uuid.UUID) -> Any:
    run = get_run(run_id)
    return (
        run.processing_status,
        run.processing_attempts,
        run.updated_at,
        sorted((r.id, r.finding_id) for r in results_of(run_id)),
        [(f.id, f.seen_run_count, f.updated_at) for f in findings_of(project_id)],
    )


def test_redelivery_of_a_finished_run_changes_nothing(project) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    ingest_run(run_id)
    before = _snapshot(project.id, run_id)

    assert ingest_run(run_id)["status"] == "already_terminal"

    assert _snapshot(project.id, run_id) == before
    assert len(processing_audits(run_id)) == 1


def test_redelivery_removes_an_original_a_crash_left_after_the_commit(
    project, monkeypatch
) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    # The worker dies between the commit and the delete.
    with monkeypatch.context() as crash:
        crash.setattr(service, "discard_original", lambda _run_id: False)
        ingest_run(run_id)
    assert original_exists(run_id)

    assert ingest_run(run_id)["status"] == "already_terminal"

    assert not original_exists(run_id)


def test_processing_the_same_run_again_counts_it_once(project) -> None:
    other = seed_upload(project.id, SEMGREP_BYTES)
    ingest_run(other)
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    ingest_run(run_id)
    first = {f.fingerprint: f.seen_run_count for f in findings_of(project.id)}
    assert set(first.values()) == {2}
    stored = len(results_of(run_id))
    # As if the run were processed once more over its own rows.
    set_run(run_id, processing_status="queued", processing_attempts=0, baseline_eligible=None)
    write_original(run_id, SEMGREP_BYTES)

    assert ingest_run(run_id)["status"] == "completed"

    assert {f.fingerprint: f.seen_run_count for f in findings_of(project.id)} == first
    assert len(results_of(run_id)) == stored


def test_a_run_somebody_else_holds_is_left_alone(project) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    factory = get_sync_session_factory()
    with factory() as holder:
        holder.execute(
            text("SELECT 1 FROM security_check_runs WHERE id = :i FOR UPDATE"), {"i": run_id}
        )
        started = time.monotonic()

        assert ingest_run(run_id)["status"] == "busy_or_missing"

        assert time.monotonic() - started < 5, "it waited for the lock"
    run = get_run(run_id)
    assert (run.processing_status, run.processing_attempts) == ("queued", 0)
    assert original_exists(run_id)


def test_a_missing_run_is_nothing_to_do() -> None:
    assert ingest_run(uuid.uuid4())["status"] == "busy_or_missing"


# ---------------------------------------------------------------------------
# The judgment lock
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("held_gate", "waits"), [("sast", True), ("iac", False)])
def test_writes_wait_for_the_project_and_gate_lock(project, held_gate, waits) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    factory = get_sync_session_factory()
    done = threading.Event()

    def work() -> None:
        ingest_run(run_id)
        done.set()

    worker = threading.Thread(target=work)
    with factory() as holder:
        service.acquire_judgment_lock(holder, project.id, held_gate)
        worker.start()
        finished_while_held = done.wait(timeout=3 if waits else 30)
        rows_while_held = len(findings_of(project.id))
        holder.rollback()
    worker.join(timeout=30)

    assert finished_while_held is (not waits)
    assert (rows_while_held == 0) is waits
    assert get_run(run_id).processing_status == "completed"


def test_a_lock_that_never_comes_is_a_server_failure_not_a_slow_document(
    project, monkeypatch
) -> None:
    monkeypatch.setattr(service, "security_check_ingest_lock_timeout_seconds", lambda: 1)
    monkeypatch.setenv("SECURITY_CHECK_INGEST_MAX_ATTEMPTS", "1")
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    with get_sync_session_factory()() as holder:
        service.acquire_judgment_lock(holder, project.id, "sast")

        outcome = ingest_run(run_id)

        holder.rollback()
    assert outcome["failure_code"] == "database_error"


# ---------------------------------------------------------------------------
# Failures the document is responsible for
# ---------------------------------------------------------------------------


def _assert_failed(
    project_id: uuid.UUID, run_id: uuid.UUID, code: str, api_reasons: tuple[str, ...] = ()
) -> Any:
    run = get_run(run_id)
    assert (run.processing_status, run.processing_failure_code) == ("failed", code)
    assert run.baseline_eligible is False
    assert run.baseline_ineligible_reasons == [*api_reasons, "processing_failed"]
    assert run.processing_error
    assert run.document_path is None
    assert results_of(run_id) == []
    assert findings_of(project_id) == []
    assert not original_exists(run_id)
    [audit] = processing_audits(run_id)
    assert _diff(audit)["new_status"] == "failed"
    assert _diff(audit)["processing_failure_code"] == code
    assert audit.group_id is not None
    return run


@pytest.mark.parametrize(
    ("data", "normalizer_code"),
    [
        (b'{"version": "2.0.0", "runs": []}', "unsupported_version"),
        (b'{"version": "2.1.0"', "invalid_json"),
        (b'{"version": "2.1.0", "runs": []}', "invalid_structure"),
        (
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {"tool": {"driver": {"name": "semgrep"}}, "results": []},
                        {"tool": {"driver": {"name": "checkov"}}, "results": []},
                    ],
                }
            ).encode(),
            "multiple_tool_families",
        ),
    ],
)
def test_a_refused_document_fails_the_run_at_once(
    project, workspace, data, normalizer_code
) -> None:
    reasons = ("not_designated_key",)
    run_id = seed_upload(project.id, data, reasons=reasons)

    outcome = ingest_run(run_id)

    assert outcome["failure_code"] == "document_invalid"
    run = _assert_failed(project.id, run_id, "document_invalid", reasons)
    assert run.processing_attempts == 1
    assert _diff(processing_audits(run_id)[0])["normalizer_error_code"] == normalizer_code
    assert workspace_files(workspace) == []


@pytest.mark.parametrize("where", ["normalize", "cleaned-copy", "after-writes"])
def test_the_soft_time_limit_fails_the_run_as_the_documents_fault(
    project, workspace, monkeypatch, where
) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    def too_slow(*_args: Any, **_kwargs: Any) -> Any:
        raise SoftTimeLimitExceeded()

    if where == "normalize":
        monkeypatch.setattr(service, "normalize_sarif", too_slow)
    elif where == "cleaned-copy":
        monkeypatch.setattr(service, "write_cleaned_sarif", too_slow)
    else:
        # Findings and occurrences are already written, uncommitted.
        monkeypatch.setattr(service, "_add_audit", _raise_once(too_slow, service._add_audit))

    outcome = ingest_run(run_id)

    assert outcome["failure_code"] == "processing_time_limit"
    _assert_failed(project.id, run_id, "processing_time_limit")
    assert workspace_files(workspace) == []


def test_a_soft_limit_after_the_commit_does_not_fail_a_completed_run(
    project, monkeypatch
) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    def too_slow(_run_id: uuid.UUID) -> bool:
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(service, "discard_original", too_slow)

    assert ingest_run(run_id)["status"] == "already_terminal"

    assert get_run(run_id).processing_status == "completed"
    assert results_of(run_id)


def _raise_once(first: Any, then: Any) -> Any:
    calls: list[int] = []

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        return first() if len(calls) == 1 else then(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Failures the server is responsible for
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("damage", ["missing", "not-gzip", "cut", "other-bytes", "longer"])
def test_an_unusable_original_fails_the_run_at_once(project, damage) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    path = files.incoming_document_path(run_id)
    code = "original_corrupt"
    if damage == "missing":
        path.unlink()
        code = "original_missing"
    elif damage == "not-gzip":
        path.write_bytes(SEMGREP_BYTES)
    elif damage == "cut":
        path.write_bytes(path.read_bytes()[:-20])
    elif damage == "other-bytes":
        path.write_bytes(gzip.compress(SEMGREP_BYTES.replace(b"semgrep", b"semgreq")))
    else:
        path.write_bytes(gzip.compress(SEMGREP_BYTES + b" " * 10_000_000))

    outcome = ingest_run(run_id)

    assert outcome["failure_code"] == code
    run = _assert_failed(project.id, run_id, code)
    assert run.processing_attempts == 1


def test_a_replaced_original_is_not_read_past_the_recorded_size(
    project, monkeypatch
) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    files.incoming_document_path(run_id).write_bytes(gzip.compress(b" " * 50_000_000))
    sizes: list[int] = []
    real = gzip.GzipFile.read

    def spy(self: gzip.GzipFile, size: int = -1) -> bytes:
        sizes.append(size)
        return real(self, size)

    monkeypatch.setattr(gzip.GzipFile, "read", spy)

    ingest_run(run_id)

    assert sizes == [len(SEMGREP_BYTES) + 1]


def _database_error() -> Exception:
    return OperationalError("INSERT ... 'sensitive-value'", {}, Exception("sensitive-value"))


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (lambda: PermissionError("sensitive-value"), "storage_error"),
        (lambda: OSError(28, "sensitive-value"), "storage_error"),
        (_database_error, "database_error"),
        (lambda: RuntimeError("sensitive-value"), "internal_error"),
    ],
    ids=["permission", "disk-full", "database", "defect"],
)
def test_a_passing_fault_is_retried_then_recorded_by_kind(
    project, workspace, monkeypatch, caplog, error, code
) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    def fail(*_args: Any, **_kwargs: Any) -> None:
        raise error()

    # After the cleaned copy is on disk and rows are written, not committed.
    monkeypatch.setattr(service, "_add_audit", _failing_for_completion(fail, service._add_audit))

    for attempt in (1, 2):
        result = security_check_ingest_task.apply(args=(str(run_id),))
        assert result.failed()
        assert type(result.result).__name__ == "AttemptFailed"
        # Neither what Celery would log nor our own log quotes the cause.
        assert "sensitive-value" not in str(result.result)
        assert "sensitive-value" not in str(result.traceback)
        run = get_run(run_id)
        assert (run.processing_status, run.processing_attempts) == ("processing", attempt)
        assert original_exists(run_id), "the next attempt needs the original"
        assert results_of(run_id) == []
        assert processing_audits(run_id) == []

    outcome = ingest_run(run_id)

    assert outcome["failure_code"] == code
    run = _assert_failed(project.id, run_id, code)
    assert run.processing_attempts == 3
    assert workspace_files(workspace) == [], "the cleaned copy of a failed run remains"
    assert "sensitive-value" not in caplog.text
    assert "sensitive-value" not in (run.processing_error or "")


def _failing_for_completion(fail: Any, real: Any) -> Any:
    """Raise while completing; let the failure's own audit row be written."""

    def wrapper(session: Any, run: Any, **kwargs: Any) -> Any:
        if run.processing_status == "completed":
            fail()
        return real(session, run, **kwargs)

    return wrapper


def test_a_fault_that_passes_lets_the_next_attempt_complete(project, monkeypatch) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    real = write_cleaned_sarif

    def full_disk_once(*args: Any, **kwargs: Any) -> None:
        monkeypatch.setattr(service, "write_cleaned_sarif", real)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(service, "write_cleaned_sarif", full_disk_once)
    with pytest.raises(service.AttemptFailed):
        ingest_run(run_id)

    assert ingest_run(run_id)["status"] == "completed"

    run = get_run(run_id)
    assert (run.processing_status, run.processing_attempts) == ("completed", 2)
    assert len(processing_audits(run_id)) == 1


@pytest.mark.parametrize("limit", [1, 2])
def test_the_attempt_cap_is_read_when_the_task_runs(project, monkeypatch, limit) -> None:
    monkeypatch.setenv("SECURITY_CHECK_INGEST_MAX_ATTEMPTS", str(limit))
    run_id = seed_upload(
        project.id, SEMGREP_BYTES, processing_status="processing", processing_attempts=limit
    )

    assert ingest_run(run_id)["status"] == "exhausted"

    run = _assert_failed(project.id, run_id, "attempts_exhausted")
    assert run.processing_attempts == limit


# ---------------------------------------------------------------------------
# Whose fault: the normalizer's and the cleaner's own errors
# ---------------------------------------------------------------------------


def test_a_defect_inside_the_normalizer_is_the_servers_after_the_cap(
    project, monkeypatch
) -> None:
    """``normalize_sarif`` wraps what it did not expect as ``internal_error``."""
    import integrations.sarif.normalizer as normalizer

    def defect(*_args: Any, **_kwargs: Any) -> Any:
        raise KeyError("sensitive-value")

    monkeypatch.setattr(normalizer, "_normalize", defect)
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    for attempt in (1, 2):
        with pytest.raises(service.AttemptFailed):
            ingest_run(run_id)
        assert get_run(run_id).processing_status == "processing"
        assert get_run(run_id).processing_attempts == attempt

    assert ingest_run(run_id)["failure_code"] == "internal_error"

    run = _assert_failed(project.id, run_id, "internal_error")
    assert run.processing_attempts == 3
    # Bounded: another delivery does not start a fourth attempt.
    assert ingest_run(run_id)["status"] == "already_terminal"


def test_a_document_over_a_limit_stays_the_documents_fault(project, monkeypatch) -> None:
    import integrations.sarif.normalizer as normalizer

    def out_of_memory(*_args: Any, **_kwargs: Any) -> Any:
        raise MemoryError

    monkeypatch.setattr(normalizer, "_normalize", out_of_memory)
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    assert ingest_run(run_id)["failure_code"] == "document_invalid"

    assert _diff(processing_audits(run_id)[0])["normalizer_error_code"] == "resource_limit"


@pytest.mark.parametrize(
    "error", [TypeError, ValueError, KeyError, RecursionError, AssertionError, MemoryError]
)
def test_a_defect_in_the_cleaned_copy_step_is_the_servers_after_the_cap(
    project, workspace, monkeypatch, error
) -> None:
    """As for the normalizer's ``internal_error``: the attempt cap bounds it,
    and the same upload may be sent again."""
    import integrations.sarif.cleaned as cleaned

    def defect(*_args: Any, **_kwargs: Any) -> Any:
        raise error("sensitive-value")

    monkeypatch.setattr(cleaned, "_write_run", defect)
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    for attempt in (1, 2):
        with pytest.raises(service.AttemptFailed) as raised:
            ingest_run(run_id)
        assert "sensitive-value" not in str(raised.value)
        run = get_run(run_id)
        assert (run.processing_status, run.processing_attempts) == ("processing", attempt)
        assert original_exists(run_id)

    assert ingest_run(run_id)["failure_code"] == "internal_error"

    run = _assert_failed(project.id, run_id, "internal_error")
    assert run.processing_attempts == 3
    assert "sensitive-value" not in (run.processing_error or "")
    assert workspace_files(workspace) == []
    assert ingest_run(run_id)["status"] == "already_terminal"


def test_a_copy_over_its_ceiling_fails_the_run_and_leaves_no_file(
    project, workspace, monkeypatch
) -> None:
    import integrations.sarif.cleaned as cleaned

    monkeypatch.setattr(cleaned, "cleaned_output_limit", lambda _size: 200)
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    assert ingest_run(run_id)["failure_code"] == "document_invalid"

    _assert_failed(project.id, run_id, "document_invalid")
    assert _diff(processing_audits(run_id)[0])["normalizer_error_code"] == "resource_limit"
    assert workspace_files(workspace) == []


# ---------------------------------------------------------------------------
# Nothing of the document in what Celery is given to log
# ---------------------------------------------------------------------------

MARKER = "MARKER-document-content-5e1d"


def _quoting(kind: str) -> BaseException:
    """An error whose text quotes the document, as SQLAlchemy's does."""
    from sqlalchemy.exc import StatementError

    if kind == "database":
        statement = "INSERT INTO t VALUES (%(message)s)"
        error: BaseException = StatementError(
            "boom", statement, {"message": MARKER}, Exception()
        )
        return error
    if kind == "soft-limit":
        late: BaseException = SoftTimeLimitExceeded(MARKER)
        return late
    if kind == "document":
        return SarifError("invalid_structure", MARKER)
    if kind == "missing":
        return service.OriginalMissing(MARKER)
    if kind == "corrupt":
        return service.OriginalCorrupt(MARKER)
    return RuntimeError(MARKER)


def _everything_about(error: BaseException, formatted: str) -> str:
    """The formatted traceback, and every exception reachable from this one."""
    import traceback

    seen: list[str] = [formatted, "".join(traceback.format_exception(error))]
    stack: list[BaseException | None] = [error]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        seen.append(str(current) + repr(current))
        stack += [current.__cause__, current.__context__]
    return "\n".join(seen)


@pytest.mark.parametrize(
    "kind", ["database", "defect", "soft-limit", "document", "missing", "corrupt"]
)
@pytest.mark.parametrize("cap", [1, 3])
def test_a_failure_while_recording_a_failure_chains_nothing(
    project, monkeypatch, caplog, kind, cap
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_INGEST_MAX_ATTEMPTS", str(cap))
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    def original(*_args: Any, **_kwargs: Any) -> Any:
        raise _quoting(kind)

    def recording_fails(*_args: Any, **_kwargs: Any) -> Any:
        raise _quoting("database")

    monkeypatch.setattr(service, "process_claimed_run", original)
    monkeypatch.setattr(service, "fail_run", recording_fails)

    result = security_check_ingest_task.apply(args=(str(run_id),))

    assert result.failed()
    assert MARKER not in _everything_about(result.result, str(result.traceback))
    assert MARKER not in caplog.text


@pytest.mark.parametrize(
    "kind", ["database", "defect", "soft-limit", "document", "missing", "corrupt"]
)
def test_the_handlers_chain_nothing_even_without_the_task_boundary(
    project, monkeypatch, kind
) -> None:
    """The inner layer on its own: the boundary around the task would hide a
    handler that records the failure while still handling the original error."""
    import tasks.security_check_ingest as task_module

    monkeypatch.setenv("SECURITY_CHECK_INGEST_MAX_ATTEMPTS", "1")
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    def original(*_args: Any, **_kwargs: Any) -> Any:
        raise _quoting(kind)

    def recording_fails(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("recording failed")

    monkeypatch.setattr(service, "process_claimed_run", original)
    monkeypatch.setattr(service, "fail_run", recording_fails)

    with pytest.raises(RuntimeError, match="recording failed") as raised:
        task_module._attempt(run_id)

    assert raised.value.__context__ is None
    # A document message is stored on purpose, so only the chain is judged.
    assert MARKER not in _everything_about(raised.value, "")


@pytest.mark.parametrize("kind", ["database", "defect", "soft-limit"])
def test_a_failure_while_claiming_chains_nothing(project, monkeypatch, caplog, kind) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise _quoting(kind)

    monkeypatch.setattr(service, "claim_run", broken)

    result = security_check_ingest_task.apply(args=(str(uuid.uuid4()),))

    assert result.failed()
    assert MARKER not in _everything_about(result.result, str(result.traceback))
    assert MARKER not in caplog.text


# ---------------------------------------------------------------------------
# A worker that dies
# ---------------------------------------------------------------------------

_DYING_WORKER = textwrap.dedent(
    """
    import os, signal, sys, uuid
    from services import security_check_ingest_service as service
    from tasks.security_check_ingest import run_ingest

    real = service.persist_results

    def die_after_the_writes(*args, **kwargs):
        real(*args, **kwargs)
        print("written", flush=True)
        os.kill(os.getpid(), signal.SIGKILL)

    service.persist_results = die_after_the_writes
    run_ingest(uuid.UUID(sys.argv[1]))
    """
)


def _kill_a_worker_on(run_id: uuid.UUID) -> None:
    process = subprocess.run(
        [sys.executable, "-c", _DYING_WORKER, str(run_id)],
        cwd=BACKEND_ROOT,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert process.returncode == -signal.SIGKILL, process.stderr
    # The kill really happened inside the processing transaction.
    assert "written" in process.stdout, process.stderr


def test_a_killed_worker_leaves_its_attempt_and_the_cap_ends_the_loop(
    project, workspace
) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)

    for attempt in (1, 2, 3):
        _kill_a_worker_on(run_id)
        run = get_run(run_id)
        assert (run.processing_status, run.processing_attempts) == ("processing", attempt)
        assert results_of(run_id) == [] and findings_of(project.id) == []
        assert original_exists(run_id)

    assert ingest_run(run_id)["status"] == "exhausted"

    run = _assert_failed(project.id, run_id, "attempts_exhausted")
    assert run.processing_attempts == 3
    assert workspace_files(workspace) == [], "the killed worker's cleaned copy remains"


# ---------------------------------------------------------------------------
# Audit exclusion (D1-5)
# ---------------------------------------------------------------------------


async def test_occurrences_and_findings_are_not_audited_but_runs_are(
    project, db_factory
) -> None:
    """On an API session, where the audit listener is installed."""
    from core.audit import install_audit_listeners
    from models import SecurityCheckRun

    install_audit_listeners(db_factory)
    async with db_factory() as session:
        run = SecurityCheckRun(
            project_id=project.id,
            check_type="sast",
            source="sarif_upload",
            document_sha256="a" * 64,
            document_bytes=1,
        )
        session.add(run)
        await session.flush()
        now = datetime.now(tz=UTC)
        finding = SecurityFinding(
            project_id=project.id,
            check_type="sast",
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family="semgrep",
            rule_id="r",
            fingerprint_basis="line",
            severity="low",
            first_seen_at=now,
            last_seen_at=now,
        )
        session.add(finding)
        await session.flush()
        occurrence = SecurityCheckResult(
            run_id=run.id,
            project_id=project.id,
            check_type="sast",
            finding_id=finding.id,
            rule_id="r",
            severity="low",
            sarif_level="note",
            fingerprint=finding.fingerprint,
            fingerprint_version=1,
            fingerprint_basis="line",
            rule_tool_family="semgrep",
            message="m",
        )
        session.add(occurrence)
        await session.commit()
        ids = [str(run.id), str(finding.id), str(occurrence.id)]
        tables = (
            await session.execute(
                select(AuditLog.target_table).where(AuditLog.target_id.in_(ids))
            )
        ).scalars()
        assert list(tables) == ["security_check_runs"]


def test_processing_writes_exactly_one_audit_row(project) -> None:
    run_id = seed_upload(project.id, SEMGREP_BYTES)
    with sync_session_scope() as session:
        before = session.execute(select(func.max(AuditLog.created_at))).scalar_one()

    ingest_run(run_id)

    with sync_session_scope() as session:
        new = session.execute(
            select(AuditLog.target_table).where(AuditLog.group_id == project.team_id)
            .where(AuditLog.created_at > (before or BASE))
        ).scalars().all()
    assert new == ["security_check_runs"]


# ---------------------------------------------------------------------------
# Rule rows
# ---------------------------------------------------------------------------


def _many_files(loaded: dict[str, Any], copies: int) -> None:
    results = loaded["runs"][0]["results"]
    clones = []
    for copy in range(copies):
        for result in results:
            clone = json.loads(json.dumps(result))
            location = clone["locations"][0]["physicalLocation"]["artifactLocation"]
            location["uri"] = f"copy{copy}/{location['uri']}"
            clones.append(clone)
    loaded["runs"][0]["results"] = clones


def test_rule_information_is_stored_once_across_results_and_runs(project) -> None:
    raw = fx.load(fx.SEMGREP)["runs"][0]
    fired = {result["ruleId"] for result in raw["results"]}
    described = {rule["id"]: rule for rule in raw["tool"]["driver"]["rules"]}
    data = changed(fx.SEMGREP, lambda loaded: _many_files(loaded, 5))

    first = seed_upload(project.id, data)
    ingest_run(first)
    rules = _rules_of(project.id)
    assert len(results_of(first)) > len(rules) == len(fired)
    assert {rule.help_uri for rule in rules} == {
        described[rule_id].get("helpUri") for rule_id in fired
    }
    assert {r.rule_info_id for r in results_of(first)} == {rule.id for rule in rules}
    # Nothing of the rule is copied onto the occurrence.
    assert all(r.tags == [] for r in results_of(first))

    second = seed_upload(project.id, data)
    assert ingest_run(second)["status"] == "completed"
    assert {rule.id for rule in _rules_of(project.id)} == {rule.id for rule in rules}
    assert {r.rule_info_id for r in results_of(second)} == {rule.id for rule in rules}


def test_a_message_taken_from_the_rule_is_not_copied(project) -> None:
    data = document(fx.GITLEAKS_SWAP)
    run_id = seed_upload(project.id, data, check_type="secret_detection")
    ingest_run(run_id)
    rows = results_of(run_id)
    assert rows
    assert all(r.message is None and r.message_rule_id == r.rule_info_id for r in rows)


def test_a_changed_rule_text_keeps_what_older_runs_saw(project) -> None:
    def reword(loaded: dict[str, Any]) -> None:
        for rule in loaded["runs"][0]["tool"]["driver"]["rules"]:
            rule["helpUri"] = "https://example.com/new"

    first = seed_upload(project.id, SEMGREP_BYTES)
    ingest_run(first)
    before = _effective(first)
    second = seed_upload(project.id, changed(fx.SEMGREP, reword))
    ingest_run(second)

    assert _effective(first) == before
    assert {value[1] for value in _effective(second).values()} == {"https://example.com/new"}


def test_message_strings_and_result_tags(project) -> None:
    """No recorded tool output uses ``messageStrings``, so this one is built."""
    results = [
        {
            "ruleId": "r",
            "message": {"id": "default"},
            "properties": {"tags": ["rule-tag", f"own-{n % 2}"]},
            "locations": [
                {"physicalLocation": {"artifactLocation": {"uri": f"f{n}.py"}}}
            ],
        }
        for n in range(4)
    ]
    rule = {
        "id": "r",
        "shortDescription": {"text": "short"},
        "messageStrings": {"default": {"text": "from the table"}},
        "properties": {"tags": ["rule-tag"]},
    }
    data = fx.encode(
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "x", "rules": [rule]}}, "results": results}],
        }
    )
    run_id = seed_upload(project.id, data)
    ingest_run(run_id)

    rules = {rule.description: rule for rule in _rules_of(project.id)}
    assert set(rules) == {"short", "from the table"}
    assert (rules["from the table"].tags, rules["from the table"].help_uri) == ([], None)
    rows = results_of(run_id)
    assert {r.message_rule_id for r in rows} == {rules["from the table"].id}
    assert {r.rule_info_id for r in rows} == {rules["short"].id}
    assert sorted(r.tags for r in rows) == [["own-0"], ["own-0"], ["own-1"], ["own-1"]]
    assert {tuple(value[2]) for value in _effective(run_id).values()} == {
        ("rule-tag", "own-0"),
        ("rule-tag", "own-1"),
    }


def test_a_password_in_a_url_inside_a_dast_path_is_not_stored(project, workspace) -> None:
    def embed(password: str) -> bytes:
        def change(loaded: dict[str, Any]) -> None:
            for result in loaded["runs"][0]["results"]:
                location = result["locations"][0]["physicalLocation"]["artifactLocation"]
                path, mark, query = location["uri"].partition("?")
                nested = f"/to/https://svc:{password}@inner.example.com/cb"
                location["uri"] = path + nested + mark + query

        return changed(fx.ZAP, change)

    first = seed_upload(project.id, embed("Sup3rS3cret"), check_type="dast")
    ingest_run(first)

    rows = results_of(first)
    assert rows
    for row in rows:
        assert row.location_uri is not None and row.resource_key is not None
        for value in (row.location_uri, row.resource_key):
            assert "/to/https://inner.example.com/cb" in value
    path = get_run(first).document_path
    assert path is not None
    cleaned = gzip.decompress((workspace / "security-checks" / path).read_bytes())
    assert b"inner.example.com/cb" in cleaned
    assert b"Sup3rS3cret" not in cleaned

    # The password is no part of the identity either.
    second = seed_upload(project.id, embed("other"), check_type="dast")
    ingest_run(second)
    assert {r.fingerprint for r in results_of(second)} == {r.fingerprint for r in rows}
