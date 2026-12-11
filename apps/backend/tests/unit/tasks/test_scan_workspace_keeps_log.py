"""A finished scan keeps its ``scan.log`` for ``GET /v1/scans/{id}/log``.

The scan tasks used to ``rmtree`` the whole ``<root>/<scan_id>/`` workspace in
their ``finally``, and ``scan.log`` lives in that directory, so every finished
scan's log download answered 404. These tests run each task's real ``finally``
(``tasks._progress.remove_scan_workspace``) and check that ``scan.log``
survives while the rest of the workspace goes.

They also pin the failure line: a scan that fails before any tool writes a
line (a failed fetch, say) gets the failure reason on its log, so the log
panel and the download are not empty.

Uses the fake-session harness of ``test_scan_timeout`` / ``test_scan_chaos``
(no DB, no real tools); the Redis client is a MagicMock and the disk log is
real.
"""

from __future__ import annotations

import importlib
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest


@pytest.fixture
def progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """``tasks._progress`` with the disk log on and Redis mocked out."""
    from tasks import _progress

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("SCAN_LOG_PERSIST_ENABLED", "true")
    monkeypatch.setattr(_progress, "_get_client", lambda: MagicMock())
    yield _progress
    for key in list(_progress._log_files.keys()):
        _progress.close_log_file(key)
    _progress.reset_publisher_for_tests()


# ---------------------------------------------------------------------------
# remove_scan_workspace
# ---------------------------------------------------------------------------


def test_remove_scan_workspace_keeps_scan_log_and_removes_everything_else(
    progress: Any, tmp_path: Path
) -> None:
    scan_id = uuid.uuid4()
    workspace = tmp_path / str(scan_id)
    progress.publish_log(scan_id, stage="cdxgen", stream="stdout", line="resolved 3 packages")
    (workspace / "sbom.json").write_text("{}")
    (workspace / "source" / "repo").mkdir(parents=True)
    (workspace / "source" / "repo" / "main.py").write_text("print()\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("not ours")
    (workspace / "link-to-dir").symlink_to(outside, target_is_directory=True)

    progress.remove_scan_workspace(scan_id, workspace)

    assert sorted(p.name for p in workspace.iterdir()) == ["scan.log"]
    assert "[cdxgen/stdout] resolved 3 packages" in (workspace / "scan.log").read_text()
    # A symlinked directory is unlinked, not followed.
    assert (outside / "keep.txt").exists()
    # The cached handle was closed, so a later write re-opens the file.
    assert str(scan_id) not in progress._log_files


def test_remove_scan_workspace_removes_a_workspace_without_a_log(
    progress: Any, tmp_path: Path
) -> None:
    scan_id = uuid.uuid4()
    workspace = tmp_path / str(scan_id)
    (workspace / "source").mkdir(parents=True)
    (workspace / "source" / "a.txt").write_text("a")

    progress.remove_scan_workspace(scan_id, workspace)

    assert not workspace.exists()


def test_remove_scan_workspace_does_not_keep_a_symlink_named_scan_log(
    progress: Any, tmp_path: Path
) -> None:
    scan_id = uuid.uuid4()
    workspace = tmp_path / str(scan_id)
    workspace.mkdir()
    target = tmp_path / "elsewhere.txt"
    target.write_text("x")
    (workspace / "scan.log").symlink_to(target)

    progress.remove_scan_workspace(scan_id, workspace)

    assert not workspace.exists()
    assert target.exists()


def test_remove_scan_workspace_tolerates_a_missing_workspace(progress: Any, tmp_path: Path) -> None:
    progress.remove_scan_workspace(uuid.uuid4(), tmp_path / "never-created")


# ---------------------------------------------------------------------------
# The tasks' finally
# ---------------------------------------------------------------------------

# (module, task attribute, re-run reset hook, terminal failure recorder)
_TASKS = [
    pytest.param(
        "tasks.scan_source",
        "scan_source_task",
        "_reset_scan_for_rerun",
        "_record_terminal_failure",
        id="scan_source",
    ),
    pytest.param(
        "tasks.scan_container",
        "scan_container_task",
        "_reset_for_rerun",
        "_record_terminal_failure",
        id="scan_container",
    ),
    pytest.param(
        "tasks.ingest_sbom",
        "ingest_sbom_task",
        "_reset_scan_for_rerun",
        "record_terminal_failure",
        id="ingest_sbom",
    ),
]


@pytest.mark.parametrize(("module_name", "task_attr", "reset_hook", "recorder"), _TASKS)
def test_failed_scan_keeps_its_log_after_the_task_cleans_up(
    progress: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    module_name: str,
    task_attr: str,
    reset_hook: str,
    recorder: str,
) -> None:
    mod = importlib.import_module(module_name)
    monkeypatch.setattr(mod, "workspace_root", lambda: str(tmp_path))

    scan_uuid = uuid.uuid4()
    workspace = tmp_path / str(scan_uuid)

    class _FakeScan:
        status = "queued"
        project_id = uuid.uuid4()
        scan_metadata = {"image_ref": "alpine:3.19"}
        id = scan_uuid
        ref = None

    class _FakeProject:
        id = _FakeScan.project_id
        git_url = None

    @contextmanager
    def fake_scope() -> Any:
        class _S:
            def get(self, model: Any, _ident: Any) -> Any:
                return _FakeScan() if model.__name__ == "Scan" else _FakeProject()

            def execute(self, *_a: Any, **_k: Any) -> Any:
                return None

            def commit(self) -> None:
                pass

        yield _S()

    monkeypatch.setattr(mod, "sync_session_scope", fake_scope)
    monkeypatch.setattr(mod, reset_hook, lambda *_a: None)
    monkeypatch.setattr(mod, "_mark_running", lambda *_a: None)

    def pipeline(**_kwargs: Any) -> None:
        workspace.mkdir(parents=True, exist_ok=True)
        (workspace / "tool-output.json").write_text("{}")
        progress.publish_log(scan_uuid, stage="trivy", stream="stderr", line="trivy: db missing")
        raise RuntimeError("stage crashed")

    monkeypatch.setattr(mod, "_run_pipeline", pipeline)
    recorded: list[str] = []
    monkeypatch.setattr(mod, recorder, lambda _su, msg: recorded.append(msg))

    getattr(mod, task_attr).run(str(scan_uuid))

    assert recorded and "stage crashed" in recorded[0]
    assert sorted(p.name for p in workspace.iterdir()) == ["scan.log"]
    assert "[trivy/stderr] trivy: db missing" in (workspace / "scan.log").read_text()


# ---------------------------------------------------------------------------
# The failure line
# ---------------------------------------------------------------------------


def _fake_failure_scope(scan: Any) -> Any:
    @contextmanager
    def scope() -> Any:
        class _S:
            def get(self, _model: Any, _ident: Any) -> Any:
                return scan

        yield _S()

    return scope


@pytest.mark.parametrize(
    ("module_name", "recorder", "mark_failed_attr"),
    [
        pytest.param("tasks._scan_pipeline", "record_terminal_failure", "mark_failed", id="shared"),
        pytest.param(
            "tasks.scan_container",
            "_record_terminal_failure",
            "_mark_failed",
            id="scan_container",
        ),
    ],
)
@pytest.mark.parametrize("recorded_as_failed", [True, False])
def test_terminal_failure_writes_its_reason_on_the_scan_log_only_when_recorded(
    progress: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    module_name: str,
    recorder: str,
    mark_failed_attr: str,
    recorded_as_failed: bool,
) -> None:
    mod = importlib.import_module(module_name)
    scan_uuid = uuid.uuid4()

    class _FakeScan:
        id = scan_uuid
        current_step = "fetch"

    monkeypatch.setattr(mod, "sync_session_scope", _fake_failure_scope(_FakeScan()))
    monkeypatch.setattr(mod, mark_failed_attr, lambda *_a: recorded_as_failed)

    getattr(mod, recorder)(scan_uuid, "fetch aborted: git clone exited 128")

    log_path = tmp_path / str(scan_uuid) / "scan.log"
    if recorded_as_failed:
        assert "[fetch/stderr] fetch aborted: git clone exited 128" in log_path.read_text()
    else:
        # A scan that had already ended (cancelled, say) keeps its own story.
        assert not log_path.exists()


def test_failure_line_falls_back_to_a_stage_name_when_none_was_set(
    progress: Any, tmp_path: Path
) -> None:
    from tasks._scan_pipeline import publish_failure_log_line

    scan_uuid = uuid.uuid4()

    class _FakeScan:
        id = scan_uuid
        current_step = None

    publish_failure_log_line(_FakeScan(), "project no longer exists")  # type: ignore[arg-type]

    body = (tmp_path / str(scan_uuid) / "scan.log").read_text()
    assert "[failed/stderr] project no longer exists" in body


def test_multi_line_failure_reason_becomes_one_log_entry_per_line(
    progress: Any, tmp_path: Path
) -> None:
    from tasks._scan_pipeline import publish_failure_log_line

    scan_uuid = uuid.uuid4()

    class _FakeScan:
        id = scan_uuid
        current_step = "fetch"

    message = (
        "fetch aborted: git clone exited 128: Cloning into 'repo'...\n"
        "\n"
        "fatal: could not read Username for 'https://github.com'"
    )
    publish_failure_log_line(_FakeScan(), message)  # type: ignore[arg-type]

    lines = (tmp_path / str(scan_uuid) / "scan.log").read_text().splitlines()
    assert len(lines) == 2
    assert lines[0].endswith(
        "[fetch/stderr] fetch aborted: git clone exited 128: Cloning into 'repo'..."
    )
    assert lines[1].endswith(
        "[fetch/stderr] fatal: could not read Username for 'https://github.com'"
    )


def test_remove_scan_workspace_unlinks_a_symlinked_workspace_without_entering_it(
    progress: Any, tmp_path: Path
) -> None:
    scan_id = uuid.uuid4()
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "sub").mkdir(parents=True)
    (elsewhere / "data.txt").write_text("keep")
    (elsewhere / "sub" / "more.txt").write_text("keep")
    workspace = tmp_path / str(scan_id)
    workspace.symlink_to(elsewhere, target_is_directory=True)

    progress.remove_scan_workspace(scan_id, workspace)

    assert not workspace.is_symlink() and not workspace.exists()
    assert (elsewhere / "data.txt").read_text() == "keep"
    assert (elsewhere / "sub" / "more.txt").read_text() == "keep"


# ---------------------------------------------------------------------------
# Re-runs on the same scan id
# ---------------------------------------------------------------------------


def test_mark_log_restart_writes_a_separator_only_when_a_log_exists(
    progress: Any, tmp_path: Path
) -> None:
    first_run = uuid.uuid4()
    progress.mark_log_restart(first_run)
    assert not (tmp_path / str(first_run)).exists()

    rerun = uuid.uuid4()
    progress.publish_log(rerun, stage="cdxgen", stream="stdout", line="attempt one")
    progress.mark_log_restart(rerun)

    lines = (tmp_path / str(rerun) / "scan.log").read_text().splitlines()
    assert lines[0].endswith("[cdxgen/stdout] attempt one")
    assert lines[1].endswith(f"[pipeline/stdout] {progress.ATTEMPT_RESTARTED_LINE}")


@pytest.mark.parametrize(("module_name", "task_attr", "reset_hook", "recorder"), _TASKS)
def test_rerun_separates_attempts_and_gets_a_fresh_line_budget(
    progress: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    module_name: str,
    task_attr: str,
    reset_hook: str,
    recorder: str,
) -> None:
    """A redelivered task appends to the earlier attempt's log.

    The earlier attempt used up the whole line budget in this worker process,
    so the new attempt's lines only reach the log when the task resets the
    budget at entry.
    """
    monkeypatch.setenv("SCAN_LOG_MAX_LINES_PER_SCAN", "2")
    mod = importlib.import_module(module_name)
    monkeypatch.setattr(mod, "workspace_root", lambda: str(tmp_path))
    scan_uuid = uuid.uuid4()
    workspace = tmp_path / str(scan_uuid)
    progress.publish_log(scan_uuid, stage="cdxgen", stream="stdout", line="first attempt 1")
    progress.publish_log(scan_uuid, stage="cdxgen", stream="stdout", line="first attempt 2")

    class _FakeScan:
        status = "running"
        project_id = uuid.uuid4()
        scan_metadata = {"image_ref": "alpine:3.19"}
        id = scan_uuid
        ref = None

    class _FakeProject:
        id = _FakeScan.project_id
        git_url = None

    @contextmanager
    def fake_scope() -> Any:
        class _S:
            def get(self, model: Any, _ident: Any) -> Any:
                return _FakeScan() if model.__name__ == "Scan" else _FakeProject()

            def execute(self, *_a: Any, **_k: Any) -> Any:
                return None

            def commit(self) -> None:
                pass

        yield _S()

    monkeypatch.setattr(mod, "sync_session_scope", fake_scope)
    monkeypatch.setattr(mod, reset_hook, lambda *_a: None)
    monkeypatch.setattr(mod, "_mark_running", lambda *_a: None)

    def pipeline(**_kwargs: Any) -> None:
        progress.publish_log(scan_uuid, stage="trivy", stream="stdout", line="second attempt")
        raise RuntimeError("stage crashed")

    monkeypatch.setattr(mod, "_run_pipeline", pipeline)
    monkeypatch.setattr(mod, recorder, lambda *_a: None)

    getattr(mod, task_attr).run(str(scan_uuid))

    lines = (workspace / "scan.log").read_text().splitlines()
    assert [line.split(" ", 1)[1] for line in lines] == [
        "[cdxgen/stdout] first attempt 1",
        "[cdxgen/stdout] first attempt 2",
        f"[pipeline/stdout] {progress.ATTEMPT_RESTARTED_LINE}",
        "[trivy/stdout] second attempt",
    ]


# ---------------------------------------------------------------------------
# The failure line and the line cap
# ---------------------------------------------------------------------------


def test_failure_reason_reaches_the_log_after_tools_used_up_the_line_cap(
    progress: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tasks import _scan_pipeline

    monkeypatch.setenv("SCAN_LOG_MAX_LINES_PER_SCAN", "1")
    scan_uuid = uuid.uuid4()
    progress.publish_log(scan_uuid, stage="cdxgen", stream="stdout", line="only line allowed")
    progress.publish_log(scan_uuid, stage="cdxgen", stream="stdout", line="dropped at the cap")

    class _FakeScan:
        id = scan_uuid
        current_step = "cdxgen"

    monkeypatch.setattr(_scan_pipeline, "sync_session_scope", _fake_failure_scope(_FakeScan()))
    monkeypatch.setattr(_scan_pipeline, "mark_failed", lambda *_a: True)

    _scan_pipeline.record_terminal_failure(
        scan_uuid, "cdxgen exited 1 cloning https://user:hunter2secret@example.com/x.git"
    )

    lines = (tmp_path / str(scan_uuid) / "scan.log").read_text().splitlines()
    assert [line.split(" ", 1)[1] for line in lines] == [
        "[cdxgen/stdout] only line allowed",
        "[cdxgen/stderr] cdxgen exited 1 cloning https://***@example.com/x.git",
    ]


# ---------------------------------------------------------------------------
# Scrub before the final cut
# ---------------------------------------------------------------------------


def test_credential_straddling_the_line_limit_is_redacted_not_cut_in_half(
    progress: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SCAN_LOG_LINE_MAX_LEN", "60")
    scan_uuid = uuid.uuid4()
    # The password starts before the 60-char limit and ends after it.
    line = "x" * 30 + " https://user:supersecretpassword@example.com/repo.git"
    assert line.index("supersecret") < 60 < line.index("@")

    progress.publish_log(scan_uuid, stage="fetch", stream="stderr", line=line)

    written = (tmp_path / str(scan_uuid) / "scan.log").read_text().splitlines()[0]
    logged = written.split("[fetch/stderr] ", 1)[1]
    assert "supe" not in logged
    assert "https://***@" in logged
    assert len(logged) <= 60
    assert logged.endswith(progress._TRUNC_SUFFIX)


def test_a_line_cut_before_scrubbing_is_still_marked_truncated(
    progress: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Past twice the limit the line is cut before the scrub; if redaction
    then shrinks it under the limit, it still carries the truncation mark."""
    monkeypatch.setenv("SCAN_LOG_LINE_MAX_LEN", "60")
    scan_uuid = uuid.uuid4()
    line = "token=" + "a" * 200

    progress.publish_log(scan_uuid, stage="cdxgen", stream="stdout", line=line)

    written = (tmp_path / str(scan_uuid) / "scan.log").read_text().splitlines()[0]
    logged = written.split("[cdxgen/stdout] ", 1)[1]
    assert "aaaa" not in logged
    assert logged.endswith(progress._TRUNC_SUFFIX)
