# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Which baseline run a verdict unit stands on (upload contract 5.3), the
warning limits and the beat entries of the two jobs built on them."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from services.security_check_units import (
    BaselineRun,
    select_current,
    unit_warnings,
)

START = datetime(2026, 1, 1, tzinfo=UTC)


def run(day: int, commit: str | None = None, *, executed: int | None = None) -> BaselineRun:
    return BaselineRun(
        id=uuid.uuid4(),
        received_at=START + timedelta(days=day),
        executed_at=None if executed is None else START + timedelta(days=executed),
        commit_sha=commit,
    )


def test_the_largest_order_key_is_current() -> None:
    old, new = run(1, "a"), run(2, "b")
    assert select_current([new, old]).current == new


def test_a_rerun_of_an_old_pipeline_does_not_take_over() -> None:
    first, late_rerun = run(5, "b"), run(6, "a", executed=1)
    selection = select_current([first, late_rerun])
    assert selection.current == first
    assert late_rerun.id not in selection.keep


def test_an_old_commit_built_again_does_not_take_over() -> None:
    old, current, again = run(1, "a"), run(2, "b"), run(3, "a")
    selection = select_current([old, current, again])
    assert selection.current == current
    # The run that shows ``a`` is old stays, and so does the one the summary
    # counts, or the next reading would answer differently.
    assert selection.keep == {old.id, current.id, again.id}
    assert select_current([old, current, again]).current == current


def test_the_same_commit_run_again_takes_over() -> None:
    old, current, rerun = run(1, "a"), run(2, "b"), run(3, "b")
    selection = select_current([old, current, rerun])
    assert selection.current == rerun
    assert selection.keep == {rerun.id}


def test_a_run_without_a_commit_is_ordered_by_key_alone() -> None:
    assert select_current([run(1, "a"), run(2, "b"), (last := run(3))]).current == last


def test_warnings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_CHECK_TARGETS_WARN", "20")
    assert unit_warnings(20, 2) == []
    assert unit_warnings(21, 2) == ["too_many_targets"]
    assert unit_warnings(3, 3) == ["many_new_targets"]


def test_both_jobs_are_scheduled_and_registered() -> None:
    from tasks.celery_app import _build_beat_schedule, celery_app
    from tasks.security_check_alerts import security_check_alerts_task
    from tasks.security_check_retention import security_check_retention_task

    scheduled = {entry["task"] for entry in _build_beat_schedule().values()}
    for task in (security_check_alerts_task, security_check_retention_task):
        assert task.name in scheduled
        assert task.name in celery_app.tasks
    # Retention removes files, so only the worker that mounts them may run it.
    routes = celery_app.conf.task_routes
    assert routes[security_check_retention_task.name]["queue"] == "trustedoss.security_check"
    assert security_check_alerts_task.name not in routes
