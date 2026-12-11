# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which baseline run a verdict unit stands on (upload contract 5.3), the
warning limits and the beat entries of the two jobs built on them."""

from __future__ import annotations

import random
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from core import config
from services.security_check_units import (
    BaselineRun,
    is_active,
    removable,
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


def test_a_run_that_decided_the_answer_is_not_removable() -> None:
    first, second = run(1, "a"), run(2, "b")
    rebuilt, late = run(500, "a"), run(501, "c", executed=499)
    history = [first, second, rebuilt, late]
    assert select_current(history).current == late
    assert second.id not in removable(history, {second.id})


def test_removing_never_moves_the_current_run() -> None:
    """Retention offers the old runs a batch at a time and reads the survivors
    again before the next one."""
    rng = random.Random(7)
    removed = 0
    for _ in range(4000):
        history = [
            run(day, rng.choice(["a", "b", "c", None]), executed=day - rng.randrange(4))
            for day in range(rng.randrange(1, 9))
        ]
        current = select_current(history).current
        left = list(history)
        for cutoff in (3, 6, 9):
            keep = select_current(left).keep
            old = {
                r.id
                for r in left
                if r.id not in keep and r.received_at < START + timedelta(days=cutoff)
            }
            gone = removable(left, old)
            removed += len(gone)
            left = [r for r in left if r.id not in gone]
            assert select_current(left).current == current, history
    # It must not satisfy the above by removing nothing.
    assert removed > 5000


def test_a_unit_stays_active_while_baseline_runs_arrive() -> None:
    """Only an old commit is built again, so the current run never changes."""
    selection = select_current([run(1, "a"), run(2, "b"), run(200, "a")])
    assert selection.current.received_at == START + timedelta(days=2)
    assert is_active(selection, START + timedelta(days=201))
    assert not is_active(selection, START + timedelta(days=300))


def _plain_selection(ordered: list[BaselineRun]) -> tuple[BaselineRun, set[uuid.UUID]]:
    """Contract 5.3 written the slow way."""
    current, witnesses = ordered[0], set()
    for index, later in enumerate(ordered):
        if later is current or later.order_key <= current.order_key:
            continue
        older = [
            x
            for x in ordered[:index]
            if later.commit_sha not in (None, current.commit_sha)
            and x.commit_sha == later.commit_sha
            and x.order_key < current.order_key
        ]
        if older:
            witnesses.add(max(older, key=lambda r: r.order_key).id)
        else:
            current = later
    return current, witnesses


def test_the_selection_matches_the_rule_written_plainly() -> None:
    rng = random.Random(11)
    for _ in range(3000):
        history = [
            run(day, rng.choice(["a", "b", "c", None]), executed=day - rng.randrange(5))
            for day in range(rng.randrange(1, 12))
        ]
        current, witnesses = _plain_selection(history)
        newest = max(history, key=lambda r: r.order_key)
        selection = select_current(history)
        assert selection.current == current, history
        assert selection.keep == {current.id, newest.id, *witnesses}, history


@pytest.mark.parametrize("value", ["0", "-5", "3"])
def test_a_deletion_setting_below_its_minimum_uses_the_default(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in (
        "SECURITY_CHECK_RUN_RETENTION_DAYS",
        "SECURITY_CHECK_RESULT_RETENTION_DAYS",
        "SECURITY_CHECK_TARGET_RETIRE_DAYS",
    ):
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("SECURITY_CHECK_RESULT_KEEP_RUNS", "0")
    assert config.security_check_run_retention_days() == 400
    assert config.security_check_result_retention_days() == 90
    assert config.security_check_target_retire_days() == 90
    assert config.security_check_result_keep_runs() == 5
    monkeypatch.setenv("SECURITY_CHECK_RUN_RETENTION_DAYS", "30")
    assert config.security_check_run_retention_days() == 30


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
