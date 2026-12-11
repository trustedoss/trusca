# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Verdict units: which baseline run each one stands on, and when there are too
many of them.

A verdict unit is ``(project_id, check_type, tool_family, scan_target)`` (upload
contract 5). Retention, the summary and the warning notification read the same
rules from here.
"""

from __future__ import annotations

import uuid
from bisect import bisect_left, insort
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, select

from core.config import security_check_target_retire_days, security_check_targets_warn
from models import SecurityCheckRun

#: This many units first seen within the window is the second warning.
NEW_UNITS_WARN = 3
NEW_UNITS_WINDOW_DAYS = 7

WARNING_TOO_MANY = "too_many_targets"
WARNING_MANY_NEW = "many_new_targets"


@dataclass(frozen=True)
class BaselineRun:
    """The columns of a baseline-eligible run the order key needs."""

    id: uuid.UUID
    received_at: datetime
    executed_at: datetime | None
    commit_sha: str | None

    @property
    def order_key(self) -> tuple[datetime, datetime, uuid.UUID]:
        """Upload contract 5.3: ``(e, received_at, run_id)``."""
        executed = self.executed_at
        e = executed if executed is not None and executed <= self.received_at else self.received_at
        return (e, self.received_at, self.id)


@dataclass(frozen=True)
class UnitSelection:
    """``current`` is the run the judgement uses. ``keep`` also holds what a
    later reading needs to arrive at the same answer. ``last_received_at`` is
    when the unit last got a baseline run, whether or not it became current."""

    current: BaselineRun
    keep: frozenset[uuid.UUID]
    last_received_at: datetime


def _replay(ordered: Sequence[BaselineRun]) -> tuple[BaselineRun, set[uuid.UUID]]:
    """The current run after ``ordered`` (arrival order), and for each refused
    old commit the earlier run that shows it is old."""
    current = ordered[0]
    # Per commit, the runs seen so far in order-key order.
    seen: dict[str, list[tuple[tuple[datetime, datetime, uuid.UUID], uuid.UUID]]] = {}
    witnesses: set[uuid.UUID] = set()
    for run in ordered:
        if run is not current and run.order_key > current.order_key:
            behind = 0
            same = seen.get(run.commit_sha or "", [])
            if run.commit_sha != current.commit_sha:
                behind = bisect_left(same, current.order_key, key=lambda entry: entry[0])
            if behind:
                witnesses.add(same[behind - 1][1])
            else:
                current = run
        if run.commit_sha is not None:
            insort(seen.setdefault(run.commit_sha, []), (run.order_key, run.id))
    return current, witnesses


def _arrival(runs: Sequence[BaselineRun]) -> list[BaselineRun]:
    return sorted(runs, key=lambda r: (r.received_at, r.id))


def select_current(runs: Sequence[BaselineRun]) -> UnitSelection:
    """Apply contract 5.3 to the baseline runs of one unit, in arrival order.

    A run with a larger order key takes over, unless its commit is that of an
    earlier baseline run behind the current one and not the current one's (an
    old commit built again). Such a run is not used, and the earlier run that
    shows it is old is kept with the current one. The run with the largest
    order key is kept too: it is the one the summary counts.
    """
    ordered = _arrival(runs)
    current, witnesses = _replay(ordered)
    newest = max(ordered, key=lambda r: r.order_key)
    return UnitSelection(
        current,
        frozenset({current.id, newest.id, *witnesses}),
        ordered[-1].received_at,
    )


def removable(runs: Sequence[BaselineRun], candidates: set[uuid.UUID]) -> set[uuid.UUID]:
    """Which ``candidates`` can be removed with the current run staying the same.

    Which runs decided it depends on the whole history, so each removal is
    tried against what would be left, oldest first.
    """
    left = _arrival(runs)
    current = _replay(left)[0]
    gone: set[uuid.UUID] = set()
    for run in [r for r in left if r.id in candidates and r.id != current.id]:
        trial = [r for r in left if r.id != run.id]
        if _replay(trial)[0].id == current.id:
            left = trial
            gone.add(run.id)
    return gone


def is_active(selection: UnitSelection, now: datetime) -> bool:
    retire = timedelta(days=security_check_target_retire_days())
    return selection.last_received_at >= now - retire


def unit_counts_statement(now: datetime, project_id: uuid.UUID | None = None) -> Select[Any]:
    """Per ``(project_id, check_type)``: ``active`` units and ``new`` ones."""
    run = SecurityCheckRun
    per_unit = select(
        run.project_id,
        run.check_type,
        func.min(run.received_at).label("first_at"),
        func.max(run.received_at).label("last_at"),
    ).where(run.baseline_eligible.is_(True))
    if project_id is not None:
        per_unit = per_unit.where(run.project_id == project_id)
    units = per_unit.group_by(
        run.project_id, run.check_type, run.tool_family, run.scan_target
    ).subquery()
    retired_before = now - timedelta(days=security_check_target_retire_days())
    new_since = now - timedelta(days=NEW_UNITS_WINDOW_DAYS)
    return select(
        units.c.project_id,
        units.c.check_type,
        func.count().filter(units.c.last_at >= retired_before).label("active"),
        func.count().filter(units.c.first_at >= new_since).label("new"),
    ).group_by(units.c.project_id, units.c.check_type)


def unit_warnings(active: int, new: int) -> list[str]:
    warnings = []
    if active > security_check_targets_warn():
        warnings.append(WARNING_TOO_MANY)
    if new >= NEW_UNITS_WARN:
        warnings.append(WARNING_MANY_NEW)
    return warnings


__all__ = [
    "NEW_UNITS_WARN",
    "NEW_UNITS_WINDOW_DAYS",
    "WARNING_MANY_NEW",
    "WARNING_TOO_MANY",
    "BaselineRun",
    "UnitSelection",
    "is_active",
    "removable",
    "select_current",
    "unit_counts_statement",
    "unit_warnings",
]
