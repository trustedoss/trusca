# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The maturity catalog and the applicability rules (``services.coverage_service``)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import get_args

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES, TRIGGER_VALUES
from schemas.security_check_read import CheckType, Trigger
from services import coverage_service as coverage
from services.scan_schedule_service import ResolvedScanSchedule

NOW = datetime(2026, 12, 1, tzinfo=UTC)
WINDOW = timedelta(days=30)
MAX_AGE = timedelta(days=365)


def ago(days: float) -> datetime:
    return NOW - timedelta(days=days)


def test_the_catalog_uses_the_check_type_vocabulary() -> None:
    catalog = coverage.maturity_catalog()
    required = {c for level in catalog["levels"] for c in level["requires"]}

    assert required | set(catalog["display_only"]) == set(CHECK_TYPE_VALUES)
    assert not required & set(catalog["display_only"])


def test_each_level_asks_for_what_the_one_below_does() -> None:
    levels = coverage.maturity_catalog()["levels"]

    assert [entry["level"] for entry in levels] == [2, 3]
    assert set(levels[0]["requires"]) < set(levels[1]["requires"])


def test_the_api_vocabularies_match_the_models() -> None:
    assert get_args(CheckType) == CHECK_TYPE_VALUES
    assert get_args(Trigger) == TRIGGER_VALUES


def judge(schedule: timedelta | None = None, **signals: object) -> coverage.GateCoverage:
    return coverage.classify_gate(
        "sca",
        coverage.GateSignals(**signals),  # type: ignore[arg-type]
        now=NOW,
        applied_window=WINDOW,
        schedule=schedule,
        maturity_max_age=MAX_AGE,
    )


@pytest.mark.parametrize(
    ("signals", "state", "counts"),
    [
        ({}, "never", False),
        ({"last_success_at": ago(1)}, "covered", True),
        ({"last_success_at": ago(30)}, "covered", True),
        ({"last_success_at": ago(31)}, "stale", True),
        ({"last_success_at": ago(366)}, "stale", False),
        ({"last_failure_at": ago(1)}, "failed", False),
        ({"last_success_at": ago(2), "last_failure_at": ago(1)}, "failed", False),
        ({"last_success_at": ago(1), "last_failure_at": ago(2)}, "covered", True),
        ({"last_failure_at": ago(1), "not_applicable": True}, "not_applicable", False),
    ],
)
def test_state(signals: dict[str, object], state: str, counts: bool) -> None:
    result = judge(**signals)

    assert (result.state, result.counts_for_maturity) == (state, counts)
    assert result.state in coverage.APPLICABILITY_STATES


@pytest.mark.parametrize(
    ("source", "state"), [("self_scan", "stale"), ("sarif_upload", "covered")]
)
def test_a_schedule_window_applies_to_the_portals_own_scan_only(source: str, state: str) -> None:
    result = judge(timedelta(days=2), last_success_at=ago(3), last_success_source=source)

    assert result.state == state


@pytest.mark.parametrize(
    ("schedule", "window"),
    [
        (ResolvedScanSchedule(is_active=True, cadence="daily"), timedelta(days=2, minutes=15)),
        (ResolvedScanSchedule(is_active=True, cadence="weekly"), timedelta(days=14, minutes=15)),
        (ResolvedScanSchedule(is_active=False, cadence="daily"), None),
        (ResolvedScanSchedule(), None),
    ],
)
def test_schedule_window(schedule: ResolvedScanSchedule, window: timedelta | None) -> None:
    assert coverage.schedule_window(schedule) == window


def maturity(
    applied: set[str], not_applicable: frozenset[str] | set[str] = frozenset()
) -> coverage.Maturity:
    gates = {}
    for check_type in CHECK_TYPE_VALUES:
        gates[check_type] = coverage.classify_gate(
            check_type,
            coverage.GateSignals(
                last_success_at=ago(1) if check_type in applied else None,
                not_applicable=check_type in not_applicable,
            ),
            now=NOW,
            applied_window=WINDOW,
            schedule=None,
            maturity_max_age=MAX_AGE,
        )
    return coverage.compute_maturity(gates)


def test_maturity_levels() -> None:
    assert maturity(set()).level == 1
    two = maturity({"secret_detection", "sca"})
    assert (two.level, two.missing_for_next_level) == (2, ("sast", "container", "iac"))
    three = maturity({"secret_detection", "sca", "sast", "container", "iac"})
    assert (three.level, three.missing_for_next_level, three.next_level_decided) == (3, (), False)


def test_a_higher_level_cannot_skip_a_lower_one() -> None:
    assert maturity({"sast", "container", "iac", "sca"}).level == 1


def test_a_check_that_does_not_apply_is_not_asked_for_and_is_named() -> None:
    result = maturity({"secret_detection", "sca", "sast", "container"}, {"iac"})

    assert (result.level, result.not_applicable_in_level) == (3, ("iac",))
