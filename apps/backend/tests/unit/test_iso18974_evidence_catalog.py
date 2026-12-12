# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The ISO/IEC 18974 evidence catalog, its rules, and the dashboard's pure parts.

Vocabularies that live in two places are compared as sets (hardening rule 2):
the catalog against the rule code, the response literals and the check type
vocabulary. The frontend translation keys for the items and states arrive with
the screens (P1-6b), and the parity test against them comes with that change.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, get_args

import pytest
from starlette.routing import Match

import services.devsecops_dashboard_service as dashboard
from models.security_check_vocab import CHECK_TYPE_VALUES, NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES
from schemas.devsecops_dashboard import ApplicabilityState, StateCounts
from schemas.iso18974_evidence import (
    EvidenceLinkKind,
    EvidenceRule,
    EvidenceState,
    EvidenceStateTotals,
)
from services import coverage_service as coverage
from services import iso18974_evidence_service as evidence
from services.scan_schedule_service import ResolvedScanSchedule

NOW = datetime(2026, 12, 12, tzinfo=UTC)
CATALOG = evidence.evidence_catalog()


# ---------------------------------------------------------------------------
# Catalog contracts
# ---------------------------------------------------------------------------


def test_every_catalog_rule_has_code_and_links_and_a_response_literal() -> None:
    used = {item["rule"] for item in CATALOG["items"]}

    assert used == set(evidence.RULES) == set(evidence.RULE_LINKS) == set(get_args(EvidenceRule))


def test_the_evidence_states_agree_everywhere() -> None:
    states = CATALOG["evidence_states"]

    assert states == list(get_args(EvidenceState)) == list(EvidenceStateTotals.model_fields)


def test_every_link_kind_is_used_and_declared() -> None:
    used = {kind for links in evidence.RULE_LINKS.values() for kind, _ in links}

    assert used == set(get_args(EvidenceLinkKind))


def test_the_items_are_the_plans_items_in_standard_order() -> None:
    ids = [item["id"] for item in CATALOG["items"]]

    assert ids == [
        "4.1.1",
        "4.1.2",
        "4.1.3",
        "4.1.4.2",
        "4.1.5.1",
        "4.2.1",
        "4.2.2",
        "4.3.1.1",
        "4.3.1.2",
        "4.3.2.1",
        "4.3.2.2",
    ]
    assert ids == sorted(ids, key=lambda i: tuple(int(p) for p in i.split(".")))
    assert all(item["summary"].strip() for item in CATALOG["items"])


def test_organization_items_point_at_a_document_and_its_agent() -> None:
    for item in CATALOG["items"]:
        if item["rule"] == "organization_document":
            assert item["organization_documents"], item["id"]
        for document in item["organization_documents"]:
            assert re.fullmatch(r"\d\d-[a-z-]+", document["agent"]), document
            assert document["path"].startswith("output/"), document


def test_the_check_types_are_split_once() -> None:
    """D1-18: secret detection links to no item and is told apart from the
    checks the mapping calls beyond the standard."""
    linked = CATALOG["linked_checks"]
    beyond = CATALOG["beyond_standard_checks"]
    unmapped = CATALOG["unmapped_checks"]

    assert sorted(linked + beyond + unmapped) == sorted(CHECK_TYPE_VALUES)
    assert len(set(linked + beyond + unmapped)) == len(CHECK_TYPE_VALUES)
    assert unmapped == ["secret_detection"]
    assert set(beyond) == {"sast", "iac", "dast"}


def test_the_rules_read_only_the_linked_checks() -> None:
    """SAST, IaC, DAST and secret detection count toward no item."""
    for kind, check_type in (link for links in evidence.RULE_LINKS.values() for link in links):
        if kind == "security_check_runs":
            assert check_type in CATALOG["linked_checks"]
    # Every check type but the linked ones can change without moving a state.
    base = facts()
    moved = facts(
        **dict.fromkeys(CATALOG["beyond_standard_checks"] + CATALOG["unmapped_checks"], "covered")
    )
    for item in CATALOG["items"]:
        assert evidence.judge_item(item, base) == evidence.judge_item(item, moved), item["id"]


def test_the_notice_says_it_is_not_a_certification_in_both_languages() -> None:
    notice = CATALOG["notice"]

    assert notice["code"] == "not_a_certification"
    assert "not a certification" in notice["en"]
    assert "인증" in notice["ko"] and "아니며" in notice["ko"]


def test_the_catalog_names_its_source_commit() -> None:
    assert re.fullmatch(r"[0-9a-f]{40}", CATALOG["source"]["commit"])


def test_the_applicability_vocabulary_agrees() -> None:
    assert coverage.APPLICABILITY_STATES == get_args(ApplicabilityState)
    assert list(coverage.APPLICABILITY_STATES) == list(StateCounts.model_fields)


def test_every_link_reaches_a_real_read_route() -> None:
    """The links are API paths a screen follows; each must match a GET route
    of the application (hardening rule 4)."""
    from main import app

    project_id = uuid.uuid4()
    for kind, check_type in {link for links in evidence.RULE_LINKS.values() for link in links}:
        href = evidence.link_href(kind, project_id, check_type)
        path = href.split("?")[0]
        scope = {"type": "http", "path": path, "method": "GET"}
        matched = [
            route
            for route in app.routes
            if route.matches(scope)[0] == Match.FULL  # type: ignore[attr-defined]
        ]
        assert matched, href


# ---------------------------------------------------------------------------
# Rules, one condition at a time
# ---------------------------------------------------------------------------


def facts(
    *,
    schedule_active: bool = False,
    release_snapshot_count: int = 0,
    latest_scan_at: datetime | None = None,
    last_rematched_at: datetime | None = None,
    last_analyzed_at: datetime | None = None,
    **check_states: str,
) -> evidence.EvidenceFacts:
    gates = {
        c: coverage.GateCoverage(
            check_type=c,
            state=check_states.get(c, "never"),
            last_success_at=None,
            last_success_source=None,
            last_failure_at=None,
            counts_for_maturity=False,
        )
        for c in CHECK_TYPE_VALUES
    }
    return evidence.EvidenceFacts(
        gates=gates,
        schedule_active=schedule_active,
        release_snapshot_count=release_snapshot_count,
        latest_scan_at=latest_scan_at,
        last_rematched_at=last_rematched_at,
        last_analyzed_at=last_analyzed_at,
    )


def judge(item_id: str, f: evidence.EvidenceFacts) -> str:
    item = next(i for i in CATALOG["items"] if i["id"] == item_id)
    return evidence.judge_item(item, f)


@pytest.mark.parametrize(
    ("item_id", "kwargs", "state"),
    [
        ("4.1.5.1", {}, "none"),
        ("4.1.5.1", {"sca": "covered"}, "partial"),
        ("4.1.5.1", {"container": "covered"}, "partial"),
        ("4.1.5.1", {"sca": "stale"}, "none"),
        ("4.1.5.1", {"sca": "covered", "container": "covered"}, "partial"),
        ("4.3.1.1", {}, "none"),
        ("4.3.1.1", {"schedule_active": True}, "partial"),
        ("4.3.1.1", {"release_snapshot_count": 1}, "partial"),
        ("4.3.1.1", {"release_snapshot_count": 2}, "partial"),
        ("4.3.1.1", {"schedule_active": True, "release_snapshot_count": 1}, "partial"),
        ("4.3.1.1", {"schedule_active": True, "release_snapshot_count": 2}, "recorded"),
        ("4.3.1.2", {}, "none"),
        ("4.3.1.2", {"latest_scan_at": NOW}, "partial"),
        ("4.3.1.2", {"release_snapshot_count": 1}, "recorded"),
        ("4.3.2.1", {}, "none"),
        ("4.3.2.1", {"sca": "covered"}, "partial"),
        ("4.3.2.1", {"container": "stale"}, "partial"),
        ("4.3.2.1", {"sca": "failed"}, "none"),
        ("4.3.2.1", {"last_rematched_at": NOW}, "partial"),
        ("4.3.2.1", {"sca": "stale", "last_rematched_at": NOW}, "recorded"),
        ("4.3.2.2", {}, "none"),
        ("4.3.2.2", {"latest_scan_at": NOW}, "partial"),
        ("4.3.2.2", {"last_analyzed_at": NOW}, "recorded"),
        ("4.1.4.2", {"sca": "covered", "latest_scan_at": NOW}, "none"),
        ("4.1.1", {"sca": "covered", "release_snapshot_count": 5}, "out_of_scope"),
    ],
)
def test_rule(item_id: str, kwargs: dict[str, Any], state: str) -> None:
    assert judge(item_id, facts(**kwargs)) == state


def test_the_release_threshold_comes_from_the_catalog(monkeypatch: pytest.MonkeyPatch) -> None:
    patched = {**CATALOG, "rule_parameters": {"sbom_continuity": {"min_release_snapshots": 3}}}
    monkeypatch.setattr(evidence, "evidence_catalog", lambda: patched)

    assert judge("4.3.1.1", facts(schedule_active=True, release_snapshot_count=2)) == "partial"
    assert judge("4.3.1.1", facts(schedule_active=True, release_snapshot_count=3)) == "recorded"


@pytest.mark.parametrize(
    ("project_states", "state", "counts"),
    [
        (["recorded", "recorded"], "recorded", (2, 0, 2)),
        (["recorded", "partial"], "partial", (1, 1, 2)),
        (["recorded", "none"], "partial", (1, 0, 2)),
        (["partial", "none"], "partial", (0, 1, 2)),
        (["none", "none"], "none", (0, 0, 2)),
        ([], "none", (0, 0, 0)),
    ],
)
def test_items_across_projects(
    project_states: list[str], state: str, counts: tuple[int, int, int]
) -> None:
    by_state = {
        "recorded": facts(release_snapshot_count=1),
        "partial": facts(latest_scan_at=NOW),
        "none": facts(),
    }

    body = evidence.build_organization_evidence([by_state[s] for s in project_states], now=NOW)

    release = next(i for i in body.items if i.id == "4.3.1.2")
    assert release.state == state
    assert (
        release.recorded_project_count,
        release.partial_project_count,
        release.target_project_count,
    ) == counts
    policy = next(i for i in body.items if i.id == "4.1.1")
    assert policy.state == "out_of_scope"
    assert policy.target_project_count is None
    assert sum(body.state_totals.model_dump().values()) == len(CATALOG["items"])


def test_other_checks_across_projects() -> None:
    body = evidence.build_organization_evidence(
        [facts(sast="covered", secret_detection="stale"), facts(sast="failed")], now=NOW
    )

    assert [(c.check_type, c.category, c.applied_project_count) for c in body.other_checks] == [
        ("secret_detection", "no_linked_item", 1),
        ("sast", "beyond_standard", 1),
        ("iac", "beyond_standard", 0),
        ("dast", "beyond_standard", 0),
    ]
    assert {c.project_count for c in body.other_checks} == {2}


def test_project_evidence_links_point_at_the_project() -> None:
    project_id = uuid.uuid4()

    body = evidence.build_project_evidence(project_id, facts(), now=NOW)

    hrefs = [link.href for item in body.items for link in item.links]
    assert hrefs and all(str(project_id) in href for href in hrefs)
    assert [item.id for item in body.items] == [i["id"] for i in CATALOG["items"]]


# ---------------------------------------------------------------------------
# Dashboard: distribution, totals, matrix
# ---------------------------------------------------------------------------


def project(
    applied: set[str] | frozenset[str] = frozenset(),
    not_applicable: set[str] | frozenset[str] = frozenset(),
    failed: set[str] | frozenset[str] = frozenset(),
) -> coverage.ProjectCoverage:
    signals = {
        c: coverage.GateSignals(
            last_success_at=NOW - timedelta(days=1) if c in applied else None,
            last_failure_at=NOW if c in failed else None,
            not_applicable=c in not_applicable,
        )
        for c in CHECK_TYPE_VALUES
    }
    return coverage.judge_project(
        signals,
        ResolvedScanSchedule(),
        now=NOW,
        applied_window=timedelta(days=30),
        maturity_max_age=timedelta(days=365),
    )


LEVEL_TWO = {"secret_detection", "sca"}
LEVEL_THREE = LEVEL_TWO | {"sast", "container", "iac"}


def test_only_a_level_that_can_include_not_applicable_is_split() -> None:
    assert dashboard.maturity_buckets() == [(1, False), (2, False), (3, False), (3, True)]
    level_two = next(e for e in coverage.maturity_catalog()["levels"] if e["level"] == 2)
    assert set(level_two["requires"]) <= set(NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES)


def test_summarize_splits_level_three_and_counts_every_cell() -> None:
    projects = {
        uuid.uuid4(): project(),
        uuid.uuid4(): project(LEVEL_TWO),
        uuid.uuid4(): project(LEVEL_THREE),
        uuid.uuid4(): project(LEVEL_TWO | {"sast"}, not_applicable={"container", "iac"}),
        uuid.uuid4(): project(LEVEL_TWO, failed={"sast"}),
    }

    totals, buckets = dashboard.summarize(projects)

    assert [(b.level, b.includes_not_applicable, b.project_count) for b in buckets] == [
        (1, False, 1),
        (2, False, 2),
        (3, False, 1),
        (3, True, 1),
    ]
    assert totals.state_counts.model_dump() == {
        "covered": 2 + 5 + 3 + 2,
        "stale": 0,
        "failed": 1,
        "never": 6 + 4 + 1 + 1 + 3,
        "not_applicable": 2,
    }
    assert (totals.cell_count, totals.applicable_cell_count, totals.applied_cell_count) == (
        30,
        28,
        12,
    )
    assert totals.level_three_or_above_count == 2


def names(
    rows: dict[uuid.UUID, coverage.ProjectCoverage], team_of: dict[uuid.UUID, uuid.UUID]
) -> dict[uuid.UUID, tuple[str, uuid.UUID]]:
    return {pid: (f"p-{i}", team_of[pid]) for i, pid in enumerate(rows)}


def test_the_matrix_puts_the_weakest_first_and_reports_every_cut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    strong_team, weak_team = uuid.uuid4(), uuid.uuid4()
    strong = {uuid.uuid4(): project(LEVEL_THREE) for _ in range(2)}
    weak_low, weak_mid = uuid.uuid4(), uuid.uuid4()
    weak = {weak_mid: project(LEVEL_TWO), weak_low: project(failed={"sca"})}
    rows = {**strong, **weak}
    team_of = dict.fromkeys(strong, strong_team) | dict.fromkeys(weak, weak_team)
    team_names = {strong_team: "A strong", weak_team: "Z weak"}

    teams, team_count, shown = dashboard.build_matrix(rows, names(rows, team_of), team_names)

    assert [t.team_id for t in teams] == [weak_team, strong_team]
    assert [p.project_id for p in teams[0].projects] == [weak_low, weak_mid]
    assert (team_count, shown) == (2, 4)

    monkeypatch.setattr(dashboard, "MAX_PROJECTS", 3)
    teams, team_count, shown = dashboard.build_matrix(rows, names(rows, team_of), team_names)
    assert [(t.project_count, len(t.projects)) for t in teams] == [(2, 2), (2, 1)]
    assert (team_count, shown) == (2, 3)

    monkeypatch.setattr(dashboard, "MAX_PROJECTS", 2)
    teams, team_count, shown = dashboard.build_matrix(rows, names(rows, team_of), team_names)
    assert [t.team_id for t in teams] == [weak_team]
    assert (team_count, shown) == (2, 2)

    monkeypatch.setattr(dashboard, "MAX_PROJECTS", 500)
    monkeypatch.setattr(dashboard, "MAX_TEAMS", 1)
    teams, team_count, shown = dashboard.build_matrix(rows, names(rows, team_of), team_names)
    assert [t.team_id for t in teams] == [weak_team]
    assert (team_count, shown) == (2, 2)


def test_ties_are_broken_by_name_then_id() -> None:
    team = uuid.uuid4()
    first, second = sorted((uuid.uuid4(), uuid.uuid4()), key=str)
    rows = {second: project(), first: project()}
    projects = {first: ("same", team), second: ("same", team)}

    teams, _, _ = dashboard.build_matrix(rows, projects, {team: "t"})

    assert [p.project_id for p in teams[0].projects] == [first, second]


async def test_an_out_of_range_window_is_refused_before_any_query() -> None:
    with pytest.raises(ValueError, match="failure window"):
        await dashboard.get_devsecops_dashboard(None, actor=None, failure_window_days=0)  # type: ignore[arg-type]
