# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The seed plans of ``scripts.security_check_seed`` against the vocabularies
they borrow (hardening rule 2).

A plan names check types, recorded tool outputs and declarations by string.
Each string has an owner elsewhere: the check vocabulary, the gate each
recorded output belongs to (``ALL_FIXTURES``), the checks that may not be
declared not applicable. A plan that drifts from one of them fails only when
the seed runs, on a demo build, so the plans are held against them here.
"""

from __future__ import annotations

import sys
from typing import Any

import pytest

from integrations.sarif import SarifError, normalize_sarif
from models.security_check_vocab import (
    CHECK_TYPE_VALUES,
    NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES,
    TRIGGER_VALUES,
)
from scripts import security_check_seed as scs
from scripts.demo_capture.plan import SEED_PROJECT_SLUGS
from scripts.seed_demo import _DEMO_SECURITY_CHECKS
from tests.unit.integrations.sarif import _fixtures as fx

PLANS: list[tuple[str, scs.SeedProject]] = [
    *((f"demo:{slug}", plan) for slug, plan in _DEMO_SECURITY_CHECKS.items()),
    *((f"e2e:{index}", plan) for index, plan in enumerate(scs.E2E_SECURITY_CHECKS)),
]


def test_the_demo_plan_covers_exactly_the_seeded_projects() -> None:
    assert set(_DEMO_SECURITY_CHECKS) == SEED_PROJECT_SLUGS


def test_every_document_is_on_disk() -> None:
    assert scs.FIXTURES_DIR == fx.FIXTURES
    assert scs.fixtures_available(plan for _, plan in PLANS)


@pytest.mark.parametrize(("name", "plan"), PLANS, ids=[n for n, _ in PLANS])
def test_runs_use_the_vocabularies_and_each_output_on_its_own_gate(
    name: str, plan: scs.SeedProject
) -> None:
    for run in plan.runs:
        assert run.check_type in CHECK_TYPE_VALUES, name
        assert run.trigger in TRIGGER_VALUES, name
        assert run.days_ago > 0, name
        if len(run.documents) == 1:
            # The gate a CI job would upload this recorded output to.
            assert fx.ALL_FIXTURES[run.documents[0]] == run.check_type, (name, run)
        if run.evidence_key:
            assert run.check_type in plan.evidence_checks, name
            # A pull request run is never evidence, whichever key sent it.
            assert run.trigger != "pull_request", name
    for check_type in plan.not_applicable:
        assert check_type in CHECK_TYPE_VALUES, name
        assert check_type not in NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES, name
        # A declared check with runs would read as not applicable anyway.
        assert check_type not in {run.check_type for run in plan.runs}, name


def test_a_single_document_is_the_recorded_file_unchanged() -> None:
    assert scs.document_bytes((fx.SEMGREP,)) == (fx.FIXTURES / fx.SEMGREP).read_bytes()


def test_a_merged_document_is_refused_by_the_normalizer() -> None:
    merged = scs.document_bytes((fx.SEMGREP_SHIFT, fx.CHECKOV))
    with pytest.raises(SarifError) as exc:
        normalize_sarif(merged, check_type="sast")
    assert exc.value.code == "multiple_tool_families"


def test_the_flag_reaches_the_e2e_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts import seed_e2e_user

    captured: dict[str, Any] = {}

    async def fake_seed(**kwargs: Any) -> Any:
        captured.update(kwargs)
        raise SystemExit(0)

    monkeypatch.setattr(seed_e2e_user, "_seed", fake_seed)
    for argv, expected in (([], False), (["--with-security-checks"], True)):
        monkeypatch.setattr(sys, "argv", ["seed_e2e_user.py", *argv])
        with pytest.raises(SystemExit):
            seed_e2e_user.main()
        assert captured["with_security_checks"] is expected
