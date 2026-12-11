# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Selection and validation rules of ``_extract_cvss`` / ``_apply_cvss``.

Entries start from recorded Trivy output; each test changes only the field
the rule under test reads. The persist boundary itself is covered against
Postgres in ``tests/integration/scan/test_cvss_persist_db.py``.
"""

from __future__ import annotations

import copy
import json
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from services.vulnerability_matching import _apply_cvss, _extract_cvss

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "trivy"


def _entry(fixture: str, vuln_id: str) -> dict[str, Any]:
    report = json.loads((FIXTURES / fixture).read_text())
    for result in report["Results"]:
        for vuln in result.get("Vulnerabilities") or []:
            if vuln["VulnerabilityID"] == vuln_id:
                return copy.deepcopy(vuln)
    raise AssertionError(f"{vuln_id} not in {fixture}")


def _axios() -> dict[str, Any]:
    # nvd 9.9, ghsa 4.8 (SeveritySource), redhat 7.0
    return _entry("npm-lockfile-source-report.json", "CVE-2025-62718")


def test_nvd_wins_over_the_severity_vendor() -> None:
    vuln = _axios()
    assert _extract_cvss(vuln) == (Decimal("9.9"), vuln["CVSS"]["nvd"]["V3Vector"])


def test_severity_vendor_wins_over_name_order_when_nvd_is_absent() -> None:
    vuln = _axios()
    del vuln["CVSS"]["nvd"]
    vuln["SeveritySource"] = "redhat"  # ghsa sorts first by name
    assert _extract_cvss(vuln) == (Decimal("7.0"), vuln["CVSS"]["redhat"]["V3Vector"])


def test_name_order_when_neither_nvd_nor_severity_vendor_rated_it() -> None:
    vuln = _axios()
    del vuln["CVSS"]["nvd"]
    vuln["SeveritySource"] = "nodejs-security-wg"
    assert _extract_cvss(vuln) == (Decimal("4.8"), vuln["CVSS"]["ghsa"]["V3Vector"])


@pytest.mark.parametrize(
    "bad",
    [
        {"V3Score": True},
        {"V3Score": float("nan")},
        {"V3Score": 10.1},
        {"V3Score": -0.1},
        {"V3Score": "9.9"},
        {"V3Vector": "AV:N/AC:L/Au:N/C:P/I:N/A:N"},  # a v2 vector
        {"V3Vector": "CVSS:3.1/" + "A" * 200},
        {"V3Vector": None},
    ],
)
def test_unusable_nvd_pair_falls_through_to_the_next_vendor(bad: dict[str, Any]) -> None:
    vuln = _axios()
    vuln["CVSS"]["nvd"].update(bad)
    assert _extract_cvss(vuln) == (Decimal("4.8"), vuln["CVSS"]["ghsa"]["V3Vector"])


def test_v2_and_v4_only_ratings_yield_nothing() -> None:
    v2 = _entry("centos7-rpm-sbom-report.json", "CVE-2015-3153")
    assert _extract_cvss(v2) is None
    v4 = _entry("pip-requirements-source-report.json", "CVE-2019-10906")
    v4["CVSS"] = {"ghsa": {k: v for k, v in v4["CVSS"]["ghsa"].items() if "V40" in k}}
    assert v4["CVSS"]["ghsa"]
    assert _extract_cvss(v4) is None


@pytest.mark.parametrize("cvss", [None, [], "9.8", {"nvd": "9.8"}])
def test_malformed_cvss_block_yields_nothing(cvss: Any) -> None:
    vuln = _axios()
    vuln["CVSS"] = cvss
    assert _extract_cvss(vuln) is None


def test_score_is_rounded_half_up_to_the_column_scale() -> None:
    vuln = _axios()
    vuln["CVSS"]["nvd"]["V3Score"] = 7.25
    assert _extract_cvss(vuln)[0] == Decimal("7.3")  # type: ignore[index]


def test_apply_keeps_a_stored_pair_when_the_payload_has_none() -> None:
    row = SimpleNamespace(cvss_score=Decimal("5.0"), cvss_vector="CVSS:3.1/x")
    vuln = _axios()
    vuln.pop("CVSS")
    _apply_cvss(row, vuln)
    assert (row.cvss_score, row.cvss_vector) == (Decimal("5.0"), "CVSS:3.1/x")


def test_apply_replaces_both_halves_together() -> None:
    row = SimpleNamespace(cvss_score=Decimal("5.0"), cvss_vector="CVSS:3.1/x")
    vuln = _axios()
    _apply_cvss(row, vuln)
    assert (row.cvss_score, row.cvss_vector) == (Decimal("9.9"), vuln["CVSS"]["nvd"]["V3Vector"])
