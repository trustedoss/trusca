# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The example alert rules only name series the metrics endpoint publishes.

``docs-site/static/prometheus/bomlens-portal-alerts.rules.yml`` is copied by
operators into their own Prometheus. A rule whose series does not exist never
fires and never errors, which is how the 0.27.0 rename (``trusca_*`` to
``bomlens_portal_*``) would have silenced every copied rule. So every series
an expression names must be in ``tests/contracts/metrics-series.json``, and
one rule must fire when the series are gone altogether.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
RULES = REPO_ROOT / "docs-site/static/prometheus/bomlens-portal-alerts.rules.yml"
CONTRACT = REPO_ROOT / "tests/contracts/metrics-series.json"
GUIDES = (
    REPO_ROOT / "docs-site/docs/admin-guide/alerting.md",
    REPO_ROOT / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/admin-guide/alerting.md",
)

#: Any metric-like identifier with the product prefix, old or new.
_SERIES = re.compile(r"\b(?:bomlens_portal|trusca)_[a-z0-9_]+\b")


def _rules() -> list[dict[str, Any]]:
    doc = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    return [rule for group in doc["groups"] for rule in group["rules"]]


def _published() -> set[str]:
    series = json.loads(CONTRACT.read_text(encoding="utf-8"))["series"]
    return {s["name"] for s in series}


def test_the_file_has_rules() -> None:
    # A parse that found nothing would make every check below pass.
    assert len(_rules()) >= 7


@pytest.mark.parametrize("rule", _rules(), ids=lambda r: r["alert"])
def test_every_series_an_expression_names_is_published(rule: dict[str, Any]) -> None:
    named = set(_SERIES.findall(rule["expr"]))

    assert named, f"{rule['alert']} names no series"
    assert named <= _published(), f"{rule['alert']} names {sorted(named - _published())}"


def test_a_rule_fires_when_the_series_are_gone() -> None:
    absent = [r for r in _rules() if r["alert"] == "TrustedOSSMetricsAbsent"]

    assert len(absent) == 1
    rule = absent[0]
    assert rule["expr"].strip() == "absent(bomlens_portal_build_info)"
    assert rule["for"] == "10m"
    assert rule["labels"]["severity"] == "critical"
    # Always 1 while scraped, so its absence means the scrape, not a value.
    assert "bomlens_portal_build_info" in _published()


@pytest.mark.parametrize("guide", GUIDES, ids=["en", "ko"])
def test_the_alerting_guide_lists_every_rule(guide: Path) -> None:
    text = guide.read_text(encoding="utf-8")
    listed = set(re.findall(r"`(TrustedOSS[A-Za-z]+)`", text))

    assert listed == {r["alert"] for r in _rules()}
