# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the normalizer extracts from real tool output."""

from __future__ import annotations

import dataclasses
import json
from collections import Counter

import pytest

from models.security_check import RAW_INPUTS_MAX_BYTES

from . import _fixtures as fx


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_every_fixture_normalizes_and_counts_add_up(name: str) -> None:
    raw = fx.load(name)
    document = fx.normalize(name)
    run = document.run
    results = raw["runs"][0]["results"]
    assert run.result_count == len(results)
    assert run.results_stored == len(document.results)
    assert sum(row.occurrence_count for row in document.results) == len(results)
    open_results = sum(
        getattr(run, f"{s}_count") for s in ("critical", "high", "medium", "low", "info", "unknown")
    )
    assert open_results + run.tool_suppressed_count == len(results)
    assert document.ineligible_reasons == ()
    assert len(fx.fingerprints(document)) == len(document.results)


def test_fixture_directory_matches_the_catalog_of_tests() -> None:
    on_disk = {path.name for path in fx.FIXTURES.iterdir() if path.name != "README.md"}
    assert on_disk == set(fx.ALL_FIXTURES)


def test_fixtures_hold_no_machine_paths_or_author_identity() -> None:
    forbidden = ("/Users/", "/private/", "/tmp/", "originalUriBaseIds", "test@example.com")
    for path in fx.FIXTURES.iterdir():
        if path.name == "README.md":
            continue
        text = path.read_text(encoding="utf-8")
        assert not [item for item in forbidden if item in text], path.name


@pytest.mark.parametrize(
    ("name", "family", "version", "listing", "rule_ids"),
    [
        (fx.GITLEAKS_SWAP, "gitleaks", None, "full", 222),
        (fx.SEMGREP, "semgrep", "1.187.0", "full", 151),
        (fx.CHECKOV, "checkov", "3.4.11", "fired_only", 7),
        (fx.ZAP, "zap", "2.17.0", "fired_only", 4),
        (fx.GRYPE_CVE, "grype", "0.121.0", "not_applicable", None),
        (fx.TRIVY_FS, "trivy", "0.76.1", "not_applicable", None),
    ],
)
def test_run_summary_per_tool(
    name: str, family: str, version: str | None, listing: str, rule_ids: int | None
) -> None:
    run = fx.normalize(name).run
    assert (run.tool_family, run.tool_version, run.rules_listing) == (family, version, listing)
    if rule_ids is None:
        assert run.evaluated_rule_ids is None
    else:
        assert run.evaluated_rule_ids is not None
        assert len(run.evaluated_rule_ids) == rule_ids
        assert run.evaluated_rule_ids == sorted(set(run.evaluated_rule_ids))


def test_zero_result_runs_keep_the_configured_rule_list() -> None:
    gitleaks = fx.normalize("gitleaks-8.30.1_git_empty.sarif")
    assert gitleaks.run.result_count == 0
    assert len(gitleaks.run.evaluated_rule_ids or []) == 222
    assert gitleaks.ineligible_reasons == ()
    # grype writes no ``rules`` key at all when it finds nothing.
    assert "rules" not in fx.load("grype-0.121.0_dir_empty.sarif")["runs"][0]["tool"]["driver"]
    grype = fx.normalize("grype-0.121.0_dir_empty.sarif")
    assert grype.run.rules_listing == "not_applicable"
    assert grype.ineligible_reasons == ()


def test_basis_distribution_per_tool() -> None:
    def basis(name: str) -> Counter[str]:
        return Counter(row.fingerprint_basis for row in fx.normalize(name).results)

    assert basis(fx.GITLEAKS_SWAP) == {"line": 5}
    assert basis(fx.CHECKOV) == {"resource": 21}
    assert basis(fx.ZAP) == {"resource": 16}
    assert basis(fx.GRYPE_CVE) == {"package": 13}
    assert basis(fx.TRIVY_FS) == {"package": 13}
    assert basis(fx.SEMGREP) == {"resource": 2, "line": 2}


def test_semgrep_repeated_snippet_falls_back_to_the_line() -> None:
    document = fx.normalize(fx.SEMGREP)
    by_line = {row.start_line: row for row in document.results}
    assert {line: row.fingerprint_basis for line, row in by_line.items()} == {
        6: "line",
        16: "line",
        11: "resource",
        20: "resource",
    }
    assert document.run.fingerprint_line_fallback_count == 2
    # The recalculation inputs keep the pre-fallback value.
    assert by_line[6].snippet_sha256 == by_line[16].snippet_sha256 is not None
    assert by_line[20].tool_suppressed
    assert document.run.tool_suppressed_count == 1
    # No ``level`` on semgrep results: the rule default is used.
    assert {row.severity_source for row in document.results} == {"rule_level"}


def test_semgrep_parse_error_notification_is_counted_and_never_quoted() -> None:
    raw = fx.load(fx.SEMGREP_PARSE_ERROR)
    notification = raw["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
    quoted = "was unexpected"
    assert quoted in notification["message"]["text"]
    document = fx.normalize(fx.SEMGREP_PARSE_ERROR)
    assert document.run.tool_notification_count == 1
    assert document.run.tool_notification_uris is None
    assert document.run.tool_execution_failed is False
    assert quoted not in repr(document)


def test_checkov_block_headers_and_suppression() -> None:
    rows = fx.normalize(fx.CHECKOV).results
    assert {row.resource_key for row in rows} == {
        "aws_s3_bucket.logs",
        "aws_s3_bucket.assets",
        "aws_s3_bucket.skipped",
    }
    assert sum(row.tool_suppressed for row in rows) == 1
    assert {row.raw_inputs["iac_header_line"] for row in rows if row.raw_inputs} == {
        'resource "aws_s3_bucket" "logs" {',
        'resource "aws_s3_bucket" "assets" {',
        'resource "aws_s3_bucket" "skipped" {',
    }


def test_grype_package_extraction_decodes_the_purl() -> None:
    rows = fx.normalize(fx.GRYPE_IMAGE).results
    libstdc = [row for row in rows if "libstdc" in row.rule_id]
    assert libstdc
    for row in libstdc:
        assert row.package_purl == "pkg:deb/debian/libstdc++6@12.2.0-14"
        assert row.vulnerability_ref == row.rule_id.removesuffix("-libstdc++6").upper()
        assert row.raw_inputs is not None
        assert "libstdc%2B%2B6" in row.raw_inputs["purl"]
        assert "arch=" in row.raw_inputs["purl"]
        assert row.package_ref is None
        assert row.finding_tool_family is None
    epoch = [row for row in rows if row.rule_id.endswith("-zlib1g")]
    assert epoch and all("@1:1.2.13" in (row.package_purl or "") for row in epoch)
    # Several vulnerabilities of one package stay separate findings.
    assert max(Counter(row.package_purl for row in rows).values()) > 5


def test_grype_message_is_replaced_because_it_quotes_scan_paths() -> None:
    assert "/scan-root/" in (fx.FIXTURES / fx.GRYPE_IMAGE).read_text()
    document = fx.normalize(fx.GRYPE_IMAGE)
    assert "/scan-root/" not in repr(document)
    assert all("vulnerability for" in row.message for row in document.results)


def test_trivy_package_ref_and_severity_from_its_own_tag() -> None:
    rows = fx.normalize(fx.TRIVY_IMAGE).results
    packages = [row for row in rows if not row.secret_category]
    assert all(row.package_ref and row.package_purl is None for row in packages)
    apt = next(row for row in packages if row.package_ref == "apt@2.6.1")
    assert apt.raw_inputs == {"location_message": "library/p1-0-sample: apt@2.6.1"}
    unknown = [row for row in packages if row.severity == "unknown"]
    assert unknown
    # ``security-severity`` 0.0 is outside the bands; ``level`` would say low.
    assert {(row.sarif_level, row.severity_source) for row in unknown} == {
        ("note", "tool_property")
    }
    assert {str(row.security_severity) for row in unknown} == {"0.0"}


def test_zap_resource_is_method_and_normalized_url() -> None:
    rows = fx.normalize(fx.ZAP).results
    keys = {row.resource_key for row in rows}
    assert "GET http://p1-0-target:8000/item.html?id" in keys
    assert not any("=" in (key or "") for key in keys)
    assert not any("=" in (row.location_uri or "") for row in rows)


def test_zap_request_and_response_are_not_retained() -> None:
    assert "user-agent" in json.dumps(fx.load(fx.ZAP))
    text = repr(fx.normalize(fx.ZAP))
    for item in ("user-agent", "SimpleHTTP", "P1-0 target</title>", "q=x", "id=1"):
        assert item not in text


MARKER = "ZZ-planted-value-ZZ"


def _plant_everywhere(document: dict) -> None:
    """Put a marker in every place a secret value could travel through."""
    run = document["runs"][0]
    secret_rules = set()
    for result in run["results"]:
        rule_id = result["ruleId"]
        if rule_id != "stripe-secret-token" and run["tool"]["driver"]["name"] == "Trivy":
            continue
        secret_rules.add(rule_id)
        result["message"] = {"text": MARKER}
        result["properties"] = {"tags": [MARKER], "note": MARKER}
        result.setdefault("partialFingerprints", {}).update(
            {"email": MARKER, "author": MARKER, "commitMessage": MARKER}
        )
        result["fingerprints"] = {"x": MARKER}
        result["webRequest"] = {"headers": {"authorization": MARKER}}
        for location in result["locations"]:
            location["physicalLocation"]["region"]["snippet"] = {"text": MARKER}
            location["physicalLocation"]["contextRegion"] = {"snippet": {"text": MARKER}}
    for rule in run["tool"]["driver"]["rules"]:
        if rule["id"] in secret_rules:
            rule["fullDescription"] = {"text": MARKER}
            rule["help"] = {"text": MARKER, "markdown": MARKER}


@pytest.mark.parametrize("name", [fx.GITLEAKS_SWAP, fx.TRIVY_IMAGE])
def test_secret_results_retain_nothing_the_value_could_travel_in(name: str) -> None:
    document = fx.normalize(name, change=_plant_everywhere)
    assert any(row.secret_category for row in document.results)
    assert MARKER not in repr(dataclasses.astuple(document.run))
    for row in document.results:
        assert MARKER not in repr(row)


def test_gitleaks_author_identity_is_not_retained() -> None:
    text = repr(fx.normalize(fx.GITLEAKS_SWAP))
    for item in ("author@example.invalid", "Fixture Author", "fixture commit message", "REDACTED"):
        assert item not in text
    assert all(row.tool_fingerprints is None for row in fx.normalize(fx.GITLEAKS_SWAP).results)


def test_trivy_secret_keeps_only_the_location_message() -> None:
    rows = [row for row in fx.normalize(fx.TRIVY_IMAGE).results if row.secret_category]
    assert len(rows) == 2
    for row in rows:
        assert row.message == "Stripe Secret Key"
        assert row.raw_inputs == {"location_message": "/opt/app/app.env"}
        assert row.snippet_sha256 is None
        assert "STRIPE_KEY" not in repr(row)
        assert row.finding_tool_family == "trivy"
        assert row.fingerprint_basis == "line"
    assert {row.start_line for row in rows} == {1, 3}


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_raw_inputs_fit_the_column(name: str) -> None:
    for row in fx.normalize(name).results:
        if row.raw_inputs is not None:
            size = len(json.dumps(row.raw_inputs, ensure_ascii=False).encode())
            assert size <= RAW_INPUTS_MAX_BYTES
