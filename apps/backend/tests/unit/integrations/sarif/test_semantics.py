# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""SARIF meaning fields, secret classification, severity and rule lists.

No tool emits ``kind``, ``baselineState`` or ``executionSuccessful: false``,
so those are real fixtures with the value set inside the test.
"""

from __future__ import annotations

import copy
from decimal import Decimal
from typing import Any

import pytest

from integrations.sarif import NormalizerLimits, tool_versions_match
from integrations.sarif.catalog import effective_tool_version
from integrations.sarif.rules import clean_help_uri, secret_markers
from integrations.sarif.severity import parse_security_severity, severity_from_score

from . import _fixtures as fx


def _results(document: dict[str, Any]) -> list[dict[str, Any]]:
    results = document["runs"][0]["results"]
    assert isinstance(results, list)
    return results


def _first_rule(document: dict[str, Any]) -> dict[str, Any]:
    run = document["runs"][0]
    rule_id = run["results"][0]["ruleId"]
    return next(rule for rule in run["tool"]["driver"]["rules"] if rule["id"] == rule_id)


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_non_failing_kinds_are_only_counted(kind: str) -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[0]["kind"] = kind

    document = fx.normalize(fx.TRIVY_FS, change=change)
    assert document.run.non_failing_count == 1
    assert (document.run.result_count, document.run.results_stored) == (13, 12)


@pytest.mark.parametrize("kind", ["fail", "review", "open", "made-up"])
def test_stored_kinds(kind: str) -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[0]["kind"] = kind

    document = fx.normalize(fx.TRIVY_FS, change=change)
    assert document.run.results_stored == 13
    expected = "fail" if kind == "made-up" else kind
    assert document.results[0].result_kind == expected


def test_baseline_absent_makes_no_row_and_no_count() -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[1]["baselineState"] = "absent"
        _results(document)[2]["baselineState"] = "updated"

    base = fx.normalize(fx.TRIVY_FS)
    document = fx.normalize(fx.TRIVY_FS, change=change)
    assert document.run.baseline_absent_count == 1
    assert document.run.results_stored == 12
    assert document.run.critical_count == base.run.critical_count - 1
    assert {row.baseline_state for row in document.results} == {None, "updated"}


def test_absent_results_do_not_trigger_the_repeated_value_fallback() -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[2]["baselineState"] = "absent"

    document = fx.normalize(fx.SEMGREP, change=change)
    assert document.run.fingerprint_line_fallback_count == 0


@pytest.mark.parametrize(
    ("suppressions", "suppressed"),
    [
        ([], False),
        ([{"kind": "external", "status": "rejected"}], False),
        ([{"kind": "external", "status": "accepted"}], True),
        ([{"kind": "external", "status": "underReview"}], True),
        ([{"status": "rejected"}, {"kind": "inSource"}], True),
        ("yes", False),
    ],
)
def test_suppressions(suppressions: object, suppressed: bool) -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[1]["suppressions"] = suppressions

    base = fx.normalize(fx.TRIVY_FS)
    document = fx.normalize(fx.TRIVY_FS, change=change)
    assert document.run.tool_suppressed_count == int(suppressed)
    assert document.run.critical_count == base.run.critical_count - int(suppressed)
    assert sum(row.tool_suppressed for row in document.results) == int(suppressed)


def test_a_row_is_suppressed_only_when_every_occurrence_is() -> None:
    def change(document: dict[str, Any]) -> None:
        clone = copy.deepcopy(_results(document)[0])
        _results(document)[0]["suppressions"] = [{"kind": "inSource"}]
        _results(document).append(clone)

    row = next(
        r for r in fx.normalize(fx.TRIVY_FS, change=change).results if r.occurrence_count > 1
    )
    assert row.tool_suppressed is False


def test_tool_execution_failure() -> None:
    def change(document: dict[str, Any]) -> None:
        document["runs"][0]["invocations"][0]["executionSuccessful"] = False

    document = fx.normalize(fx.SEMGREP, change=change)
    assert document.run.tool_execution_failed is True
    assert document.ineligible_reasons == ("tool_execution_failed",)
    assert len(document.results) == 4


@pytest.mark.parametrize("value", [None, "absent-key", {}, "none"])
def test_missing_results_array(value: object) -> None:
    def change(document: dict[str, Any]) -> None:
        if value == "absent-key":
            del document["runs"][0]["results"]
        else:
            document["runs"][0]["results"] = value

    document = fx.normalize(fx.TRIVY_FS, change=change)
    assert document.ineligible_reasons == ("results_missing",)
    assert document.results == ()


def test_one_of_two_runs_without_results() -> None:
    def change(document: dict[str, Any]) -> None:
        second = copy.deepcopy(document["runs"][0])
        del second["results"]
        document["runs"].append(second)

    document = fx.normalize(fx.TRIVY_FS, change=change)
    assert document.ineligible_reasons == ("results_missing",)
    assert len(document.results) == 13


def test_truncation_keeps_the_most_severe_and_counts_everything() -> None:
    limits = NormalizerLimits(max_stored_results_per_run=4)
    document = fx.normalize(fx.TRIVY_FS, limits=limits)
    base = fx.normalize(fx.TRIVY_FS)
    assert document.run.truncated and document.ineligible_reasons == ("truncated",)
    assert document.run.result_count == 13
    assert document.run.results_stored == 4
    assert sorted(row.severity for row in document.results) == ["critical"] * 2 + ["high"] * 2
    assert document.run.medium_count == base.run.medium_count == 9


def test_exactly_at_the_cap_is_not_truncated() -> None:
    document = fx.normalize(fx.TRIVY_FS, limits=NormalizerLimits(max_stored_results_per_run=13))
    assert not document.run.truncated


def test_the_cap_applies_per_sarif_run() -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        second = copy.deepcopy(run)
        second["results"], run["results"] = run["results"][6:], run["results"][:6]
        document["runs"].append(second)

    limits = NormalizerLimits(max_stored_results_per_run=7)
    document = fx.normalize(fx.TRIVY_FS, change=change, limits=limits)
    assert not document.run.truncated
    assert document.run.results_stored == 13


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        ("10.0", "critical"),
        ("9.0", "critical"),
        ("8.96", "high"),
        ("7.0", "high"),
        ("6.9", "medium"),
        ("4.0", "medium"),
        ("3.9", "low"),
        (0.1, "low"),
        ("0.0", None),
        ("0.05", None),
        ("10.1", None),
        (-1, None),
        (True, None),
        ("NaN", None),
        ("Infinity", None),
        ("high", None),
        ("9" * 40, None),
        (10**30, None),
        (None, None),
        ([9], None),
    ],
)
def test_security_severity_bands(score: object, severity: str | None) -> None:
    assert severity_from_score(parse_security_severity(score)) == severity


def test_result_security_severity_wins_over_the_rule() -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[0]["properties"] = {"security-severity": 9.9}

    row = fx.normalize(fx.TRIVY_FS, change=change).results[0]
    assert (row.severity, row.security_severity) == ("critical", Decimal("9.9"))


@pytest.mark.parametrize(
    ("result_level", "rule_level", "expected"),
    [
        ("error", "note", ("error", "high", "level")),
        (None, "note", ("note", "low", "rule_level")),
        (None, "none", ("none", "info", "rule_level")),
        (None, None, ("warning", "medium", "default_level")),
        ("loud", None, ("warning", "medium", "default_level")),
    ],
)
def test_level_order(
    result_level: str | None, rule_level: str | None, expected: tuple[str, str, str]
) -> None:
    def change(document: dict[str, Any]) -> None:
        rule = _first_rule(document)
        _results(document)[0]["level"] = result_level
        rule["defaultConfiguration"] = {"level": rule_level}

    row = fx.normalize(fx.CHECKOV, change=change).results[0]
    assert (row.sarif_level, row.severity, row.severity_source) == expected


def test_gitleaks_has_no_level_so_the_default_applies() -> None:
    rows = fx.normalize(fx.GITLEAKS_SWAP).results
    assert {(r.sarif_level, r.severity, r.severity_source) for r in rows} == {
        ("warning", "medium", "default_level")
    }


# ---------------------------------------------------------------------------
# Secret classification (spec 6.8)
# ---------------------------------------------------------------------------


def _all_secret(name: str, change: Any = None, gate: str | None = None) -> set[bool]:
    return {r.secret_category for r in fx.normalize(name, gate=gate, change=change).results}


def test_gitleaks_is_secret_in_any_gate() -> None:
    assert _all_secret(fx.GITLEAKS_SWAP, gate="sast") == {True}


def test_everything_in_the_secret_gate_is_secret() -> None:
    assert _all_secret(fx.SEMGREP, gate="secret_detection") == {True}


@pytest.mark.parametrize(
    "tag", ["CWE-798: Use of Hard-coded Credentials", "cwe-798", "Secrets", "SECRET"]
)
def test_semgrep_rule_tags_mark_a_secret(tag: str) -> None:
    def change(document: dict[str, Any]) -> None:
        _first_rule(document)["properties"]["tags"].append(tag)

    rows = fx.normalize(fx.SEMGREP, change=change).results
    assert all(row.secret_category for row in rows)
    assert all(row.snippet_sha256 is None and row.raw_inputs is None for row in rows)
    assert {row.fingerprint_basis for row in rows} == {"line"}
    assert all(row.message.startswith("Semgrep Finding:") for row in rows)


@pytest.mark.parametrize("name", [fx.CHECKOV, fx.GRYPE_CVE, fx.TRIVY_FS])
def test_secret_results_keep_no_raw_input_but_the_trivy_location(name: str) -> None:
    ordinary = fx.normalize(name).results
    assert all(row.raw_inputs for row in ordinary)
    secret = fx.normalize(name, gate="secret_detection").results
    keys = {key for row in secret for key in (row.raw_inputs or {})}
    assert keys == ({"location_message"} if name == fx.TRIVY_FS else set())


def test_similar_cwe_numbers_are_not_secrets() -> None:
    assert secret_markers(["CWE-7980: other", "CWE-79: XSS", 5]) == (False, False)


@pytest.mark.parametrize(
    ("rule_id", "secret"),
    [
        ("rules.generic.secrets.security.detected-key", True),
        ("rules/secrets/key", True),
        ("rules.python.nosecretshere.thing", False),
    ],
)
def test_semgrep_rule_id_path_segment(rule_id: str, secret: bool) -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [run["results"][1]]
        run["results"][0]["ruleId"] = rule_id

    assert _all_secret(fx.SEMGREP, change) == {secret}


@pytest.mark.parametrize(("rule_id", "secret"), [("CKV_SECRET_6", True), ("CKV_AWS_18", False)])
def test_checkov_secret_prefix(rule_id: str, secret: bool) -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [run["results"][0]]
        run["results"][0]["ruleId"] = rule_id
        del run["results"][0]["ruleIndex"]

    assert _all_secret(fx.CHECKOV, change) == {secret}


def test_trivy_secret_by_rule_name_alone() -> None:
    def change(document: dict[str, Any]) -> None:
        for rule in document["runs"][0]["tool"]["driver"]["rules"]:
            if rule["name"] == "Secret":
                rule["properties"]["tags"] = ["security"]

    rows = fx.normalize(fx.TRIVY_IMAGE, change=change).results
    assert sum(row.secret_category for row in rows) == 2


def test_result_tag_marks_a_secret_for_any_tool_and_uses_the_tool_formula() -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[0]["properties"] = {"tags": ["Hardcoded-SECRET"]}

    rows = fx.normalize(fx.TRIVY_FS, change=change).results
    marked = [row for row in rows if row.secret_category]
    assert len(marked) == 1
    assert marked[0].fingerprint_basis == "line"
    assert marked[0].package_ref is None and marked[0].vulnerability_ref is None
    assert marked[0].finding_tool_family == "trivy"
    # Result tags of a secret result are not kept: they could carry the value.
    assert "Hardcoded-SECRET" not in marked[0].tags


def test_secret_without_rule_description_gets_a_fixed_message() -> None:
    def change(document: dict[str, Any]) -> None:
        for rule in document["runs"][0]["tool"]["driver"]["rules"]:
            rule.pop("shortDescription", None)

    rows = fx.normalize(fx.GITLEAKS_SWAP, change=change).results
    assert {row.message for row in rows} == {"Secret finding (tool message removed)"}


@pytest.mark.parametrize(
    ("commit", "stored"),
    [("ABCDEF1234", "abcdef1234"), ("not-a-sha", None), ("ghp_example", None), ("a" * 65, None)],
)
def test_only_a_hex_commit_is_kept(commit: str, stored: str | None) -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [run["results"][0]]
        run["results"][0]["partialFingerprints"]["commitSha"] = commit

    assert fx.normalize(fx.GITLEAKS_SWAP, change=change).results[0].resource_key == stored


# ---------------------------------------------------------------------------
# Tool identity, version and rule lists (spec 6.9)
# ---------------------------------------------------------------------------


def test_unlisted_combination_is_fired_only_and_trivy_iac_keeps_ids() -> None:
    run = fx.normalize(fx.TRIVY_FS, gate="iac").run
    assert run.rules_listing == "fired_only"
    assert run.evaluated_rule_ids and len(run.evaluated_rule_ids) == 13


def test_generic_tool_without_a_rule_list_is_absent() -> None:
    def change(document: dict[str, Any]) -> None:
        driver = document["runs"][0]["tool"]["driver"]
        driver["name"] = "Some Scanner 2.1"
        del driver["rules"]

    document = fx.normalize(fx.SEMGREP, change=change)
    run = document.run
    assert (run.tool_family, run.rules_listing) == ("some scanner", "absent")
    assert run.evaluated_rule_ids is None
    # Generic SARIF is always line based.
    assert {row.fingerprint_basis for row in document.results} == {"line"}


def test_rules_of_extensions_are_listed_and_resolved() -> None:
    def change(document: dict[str, Any]) -> None:
        tool = document["runs"][0]["tool"]
        tool["extensions"] = [{"name": "pack", "rules": tool["driver"]["rules"]}]
        tool["driver"]["rules"] = []
        for result in document["runs"][0]["results"]:
            result["rule"] = {"toolComponent": {"index": 0}, "index": result.pop("ruleIndex")}
            result.pop("ruleId")

    document = fx.normalize(fx.CHECKOV, change=change)
    assert fx.fingerprints(document) == fx.fingerprints(fx.normalize(fx.CHECKOV))
    assert len(document.run.evaluated_rule_ids or []) == 7


def test_rule_id_from_index_when_the_result_has_none() -> None:
    def change(document: dict[str, Any]) -> None:
        for result in document["runs"][0]["results"]:
            del result["ruleId"]

    assert fx.fingerprints(fx.normalize(fx.TRIVY_FS, change=change)) == fx.fingerprints(
        fx.normalize(fx.TRIVY_FS)
    )


def test_wrong_rule_index_falls_back_to_the_id() -> None:
    def change(document: dict[str, Any]) -> None:
        for result in document["runs"][0]["results"]:
            result["ruleIndex"] = 0

    assert fx.normalize(fx.TRIVY_FS, change=change).results == fx.normalize(fx.TRIVY_FS).results


@pytest.mark.parametrize(("limit", "listing"), [(151, "full"), (150, "fired_only")])
def test_too_many_rules_downgrades_full(limit: int, listing: str) -> None:
    run = fx.normalize(fx.SEMGREP, limits=NormalizerLimits(max_rule_ids=limit)).run
    assert run.rules_listing == listing
    assert len(run.evaluated_rule_ids or []) == limit


@pytest.mark.parametrize(
    ("family", "version", "semantic", "expected"),
    [
        ("gitleaks", None, "v8.0.0", None),
        ("gitleaks", "8.30.1", "v8.0.0", "8.30.1"),
        ("semgrep", None, " 1.187.0 ", "1.187.0"),
        ("checkov", "3.4.11", "other", "3.4.11"),
        ("checkov", "", None, None),
        ("checkov", 3, None, None),
        ("checkov", "1" * 65, "2.0", None),
        ("other", None, "v8.0.0", "v8.0.0"),
    ],
)
def test_tool_version(family: str, version: object, semantic: object, expected: str | None) -> None:
    assert effective_tool_version(family, version, semantic) == expected


def test_unknown_version_matches_nothing() -> None:
    assert tool_versions_match("1", "1")
    assert not tool_versions_match("1", "2")
    assert not tool_versions_match(None, None)
    assert not tool_versions_match(None, "1")


def test_runs_with_different_versions_are_unknown() -> None:
    def change(document: dict[str, Any]) -> None:
        second = copy.deepcopy(document["runs"][0])
        second["tool"]["driver"]["version"] = "0.1.0"
        document["runs"].append(second)

    assert fx.normalize(fx.TRIVY_FS, change=change).run.tool_version is None


@pytest.mark.parametrize(
    ("codes", "expected"),
    [([2, 2], 2), ([0, 1], None), ([0, None], None), ([2**40], None), (["1"], None), ([], None)],
)
def test_exit_code_needs_agreement(codes: list[object], expected: int | None) -> None:
    def change(document: dict[str, Any]) -> None:
        document["runs"][0]["invocations"] = [
            {"executionSuccessful": True} | ({} if code is None else {"exitCode": code})
            for code in codes
        ]

    assert fx.normalize(fx.SEMGREP, change=change).run.tool_exit_code == expected


def test_notification_uris_are_normalized_deduplicated_and_capped() -> None:
    def change(document: dict[str, Any]) -> None:
        notifications = [
            {
                "message": {"text": "line with a secret"},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f"./src/{i % 60}.py"}}}
                ],
            }
            for i in range(120)
        ]
        document["runs"][0]["invocations"][0]["toolExecutionNotifications"] = notifications

    run = fx.normalize(fx.SEMGREP, change=change).run
    assert run.tool_notification_count == 120
    assert run.tool_notification_uris is not None
    assert len(run.tool_notification_uris) == 50
    assert run.tool_notification_uris[0] == "src/0.py"


@pytest.mark.parametrize(
    ("purls", "message", "expected", "ambiguous"),
    [
        (["pkg:npm/a@1.0", "pkg:npm/a@2.0"], "x, version 2.0 was found at: /p", "pkg:npm/a@2.0", 0),
        (["pkg:npm/a@2.0", "pkg:npm/a@1.0"], "no version", "pkg:npm/a@1.0,pkg:npm/a@2.0", 1),
        (["pkg:deb/d/a@1?arch=x", "pkg:deb/d/a@1?arch=y"], "no version", "pkg:deb/d/a@1", 0),
    ],
)
def test_grype_rule_with_several_purls(
    purls: list[str], message: str, expected: str, ambiguous: int
) -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [run["results"][0]]
        _first_rule(document)["properties"]["purls"] = purls
        run["results"][0]["message"]["text"] = message

    document = fx.normalize(fx.GRYPE_CVE, change=change)
    assert document.results[0].package_purl == expected
    assert document.warnings.get("ambiguous_purl", 0) == ambiguous
    assert document.results[0].raw_inputs == {"purl": purls}


@pytest.mark.parametrize("name", [fx.GRYPE_CVE, fx.TRIVY_FS])
def test_package_identity_missing_falls_back_to_the_line_formula(name: str) -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        run["results"] = [run["results"][0]]
        for rule in run["tool"]["driver"]["rules"]:
            rule["properties"].pop("purls", None)
        run["results"][0]["locations"][0].pop("message", None)

    document = fx.normalize(name, change=change)
    row = document.results[0]
    assert row.fingerprint_basis == "line"
    assert row.package_purl is row.package_ref is row.vulnerability_ref is None
    assert row.finding_tool_family == document.run.tool_family
    assert document.warnings == {"package_identity_missing": 1}


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("https://example.com/a?b=1", "https://example.com/a?b=1"),
        ("HTTP://example.com", "HTTP://example.com"),
        ("javascript:alert(1)", None),
        ("data:text/html,x", None),
        ("file:///etc/hosts", None),
        ("//example.com/a", None),
        ("https://", None),
        ("https://user:pw@example.com/", None),
        ("https://exa mple.com", None),
        ("https://example.com\\@evil.test", None),
        ("https://example.com/" + "a" * 2100, None),
        ("java\x00script:alert(1)", None),
        (7, None),
    ],
)
def test_help_uri(uri: object, expected: str | None) -> None:
    assert clean_help_uri(uri) == expected


def test_message_fallbacks_for_a_result_without_text() -> None:
    def change(document: dict[str, Any]) -> None:
        run = document["runs"][0]
        _first_rule(document)["messageStrings"] = {"m": {"text": "from the rule table"}}
        run["results"] = run["results"][:1]
        run["results"][0]["message"] = {"id": "m"}

    assert fx.normalize(fx.CHECKOV, change=change).results[0].message == "from the rule table"


def test_markdown_is_never_used() -> None:
    def change(document: dict[str, Any]) -> None:
        _results(document)[0]["message"] = {"markdown": "<img src=x>"}

    assert "<img" not in repr(fx.normalize(fx.CHECKOV, change=change))
