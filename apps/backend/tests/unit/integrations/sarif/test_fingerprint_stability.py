# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Spec 6: what keeps a fingerprint and what changes it, on real output pairs.

Each "stays the same" assertion has an opposite "stays apart" one. Without the
second, a rule that merges too much would pass the first even better.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from integrations.sarif import trusca_package_fingerprint
from integrations.sarif.fingerprint import package_fingerprint, tool_fingerprint

from . import _fixtures as fx


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_same_document_gives_the_same_fingerprints(name: str) -> None:
    assert fx.normalize(name) == fx.normalize(name)


def test_formula_is_the_compact_json_array() -> None:
    def digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    assert tool_fingerprint("sast", "semgrep", "r", "a/é.py", "line", "5") == digest(
        '[1,"sast","semgrep","r","a/é.py","line","5"]'
    )
    assert package_fingerprint("sca", "purl", "pkg:npm/a@1", "CVE-1") == digest(
        '[1,"sca","package","purl","pkg:npm/a@1","CVE-1"]'
    )


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_fingerprint_is_recomputable_from_stored_columns(name: str) -> None:
    gate = fx.ALL_FIXTURES[name]
    for row in fx.normalize(name).results:
        if row.fingerprint_basis == "package":
            kind, value = (
                ("purl", row.package_purl) if row.package_purl else ("ref", row.package_ref)
            )
            assert value and row.vulnerability_ref
            expected = package_fingerprint(gate, kind, value, row.vulnerability_ref)
        else:
            if row.secret_category:
                value = f"{row.resource_key or ''}:{row.start_line or ''}"
            elif row.fingerprint_basis == "resource":
                value = row.resource_key or row.snippet_sha256 or ""
            else:
                value = str(row.start_line or "")
            expected = tool_fingerprint(
                gate,
                row.rule_tool_family,
                row.rule_id,
                row.location_uri,
                row.fingerprint_basis,
                value,
            )
        assert row.fingerprint == expected


def test_semgrep_line_shift_keeps_resource_fingerprints_only() -> None:
    base = {row.start_line: row for row in fx.normalize(fx.SEMGREP).results}
    shifted = {row.start_line: row for row in fx.normalize(fx.SEMGREP_SHIFT).results}
    assert set(shifted) == {9, 14, 19, 23}
    for before, after in ((11, 14), (20, 23)):
        assert base[before].fingerprint == shifted[after].fingerprint
    for before, after in ((6, 9), (16, 19)):
        assert base[before].fingerprint != shifted[after].fingerprint
    assert base[6].fingerprint != base[16].fingerprint


def test_semgrep_identical_snippets_are_never_merged() -> None:
    def same_snippet(document: dict) -> None:
        for result in document["runs"][0]["results"]:
            result["locations"][0]["physicalLocation"]["region"]["snippet"]["text"] = "x = 1"

    document = fx.normalize(fx.SEMGREP, change=same_snippet)
    assert len(document.results) == 4
    assert {row.fingerprint_basis for row in document.results} == {"line"}
    assert document.run.fingerprint_line_fallback_count == 4


def test_repeated_value_is_scoped_to_rule_and_file() -> None:
    def split_files(document: dict) -> None:
        results = document["runs"][0]["results"]
        results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "app/other.py"

    # Lines 6 and 16 share a snippet. In different files neither repeats.
    document = fx.normalize(fx.SEMGREP, change=split_files)
    assert {row.fingerprint_basis for row in document.results} == {"resource"}


def test_repeated_value_is_detected_across_sarif_runs() -> None:
    def two_runs(document: dict) -> None:
        run = document["runs"][0]
        second = copy.deepcopy(run)
        second["results"] = [run["results"].pop(2)]
        document["runs"].append(second)

    document = fx.normalize(fx.SEMGREP, change=two_runs)
    assert document.run.fingerprint_line_fallback_count == 2
    assert fx.fingerprints(document) == fx.fingerprints(fx.normalize(fx.SEMGREP))


def test_semgrep_login_placeholder_is_not_part_of_the_fingerprint() -> None:
    def other_id(document: dict) -> None:
        for index, result in enumerate(document["runs"][0]["results"]):
            result["fingerprints"] = {"matchBasedId/v1": f"different-{index}"}

    assert fx.fingerprints(fx.normalize(fx.SEMGREP, change=other_id)) == fx.fingerprints(
        fx.normalize(fx.SEMGREP)
    )


def test_checkov_line_shift_keeps_every_fingerprint() -> None:
    base = fx.normalize(fx.CHECKOV)
    shifted = fx.normalize(fx.CHECKOV_SHIFT)
    assert {row.start_line for row in base.results} != {row.start_line for row in shifted.results}
    assert fx.fingerprints(base) == fx.fingerprints(shifted)
    # Three buckets violating one check stay three findings.
    assert len({r.fingerprint for r in base.results if r.rule_id == "CKV2_AWS_6"}) == 3


def test_checkov_without_a_block_header_uses_the_line_for_that_result_only() -> None:
    def drop_header(document: dict) -> None:
        region = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        region["snippet"]["text"] = "ENV API_TOKEN=placeholder\nRUN true\n"

    document = fx.normalize(fx.CHECKOV, change=drop_header)
    lines = [row for row in document.results if row.fingerprint_basis == "line"]
    assert len(lines) == 1
    # A first line that is not a block opener may be an assignment: not kept.
    assert lines[0].raw_inputs is None
    assert lines[0].resource_key is None


def test_gitleaks_later_commits_moving_lines_keep_fingerprints() -> None:
    squash = fx.fingerprints(fx.normalize(fx.GITLEAKS_SQUASH))
    shifted = fx.fingerprints(fx.normalize(fx.GITLEAKS_SHIFT))
    assert squash <= shifted
    assert len(shifted) == 4


def test_gitleaks_pr_branch_and_squash_merge_are_separate_findings() -> None:
    pr = fx.fingerprints(fx.normalize(fx.GITLEAKS_PR))
    squash = fx.fingerprints(fx.normalize(fx.GITLEAKS_SQUASH))
    assert len(pr) == len(squash) == 2
    assert not pr & squash
    # The all-refs scan sees both and agrees with each narrower scan.
    assert pr <= fx.fingerprints(fx.normalize(fx.GITLEAKS_SHIFT))
    assert not fx.fingerprints(fx.normalize(fx.GITLEAKS_PR_MOVE)) & fx.fingerprints(
        fx.normalize(fx.GITLEAKS_SQUASH_MOVE)
    )


def test_gitleaks_two_secrets_of_one_commit_keep_their_commit() -> None:
    rows = fx.normalize(fx.GITLEAKS_SWAP).results
    assert len(rows) == 5
    assert all(row.fingerprint_basis == "line" and row.resource_key for row in rows)
    assert fx.normalize(fx.GITLEAKS_SWAP).run.fingerprint_line_fallback_count == 0


def test_gitleaks_value_swap_is_a_new_finding() -> None:
    def drop_unrelated(document: dict) -> None:
        # results[2] is another secret that still sits on line 5.
        del document["runs"][0]["results"][2]

    rows = fx.normalize(fx.GITLEAKS_SWAP, change=drop_unrelated).results
    new, old = rows[0], rows[1]
    assert new.fingerprint != old.fingerprint
    assert (new.occurrence_count, old.occurrence_count) == (1, 1)


def test_gitleaks_same_commit_and_line_counts_occurrences() -> None:
    def duplicate(document: dict) -> None:
        results = document["runs"][0]["results"]
        results.append(copy.deepcopy(results[0]))

    document = fx.normalize(fx.GITLEAKS_SWAP, change=duplicate)
    assert sorted(row.occurrence_count for row in document.results) == [1, 1, 1, 1, 2]
    assert document.run.result_count == 6
    assert document.run.results_stored == 5


def test_gitleaks_file_scan_has_no_commit_and_differs_from_history_scan() -> None:
    directory = fx.normalize(fx.GITLEAKS_DIR)
    assert all(row.resource_key is None for row in directory.results)
    assert not fx.fingerprints(directory) & fx.fingerprints(fx.normalize(fx.GITLEAKS_SHIFT))


def test_package_fingerprints_ignore_rule_location_and_line() -> None:
    def move(document: dict) -> None:
        for result in document["runs"][0]["results"]:
            physical = result["locations"][0]["physicalLocation"]
            physical["artifactLocation"]["uri"] = "elsewhere/lockfile"
            physical["region"]["startLine"] = 999

    for name in (fx.GRYPE_CVE, fx.TRIVY_FS):
        assert fx.fingerprints(fx.normalize(name, change=move)) == fx.fingerprints(
            fx.normalize(name)
        )


def test_grype_image_name_and_tool_fingerprint_do_not_matter() -> None:
    def retag(document: dict) -> None:
        for result in document["runs"][0]["results"]:
            result["message"]["text"] = result["message"]["text"].replace(
                "p1-0-sample.tar", "other-tag.tar"
            )
            result["partialFingerprints"]["primaryLocationLineHash"] = "f" * 64 + ":1"
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "other.tar"

    assert fx.fingerprints(fx.normalize(fx.GRYPE_IMAGE, change=retag)) == fx.fingerprints(
        fx.normalize(fx.GRYPE_IMAGE)
    )


def test_grype_and_trusca_matching_agree_on_the_fingerprint() -> None:
    """TRUSCA stores ``purl_with_version``; both sides use one function."""
    for name, gate in ((fx.GRYPE_CVE, "sca"), (fx.GRYPE_IMAGE, "container")):
        raw = fx.load(name)["runs"][0]
        rules = {rule["id"]: rule for rule in raw["tool"]["driver"]["rules"]}
        for row in fx.normalize(name).results:
            encoded = rules[row.rule_id]["properties"]["purls"][0]
            for purl in (encoded, row.package_purl):
                assert row.vulnerability_ref
                assert (
                    trusca_package_fingerprint(gate, purl or "", row.vulnerability_ref.lower())
                    == row.fingerprint
                )


def test_trusca_package_fingerprint_rejects_a_non_purl() -> None:
    assert trusca_package_fingerprint("sca", "not-a-purl", "CVE-1") is None


def test_grype_by_cve_and_trivy_share_ids_but_not_fingerprints() -> None:
    grype = fx.normalize(fx.GRYPE_CVE)
    trivy = fx.normalize(fx.TRIVY_FS)
    assert {r.vulnerability_ref for r in grype.results} == {
        r.vulnerability_ref for r in trivy.results
    }
    assert not fx.fingerprints(grype) & fx.fingerprints(trivy)


def test_different_vulnerability_or_package_means_different_fingerprint() -> None:
    rows = fx.normalize(fx.GRYPE_CVE).results
    pairs = {(row.package_purl, row.vulnerability_ref) for row in rows}
    assert len(pairs) == len({row.fingerprint for row in rows}) == 13


def test_same_package_twice_in_one_run_is_one_row() -> None:
    def second_lockfile(document: dict) -> None:
        results = document["runs"][0]["results"]
        clone = copy.deepcopy(results[0])
        clone["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "other/pom.xml"
        results.append(clone)

    document = fx.normalize(fx.TRIVY_FS, change=second_lockfile)
    assert len(document.results) == 13
    assert max(row.occurrence_count for row in document.results) == 2


def test_zap_query_values_do_not_matter_but_method_and_path_do() -> None:
    def other_values(document: dict) -> None:
        for result in document["runs"][0]["results"]:
            location = result["locations"][0]["physicalLocation"]["artifactLocation"]
            location["uri"] = location["uri"].replace("id=1", "id=77").replace("q=x", "q=y")

    def post(document: dict) -> None:
        for result in document["runs"][0]["results"]:
            result["webRequest"]["method"] = "post"

    base = fx.fingerprints(fx.normalize(fx.ZAP))
    assert len(base) == 16
    assert fx.fingerprints(fx.normalize(fx.ZAP, change=other_values)) == base
    assert not fx.fingerprints(fx.normalize(fx.ZAP, change=post)) & base


def test_gate_is_part_of_the_identity() -> None:
    sca = fx.fingerprints(fx.normalize(fx.GRYPE_CVE, gate="sca"))
    container = fx.fingerprints(fx.normalize(fx.GRYPE_CVE, gate="container"))
    assert not sca & container


def test_key_order_does_not_change_the_output() -> None:
    """``results`` may come before ``tool`` in a JSON object."""
    document = fx.load(fx.SEMGREP)
    run = document["runs"][0]
    reordered = {"results": run["results"], **{k: v for k, v in run.items() if k != "results"}}
    from integrations.sarif import normalize_sarif

    flipped = {"runs": [reordered], "version": "2.1.0"}
    assert normalize_sarif(json.dumps(flipped).encode(), check_type="sast") == fx.normalize(
        fx.SEMGREP
    )
