# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Spec 6: what keeps a fingerprint and what changes it, on real output pairs.

Each "stays the same" assertion has an opposite "stays apart" one. Without the
second, a rule that merges too much would pass the first even better.
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from integrations.sarif import portal_package_fingerprint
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


def test_grype_and_portal_matching_agree_on_the_fingerprint() -> None:
    """BomLens Portal stores ``purl_with_version``; both sides use one function."""
    for name, gate in ((fx.GRYPE_CVE, "sca"), (fx.GRYPE_IMAGE, "container")):
        raw = fx.load(name)["runs"][0]
        rules = {rule["id"]: rule for rule in raw["tool"]["driver"]["rules"]}
        for row in fx.normalize(name).results:
            encoded = rules[row.rule_id]["properties"]["purls"][0]
            for purl in (encoded, row.package_purl):
                assert row.vulnerability_ref
                assert (
                    portal_package_fingerprint(gate, purl or "", row.vulnerability_ref.lower())
                    == row.fingerprint
                )


def test_portal_package_fingerprint_rejects_a_non_purl() -> None:
    assert portal_package_fingerprint("sca", "not-a-purl", "CVE-1") is None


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


#: ``(rows, SHA-256 of the sorted (fingerprint, location_uri) pairs)`` of every
#: recorded tool output, as the normalizer of fingerprint version 1 first
#: produced them. A change here moves the identity of findings from real tools:
#: that is a fingerprint rule change (contract section 9), not a fix to make by
#: updating this table.
RECORDED_IDENTITIES: dict[str, tuple[int, str]] = {
    "checkov-3.4.11_secrets_config_empty.sarif": (
        0,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    ),
    "checkov-3.4.11_terraform_base.sarif": (
        21,
        "8d6ebbda94b4a4f4b961e16dd13bb2425abeb192083c0cdc222c5b0616ae49c7",
    ),
    "checkov-3.4.11_terraform_line-shift.sarif": (
        21,
        "8d6ebbda94b4a4f4b961e16dd13bb2425abeb192083c0cdc222c5b0616ae49c7",
    ),
    "gitleaks-8.30.1_dir_main-line-shift.sarif": (
        2,
        "29a4a1f49000c2dca12bd36a91c107b1e4a2a2cb2107cd1bc7c875a52ef7528d",
    ),
    "gitleaks-8.30.1_git_empty.sarif": (
        0,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    ),
    "gitleaks-8.30.1_git_main-after-squash.sarif": (
        2,
        "cb4877930dbc9cac1e6f6d442716354a40d57e8a603c3e0c0ba43a4d7e09890b",
    ),
    "gitleaks-8.30.1_git_main-line-shift.sarif": (
        4,
        "4be2e271977f738bc003736a4703b0c8c887845e3500484f835e49a7ad560fae",
    ),
    "gitleaks-8.30.1_git_main-squash-line-move.sarif": (
        1,
        "3f5710454c5adf2dff8d173879999d907619243564be3914ef8a11071d8b35d2",
    ),
    "gitleaks-8.30.1_git_main-value-swap.sarif": (
        5,
        "e1588e4bc604618deeb869010a4af45bfa273c56ef7b84b4cb390bd4045b4800",
    ),
    "gitleaks-8.30.1_git_pr-branch-line-move.sarif": (
        1,
        "a69c2808360c44765ba9c7284e5f3f63fdad5adfb171ee9aea78f5e81c8e96bf",
    ),
    "gitleaks-8.30.1_git_pr-branch.sarif": (
        2,
        "d6fc9269dadee50d40ba25c27ed43d76aba34f3a089a4b12677e96e805c519a2",
    ),
    "grype-0.121.0_dir_empty.sarif": (
        0,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    ),
    "grype-0.121.0_dir_samples_by-cve.sarif": (
        13,
        "420735c9e7217a26d1c2292db3bfed5dff4801dc9b0251e310b7d6698bd0c73d",
    ),
    "grype-0.121.0_dir_samples_nofilter.sarif": (
        13,
        "73debcda65233b07920702f4671e0824e60a371a68015a68789f758914fff4a6",
    ),
    "grype-0.121.0_image_nofilter.trimmed.sarif": (
        110,
        "c3ae08609957eb3bc9b5453d2fe756f37e02f65d323b2cf4f1ea1c9e78d16eda",
    ),
    "semgrep-1.187.0_p-python_base.sarif": (
        4,
        "2ec02ab248a26b666636687f05049826852272392c7d26afbbe124f16fec6826",
    ),
    "semgrep-1.187.0_p-python_line-shift.sarif": (
        4,
        "6160acf49cd41b774785335e05d7647d317b66f24fcac9255952f289268cca05",
    ),
    "semgrep-1.187.0_p-python_parse-error.sarif": (
        4,
        "6160acf49cd41b774785335e05d7647d317b66f24fcac9255952f289268cca05",
    ),
    "semgrep-1.187.0_p-secrets_base.sarif": (
        0,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    ),
    "trivy-0.76.1_fs_empty.sarif": (
        0,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    ),
    "trivy-0.76.1_fs_samples_nofilter.sarif": (
        13,
        "1a16d2e0971926efd566f0ad7f82499b257a4328b5b518fecc8fae6e95923159",
    ),
    "trivy-0.76.1_image_default-scanners_direct.trimmed.sarif": (
        139,
        "f61bea8ecd5eff0f67e268780537802e50791cd07fd25a37a8dfc4e290baa341",
    ),
    "zap-2.17.0_af-sarif-json_baseline.sarif.json": (
        16,
        "cd85c2edc4cf70e12f493ead16343f09b7e3975e586e7a8f221193cb3fc81312",
    ),
    "zap-2.17.0_af-sarif-json_empty.sarif.json": (
        0,
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
    ),
}


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_the_identities_of_recorded_outputs_do_not_move(name: str) -> None:
    rows = fx.normalize(name).results
    identity = sorted((row.fingerprint, row.location_uri or "") for row in rows)
    digest = hashlib.sha256(json.dumps(identity).encode()).hexdigest()

    assert (len(identity), digest) == RECORDED_IDENTITIES[name]


def test_every_recorded_output_has_its_identities_recorded() -> None:
    assert set(RECORDED_IDENTITIES) == set(fx.ALL_FIXTURES)
