# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The demo data files, and the trim that wrote them.

The files in scripts/demo_capture/data/ end up in a public bundle. The trim
removes what cdxgen and Trivy add about the people and the machine behind a
package; these tests hold the trim to that and the committed files to the
trim's own check, so a file edited by hand afterwards is held too.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from models.security_check_vocab import CHECK_TYPE_VALUES
from scripts.demo_capture import data_trim, datasets, plan
from scripts.demo_capture.data_trim import check_trimmed, trim_sarif, trim_sbom

# The repository keeps the data small (data/README.md): a few hundred KB.
DATA_BYTES_LIMIT = 400_000

GENERATED_SBOM: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "metadata": {
        "timestamp": "2026-12-11T00:00:00Z",
        "tools": {
            "components": [
                {"type": "application", "name": "cdxgen", "version": "12.9.0", "author": "x"}
            ]
        },
        "authors": [{"name": "OWASP Foundation"}],
        "component": {
            "name": "app",
            "version": "latest",
            "group": "",
            "bom-ref": "pkg:pypi/app@latest",
            "purl": "pkg:pypi/app@latest",
            "components": [{"name": "docs"}],
            "properties": [{"name": "SrcFile", "value": "/Users/someone/app/requirements.txt"}],
        },
        "properties": [{"name": "cdx:bom:componentSrcFiles", "value": "/home/runner/x"}],
    },
    "components": [
        {
            "group": "",
            "name": "accepts",
            "version": "1.3.5",
            "description": "Higher-level content negotiation",
            "hashes": [{"alg": "SHA-1", "content": "eb777df6"}],
            "licenses": [
                {"license": {"id": "MIT", "url": "https://x", "properties": [{"name": "a"}]}},
                {"expression": "MIT OR Apache-2.0"},
                {"license": {"name": "Custom"}},
                {"license": {"url": "https://only-a-url"}},
                "junk",
            ],
            "purl": "pkg:npm/accepts@1.3.5",
            "type": "library",
            "bom-ref": "pkg:npm/accepts@1.3.5",
            "scope": "required",
            "authors": [{"name": "Doug", "email": "doug@example.org"}],
            "properties": [
                {"name": "cdx:npm:publisherEmail", "value": "doug@example.org"},
                {"name": "SrcFile", "value": "/private/tmp/x/package-lock.json"},
            ],
            "components": [{"name": "inner", "version": "1", "properties": [{"name": "p"}]}],
        }
    ],
    "dependencies": [
        {"ref": "pkg:pypi/app@latest", "dependsOn": ["pkg:npm/accepts@1.3.5"]},
        {"ref": "pkg:npm/accepts@1.3.5"},
    ],
}


def _trim(document: dict[str, Any] = GENERATED_SBOM) -> dict[str, Any]:
    return trim_sbom(
        document,
        name="app",
        version="abc123",
        purl="pkg:github/o/app@abc123",
        timestamp="2026-12-11T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# The trim.
# ---------------------------------------------------------------------------


def test_a_trimmed_sbom_keeps_identity_licenses_and_graph() -> None:
    trimmed = _trim()
    assert trimmed["components"] == [
        {
            "type": "library",
            "bom-ref": "pkg:npm/accepts@1.3.5",
            "name": "accepts",
            "version": "1.3.5",
            "purl": "pkg:npm/accepts@1.3.5",
            "scope": "required",
            "licenses": [
                {"license": {"id": "MIT"}},
                {"expression": "MIT OR Apache-2.0"},
                {"license": {"name": "Custom"}},
            ],
            "components": [{"name": "inner", "version": "1"}],
        }
    ]
    assert trimmed["metadata"] == {
        "timestamp": "2026-12-11T00:00:00Z",
        "tools": {"components": [{"type": "application", "name": "cdxgen", "version": "12.9.0"}]},
        "component": {
            "type": "application",
            "bom-ref": "pkg:github/o/app@abc123",
            "name": "app",
            "version": "abc123",
            "purl": "pkg:github/o/app@abc123",
        },
    }
    assert "serialNumber" not in trimmed


def test_the_dependency_graph_follows_the_renamed_subject() -> None:
    assert _trim()["dependencies"] == [
        {"ref": "pkg:github/o/app@abc123", "dependsOn": ["pkg:npm/accepts@1.3.5"]},
        {"ref": "pkg:npm/accepts@1.3.5", "dependsOn": []},
    ]


def test_a_trimmed_sbom_has_no_address_or_path_left() -> None:
    text = json.dumps(GENERATED_SBOM)
    # The input has both, so the check below can tell a trim from a no-op.
    assert check_trimmed(text) == ["an e-mail address is left", "an absolute path is left"]
    assert check_trimmed(json.dumps(_trim())) == []


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        ("maintainer@example.org", "an e-mail address is left"),
        ("/home/runner/work/x", "an absolute path is left"),
        ("/Users/someone/x", "an absolute path is left"),
        ("C:\\Users\\x", "an absolute path is left"),
    ],
)
def test_the_trim_refuses_what_it_cannot_remove(value: str, problem: str) -> None:
    document = json.loads(json.dumps(GENERATED_SBOM))
    document["components"][0]["name"] = value
    with pytest.raises(ValueError, match=problem):
        _trim(document)


def test_a_package_url_is_not_an_address() -> None:
    assert check_trimmed('{"purl": "pkg:npm/@babel/core@7.0.0", "ref": "a@1.0.0"}') == []


def test_a_trimmed_sarif_loses_the_scanned_folder() -> None:
    document: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Trivy"}},
                "originalUriBaseIds": {"ROOTPATH": {"uri": "file:///private/tmp/repo/"}},
                "results": [
                    {"locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}}}]}
                ],
            }
        ],
    }
    trimmed = trim_sarif(document)
    assert "originalUriBaseIds" not in trimmed["runs"][0]
    assert trimmed["runs"][0]["results"] == document["runs"][0]["results"]
    # The input is left as it was.
    assert "originalUriBaseIds" in document["runs"][0]


# Fake tokens of each issuer's shape, built from pieces so this file does not
# itself carry one.
FAKE_TOKENS = {
    "AWS access key": "AK" + "IA" + "Q3EXAMPLE7KEYID0",
    "payment API key": "sk" + "_live_" + "0123456789abcdefABCD",
    "GitHub token": "gh" + "p_" + "0123456789abcdefghijABCDEFGHIJ012345",
    "GitLab token": "gl" + "pat-" + "0123456789abcdefABCD",
}


@pytest.mark.parametrize(
    "value",
    [
        # In the middle of a string, the way tool messages carry them.
        "cloned into /Us" + "ers/someone/src/app before the scan",
        "read /ho" + "me/builder/.cache/x",
        "built in /ho" + "me/runner/work/app",
        "see file:///ho" + "me/builder/x",
        # Mid-string, so the check for a path at the start of a value does
        # not see it.
        "project at C:" + "\\Users\\someone\\app",
    ],
)
def test_a_home_folder_inside_a_string_is_left_over(value: str) -> None:
    assert check_trimmed(json.dumps({"message": value})) == ["an absolute path is left"]


@pytest.mark.parametrize(
    "value",
    [
        "https://example.org/home/someone/page",
        "installed under /var/lib/trustedoss/x and /usr/local/bin",
    ],
)
def test_a_web_path_or_a_system_folder_is_not_a_home_folder(value: str) -> None:
    assert check_trimmed(json.dumps({"message": value})) == []


@pytest.mark.parametrize("name", sorted(FAKE_TOKENS))
def test_an_access_token_is_left_over(name: str) -> None:
    text = json.dumps({"message": f"key = {FAKE_TOKENS[name]}"})
    assert check_trimmed(text) == ["an access token is left"]


def _secret_sarif(match: str, **location: Any) -> dict[str, Any]:
    return {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "aws-access-key-id",
                        "message": {
                            "text": f"Artifact: app.py\nSeverity: CRITICAL\nMatch: {match}"
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app.py"},
                                    "region": {"startLine": 3, **location},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }


def test_a_trimmed_sarif_loses_the_copied_source_lines() -> None:
    copied = {"text": "key = 'not masked here'"}
    document = _secret_sarif(
        'KEY = "********************"',
        snippet=copied,
        contextRegion={"startLine": 1, "snippet": copied},
    )
    region = trim_sarif(document)["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "region"
    ]
    assert region == {"startLine": 3}


def test_a_secret_match_that_is_not_masked_is_refused() -> None:
    # Not a token shape either, so only the mask check can refuse it.
    document = _secret_sarif('KEY = "plainly-visible-value-123"')
    with pytest.raises(ValueError, match="not masked: aws-access-key-id"):
        trim_sarif(document)


def test_a_masked_secret_match_passes() -> None:
    assert data_trim.unmasked_matches(_secret_sarif('KEY = "****************"')) == []


def test_a_sarif_path_elsewhere_is_refused() -> None:
    document = {"runs": [{"results": [{"message": {"text": "see file:///etc/passwd"}}]}]}
    with pytest.raises(ValueError, match="absolute path"):
        trim_sarif(document)


def test_the_command_writes_both_kinds(tmp_path: Path) -> None:
    source = tmp_path / "in.cdx.json"
    source.write_text(json.dumps(GENERATED_SBOM), encoding="utf-8")
    out = tmp_path / "out.cdx.json"
    args = [
        "sbom",
        str(source),
        str(out),
        "--name",
        "app",
        "--version",
        "1",
        "--purl",
        "pkg:x/app@1",
    ]
    assert data_trim.main(args) == 0
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["metadata"]["timestamp"] == "2026-12-11T00:00:00Z"
    assert written["metadata"]["component"]["purl"] == "pkg:x/app@1"

    sarif_in = tmp_path / "in.sarif"
    sarif_in.write_text(json.dumps({"runs": [{"originalUriBaseIds": {}}]}), encoding="utf-8")
    sarif_out = tmp_path / "out.sarif"
    assert data_trim.main(["sarif", str(sarif_in), str(sarif_out)]) == 0
    assert json.loads(sarif_out.read_text(encoding="utf-8")) == {"runs": [{}]}


# ---------------------------------------------------------------------------
# The committed files and the dataset list.
# ---------------------------------------------------------------------------


def _uploads() -> list[datasets.SarifUpload]:
    uploads = [u for d in datasets.DATASETS for u in d.sarif]
    return uploads + [u for us in datasets.SEEDED_PROJECT_SARIF.values() for u in us]


def _data_files() -> list[Path]:
    return sorted(p for p in datasets.DATA_DIR.rglob("*") if p.is_file() and p.name != "README.md")


def test_every_data_file_passes_the_trims_check() -> None:
    files = _data_files()
    assert len(files) == 9
    for path in files:
        assert check_trimmed(path.read_text(encoding="utf-8")) == [], path.name


def test_every_data_file_is_used_and_every_used_file_exists() -> None:
    used = {d.sbom for d in datasets.DATASETS} | {u.path for u in _uploads()}
    assert all(path.is_file() for path in used)
    assert set(_data_files()) <= used


def test_the_data_stays_small() -> None:
    assert sum(p.stat().st_size for p in _data_files()) < DATA_BYTES_LIMIT


def test_each_sbom_is_about_its_dataset() -> None:
    for dataset in datasets.DATASETS:
        document = json.loads(dataset.sbom.read_text(encoding="utf-8"))
        subject = document["metadata"]["component"]
        assert subject["name"] == dataset.name
        assert document["bomFormat"] == "CycloneDX"
        assert document["components"], dataset.slug


def test_the_datasets_fit_the_seed() -> None:
    slugs = [d.slug for d in datasets.DATASETS]
    assert len(slugs) == len(set(slugs))
    assert not set(slugs) & plan.SEED_PROJECT_SLUGS
    assert {d.group_slug for d in datasets.DATASETS} <= plan.SEED_GROUP_SLUGS
    assert set(datasets.SEEDED_PROJECT_SARIF) <= plan.SEED_PROJECT_SLUGS
    assert plan.CAPTURED_PROJECT_SLUGS == plan.SEED_PROJECT_SLUGS | set(slugs)
    for dataset in datasets.DATASETS:
        assert len(dataset.commit_sha) == 40
        assert dataset.ref.startswith("refs/")


def test_every_upload_is_a_check_the_api_knows() -> None:
    assert {u.check_type for u in _uploads()} <= set(CHECK_TYPE_VALUES)
