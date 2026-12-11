# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Load the real tool outputs and normalize them, optionally after a change."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from integrations.sarif import NormalizedDocument, NormalizerLimits, normalize_sarif

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "sarif"

SEMGREP = "semgrep-1.187.0_p-python_base.sarif"
SEMGREP_SHIFT = "semgrep-1.187.0_p-python_line-shift.sarif"
SEMGREP_PARSE_ERROR = "semgrep-1.187.0_p-python_parse-error.sarif"
CHECKOV = "checkov-3.4.11_terraform_base.sarif"
CHECKOV_SHIFT = "checkov-3.4.11_terraform_line-shift.sarif"
GITLEAKS_PR = "gitleaks-8.30.1_git_pr-branch.sarif"
GITLEAKS_SQUASH = "gitleaks-8.30.1_git_main-after-squash.sarif"
GITLEAKS_SHIFT = "gitleaks-8.30.1_git_main-line-shift.sarif"
GITLEAKS_SWAP = "gitleaks-8.30.1_git_main-value-swap.sarif"
GITLEAKS_PR_MOVE = "gitleaks-8.30.1_git_pr-branch-line-move.sarif"
GITLEAKS_SQUASH_MOVE = "gitleaks-8.30.1_git_main-squash-line-move.sarif"
GITLEAKS_DIR = "gitleaks-8.30.1_dir_main-line-shift.sarif"
GRYPE_CVE = "grype-0.121.0_dir_samples_by-cve.sarif"
GRYPE_GHSA = "grype-0.121.0_dir_samples_nofilter.sarif"
GRYPE_IMAGE = "grype-0.121.0_image_nofilter.trimmed.sarif"
TRIVY_FS = "trivy-0.76.1_fs_samples_nofilter.sarif"
TRIVY_IMAGE = "trivy-0.76.1_image_default-scanners_direct.trimmed.sarif"
ZAP = "zap-2.17.0_af-sarif-json_baseline.sarif.json"

#: Every fixture and the gate its CI job would upload it to.
ALL_FIXTURES: dict[str, str] = {
    SEMGREP: "sast",
    SEMGREP_SHIFT: "sast",
    SEMGREP_PARSE_ERROR: "sast",
    "semgrep-1.187.0_p-secrets_base.sarif": "sast",
    CHECKOV: "iac",
    CHECKOV_SHIFT: "iac",
    "checkov-3.4.11_secrets_config_empty.sarif": "secret_detection",
    "gitleaks-8.30.1_git_empty.sarif": "secret_detection",
    GITLEAKS_PR: "secret_detection",
    GITLEAKS_SQUASH: "secret_detection",
    GITLEAKS_SHIFT: "secret_detection",
    GITLEAKS_SWAP: "secret_detection",
    GITLEAKS_PR_MOVE: "secret_detection",
    GITLEAKS_SQUASH_MOVE: "secret_detection",
    GITLEAKS_DIR: "secret_detection",
    "grype-0.121.0_dir_empty.sarif": "sca",
    GRYPE_CVE: "sca",
    GRYPE_GHSA: "sca",
    GRYPE_IMAGE: "container",
    "trivy-0.76.1_fs_empty.sarif": "sca",
    TRIVY_FS: "sca",
    TRIVY_IMAGE: "container",
    ZAP: "dast",
    "zap-2.17.0_af-sarif-json_empty.sarif.json": "dast",
}


def load(name: str) -> dict[str, Any]:
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def encode(document: object) -> bytes:
    return json.dumps(document).encode("utf-8")


def normalize(
    name: str,
    *,
    gate: str | None = None,
    change: Callable[[dict[str, Any]], None] | None = None,
    limits: NormalizerLimits | None = None,
) -> NormalizedDocument:
    document = load(name)
    if change is not None:
        before = json.dumps(document, sort_keys=True)
        change(document)
        # A variant that changes nothing would let its test pass for free.
        assert json.dumps(document, sort_keys=True) != before, "the change did not apply"
    return normalize_sarif(encode(document), check_type=gate or ALL_FIXTURES[name], limits=limits)


def fingerprints(document: NormalizedDocument) -> set[str]:
    return {row.fingerprint for row in document.results}
