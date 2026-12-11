# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The real scan data the capture adds to the demo seed.

The seed (``seed_demo --demo-only``) has made-up components and CVE ids. The
capture job adds real ones before it switches the backend to read-only
(``python -m scripts.demo_capture.enrich``): for each dataset a project is
created, its SBOM is uploaded through the SBOM ingest API and matched by
Trivy, and its SARIF documents are uploaded through the security check API.
Uploads into seeded projects give their security check tabs runs as well.

Every file is in this repository, so a capture does not depend on a remote
repository staying as it was; only the vulnerability matches change with
the Trivy database. Where each file came from, its license and what was
removed from it are in data/README.md.

This module is plain data so ``plan`` can read the slugs without importing
the HTTP side.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"
REPO_ROOT = Path(__file__).resolve().parents[4]
SARIF_FIXTURES = REPO_ROOT / "apps/backend/tests/fixtures/sarif"


@dataclass(frozen=True)
class SarifUpload:
    """One SARIF document uploaded as a run of *check_type*."""

    check_type: str
    path: Path


@dataclass(frozen=True)
class Dataset:
    """A public repository shown as a demo project.

    ``sbom`` is the CycloneDX document uploaded as the project's scan,
    ``release`` and ``ref`` the label and git ref it is uploaded with, and
    ``commit_sha`` the commit both the SBOM and the SARIF documents were
    generated from.
    """

    slug: str
    name: str
    group_slug: str
    description: str
    git_url: str
    declared_license: str
    release: str
    ref: str
    commit_sha: str
    sbom: Path
    sarif: tuple[SarifUpload, ...]


DATASETS: tuple[Dataset, ...] = (
    Dataset(
        slug="pygoat",
        name="pygoat",
        group_slug="backend",
        description="OWASP PyGoat, a deliberately vulnerable Django application.",
        git_url="https://github.com/adeyosemanputra/pygoat.git",
        declared_license="MIT",
        release="2aa4cc14",
        ref="refs/heads/master",
        commit_sha="2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
        sbom=DATA_DIR / "sbom/pygoat.cdx.json",
        sarif=(
            SarifUpload("secret_detection", DATA_DIR / "sarif/pygoat-secret.sarif"),
            SarifUpload("iac", DATA_DIR / "sarif/pygoat-misconfig.sarif"),
        ),
    ),
    Dataset(
        slug="nodegoat",
        name="nodegoat",
        group_slug="frontend",
        description="OWASP NodeGoat, a deliberately vulnerable Node.js application.",
        git_url="https://github.com/OWASP/NodeGoat.git",
        declared_license="Apache-2.0",
        release="1.3.0",
        ref="refs/heads/master",
        commit_sha="c5cb68a7084e4ae7dcc60e6a98768720a81841e8",
        sbom=DATA_DIR / "sbom/nodegoat.cdx.json",
        sarif=(
            SarifUpload("secret_detection", DATA_DIR / "sarif/nodegoat-secret.sarif"),
            SarifUpload("iac", DATA_DIR / "sarif/nodegoat-misconfig.sarif"),
        ),
    ),
    Dataset(
        slug="hugo",
        name="hugo",
        group_slug="security",
        description="Hugo static site generator at its v0.80.0 tag (2020).",
        git_url="https://github.com/gohugoio/hugo.git",
        declared_license="Apache-2.0",
        release="v0.80.0",
        ref="refs/tags/v0.80.0",
        commit_sha="792ef0f41a8217c90872b115ed8a41c213490284",
        sbom=DATA_DIR / "sbom/hugo.cdx.json",
        sarif=(
            SarifUpload("secret_detection", DATA_DIR / "sarif/hugo-secret.sarif"),
            SarifUpload("iac", DATA_DIR / "sarif/hugo-misconfig.sarif"),
        ),
    ),
)

# Real tool output on a throwaway sample repository and image (the SARIF
# fixtures' README), uploaded into a seeded project: the seed's projects are
# made up, and these are the checks no public repository above was run with.
SEEDED_PROJECT_SARIF: dict[str, tuple[SarifUpload, ...]] = {
    "portal-api": (
        SarifUpload("sast", SARIF_FIXTURES / "semgrep-1.187.0_p-python_base.sarif"),
        SarifUpload("secret_detection", SARIF_FIXTURES / "semgrep-1.187.0_p-secrets_base.sarif"),
        SarifUpload(
            "container",
            SARIF_FIXTURES / "trivy-0.76.1_image_default-scanners_direct.trimmed.sarif",
        ),
        SarifUpload("dast", SARIF_FIXTURES / "zap-2.17.0_af-sarif-json_baseline.sarif.json"),
    ),
}

DATA_PROJECT_SLUGS = frozenset(d.slug for d in DATASETS)
