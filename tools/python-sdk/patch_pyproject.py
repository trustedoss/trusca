#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Patch the openapi-generator boilerplate out of the generated pyproject.toml.

Targeted line replacements rather than a TOML library round-trip: the
generator's output has a small, predictable set of placeholder lines (author,
description, repository URL, no license), and a round-trip through a TOML
writer would reformat the whole file for a no-content diff on every
regeneration, which is exactly what generate.sh's docstring says this
tooling avoids for the SDK's ~900 other files.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPLACEMENTS = [
    (
        'description = "BomLens Portal API"',
        'description = "Official Python client for the BomLens Portal REST API, '
        'generated from the published OpenAPI spec."',
    ),
    (
        'authors = [\n  {name = "OpenAPI Generator Community",email = "team@openapitools.org"},\n]',
        'authors = [\n  {name = "BomLens Portal contributors"},\n]',
    ),
    (
        'readme = "README.md"',
        'readme = "README.md"\nlicense = "Apache-2.0"',
    ),
    (
        'Repository = "https://github.com/GIT_USER_ID/GIT_REPO_ID"',
        'Repository = "https://github.com/bomlens/bomlens-portal"\n'
        'Documentation = "https://bomlens.github.io/bomlens-portal/docs/reference/api-overview"',
    ),
]

# Two top-level packages (the client and its deprecated trusca_client alias,
# see generate.sh) stop setuptools' automatic discovery, so name them.
PACKAGES_TABLE = (
    "[tool.setuptools.packages.find]\n"
    'include = ["bomlens_portal_client*", "trusca_client*"]\n'
)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: patch_pyproject.py <path/to/pyproject.toml>", file=sys.stderr)
        return 1
    path = Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    if "[tool.setuptools" in text:
        print(
            "patch_pyproject: the generator now writes its own [tool.setuptools] "
            "table; merge PACKAGES_TABLE into it instead of appending",
            file=sys.stderr,
        )
        return 1
    for old, new in REPLACEMENTS:
        if old not in text:
            print(
                f"patch_pyproject: expected text not found (generator output "
                f"shape changed?): {old!r}",
                file=sys.stderr,
            )
            return 1
        text = text.replace(old, new, 1)
    text = text.rstrip("\n") + "\n\n" + PACKAGES_TABLE
    path.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
