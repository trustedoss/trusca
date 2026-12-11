# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the Helm installation guide names exists, in both languages."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[4]
CHART = REPO / "charts" / "trustedoss"
GUIDES = [
    REPO / "docs-site/docs/installation/helm.md",
    REPO / "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/installation/helm.md",
]


@pytest.fixture(params=GUIDES, ids=["en", "ko"])
def guide(request: pytest.FixtureRequest) -> str:
    text: str = request.param.read_text()
    return text


def _values() -> dict[str, Any]:
    values: dict[str, Any] = yaml.safe_load((CHART / "values.yaml").read_text())
    return values


def test_every_key_in_the_values_table_is_a_chart_value(guide: str) -> None:
    table = guide.split("{#upload-limits}")[0]
    keys = re.findall(r"^\| `([a-zA-Z]+(?:\.[a-zA-Z]+)+)` \|", table, re.MULTILINE)
    assert "trivyCache.persistence.size" in keys
    for key in keys:
        node = _values()
        for part in key.split("."):
            assert part in node, key
            node = node[part]


def test_the_upload_limit_table_shows_the_chart_defaults(guide: str) -> None:
    uploads = _values()["ingress"]["uploads"]
    rows = dict(re.findall(r"\| `(\w+)\.bodySize` \| `(\d+m)` \|", guide))
    assert rows == {k: v["bodySize"] for k, v in uploads.items() if isinstance(v, dict)}


def test_the_existing_secret_check_lists_every_key_the_chart_writes(guide: str) -> None:
    secret = (CHART / "templates/secret.yaml").read_text().split("stringData:")[1]
    written = set(re.findall(r"^  ([A-Z_]+):", secret, re.MULTILINE))
    assert len(written) == 6
    check = guide.split("get secret trustedoss-prod-secrets")[1].split("```")[0]
    assert set(re.findall(r"[A-Z]+_[A-Z_]+", check)) == written


def test_the_first_administrator_command_matches_the_script(guide: str) -> None:
    block = guide.split("id=helm-create-super-admin")[1].split("```")[1]
    script = (REPO / "apps/backend/scripts/create_super_admin.py").read_text()
    assert "python -m scripts.create_super_admin" in block
    for name in ("ADMIN_EMAIL", "ADMIN_PASSWORD"):
        assert f'{name}="' in block
        assert f'"{name}"' in script
