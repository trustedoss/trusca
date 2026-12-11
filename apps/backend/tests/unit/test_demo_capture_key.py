# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The capture's request key against the vectors the web app is tested with.

apps/frontend/src/lib/demoStatic/key-vectors.json is shared: the static
adapter (key.ts) and this capture side must both turn each request into the
same key and file name, or a captured response is never found.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.demo_capture.key import canonical_request_key, request_key_hash

VECTORS = (
    Path(__file__).resolve().parents[4]
    / "apps"
    / "frontend"
    / "src"
    / "lib"
    / "demoStatic"
    / "key-vectors.json"
)


def _vectors() -> list[dict[str, str]]:
    if not VECTORS.is_file():
        pytest.skip("apps/frontend is not in this checkout")
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    assert len(vectors) >= 15, "the shared vector file lost its cases"
    return list(vectors)


@pytest.mark.parametrize("vector", _vectors(), ids=lambda v: v["note"])
def test_shared_vector(vector: dict[str, str]) -> None:
    key = canonical_request_key(vector["method"], vector["request"])
    assert key == vector["key"]
    assert request_key_hash(key) == vector["sha256"]


@pytest.mark.parametrize(
    ("request_path", "key"),
    [
        # Not UTF-8 once decoded: decodeURIComponent throws, so kept as written.
        ("/v1/items?q=%FF", "GET /v1/items?q=%25FF"),
        # A lone % and a double % are malformed escapes too.
        ("/v1/items?q=100%", "GET /v1/items?q=100%25"),
        ("/v1/items?q=%%41", "GET /v1/items?q=%25%2541"),
        ("", "GET /"),
        ("/v1/a%2Fb/c", "GET /v1/a%2Fb/c"),
        ("/v1/items?status=pending,under_review", "GET /v1/items?status=pending%2Cunder_review"),
    ],
)
def test_edge_cases(request_path: str, key: str) -> None:
    assert canonical_request_key("get", request_path) == key
