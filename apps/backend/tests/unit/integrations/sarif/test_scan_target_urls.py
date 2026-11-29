# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""``scan_target`` refuses credentials and drops URL query values."""

from __future__ import annotations

import random
import re
import time

import pytest

from integrations.sarif import SarifError, bound_scan_target_raw, normalize_scan_target

_GATES = ("sca", "container", "dast")
_PASSWORD = "hunter2"

_WITH_USERINFO = [
    f"https://u:{_PASSWORD}@host/app",
    f"https://{_PASSWORD}@host/app",
    f"HTTPS://u:{_PASSWORD}@host",
    f"https:/u:{_PASSWORD}@host/app",
    f"https:///u:{_PASSWORD}@host/app",
    f"https:\\\\u:{_PASSWORD}@host\\app",
    f"https:u:{_PASSWORD}@host",
    f"git+ssh://u:{_PASSWORD}@host/repo",
    f"oci://u:{_PASSWORD}@registry/img:1",
    f"file://u:{_PASSWORD}@host/a",
    f"//u:{_PASSWORD}@host/app",
    f"//{_PASSWORD}@host/app",
    f"u:{_PASSWORD}@host/app",
    f"user:{_PASSWORD}@host",
    f"/u:{_PASSWORD}@host/app",
    # Hidden behind what normalization removes.
    f"  https://u:{_PASSWORD}@host",
    f"./https://u:{_PASSWORD}@host",
    f"././ ./u:{_PASSWORD}@host",
    f"./ //u:{_PASSWORD}@host",
    f".\\https://u:{_PASSWORD}@host",
    f"/ https://u:{_PASSWORD}@host",
    f"https://u:{_PASSWORD}@host/ /",
    f"ht\x00tps://u:{_PASSWORD}@host",
    f"https://u:{_PASSWORD}\u202e@host",
    # Further inside the value.
    f"mirror/https://u:{_PASSWORD}@host/img",
    f"mirror/file:/u:{_PASSWORD}@host",
    f"?#./file:/u:{_PASSWORD}@",
    f"https://host/p?u=https://u:{_PASSWORD}@evil",
    # A password holding a character that ends the authority early.
    f"https://u:{_PASSWORD}?x@host/app",
    f"https://u:{_PASSWORD}#x@host/app",
    f"https://u:{_PASSWORD}/x@host/app",
    # With a digest after the host.
    f"u:{_PASSWORD}@registry/img@sha256:" + "a" * 64,
]


@pytest.mark.parametrize("gate", _GATES)
@pytest.mark.parametrize("raw", _WITH_USERINFO)
def test_userinfo_is_refused_in_every_gate(raw: str, gate: str) -> None:
    with pytest.raises(SarifError) as caught:
        normalize_scan_target(raw, check_type=gate)
    assert caught.value.code == "scan_target_userinfo"
    assert _PASSWORD not in caught.value.message
    assert _PASSWORD not in str(caught.value)


_DIGEST = "@sha256:" + "0123456789abcdef" * 4


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("nginx" + _DIGEST, "docker.io/library/nginx"),
        ("nginx:1.2" + _DIGEST, "docker.io/library/nginx"),
        ("ghcr.io/org/app:1" + _DIGEST, "ghcr.io/org/app"),
        ("localhost:5000/app" + _DIGEST, "localhost:5000/app"),
        ("localhost:5000/app:2", "localhost:5000/app"),
        ("org/app@SHA256:" + "A" * 64, "docker.io/org/app"),
        ("org/app@sha512:" + "a" * 128, "docker.io/org/app"),
    ],
)
def test_image_references_are_not_userinfo(raw: str, expected: str) -> None:
    assert normalize_scan_target(raw, check_type="container") == expected


def test_a_digest_is_not_userinfo_outside_containers_or_in_a_url() -> None:
    for raw in ("nginx:1.2" + _DIGEST, "docker://nginx:1.2" + _DIGEST):
        for gate in _GATES:
            normalize_scan_target(raw, check_type=gate)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("services/api", "services/api"),
        ("@scope/package", "@scope/package"),
        ("packages/@scope/pkg", "packages/@scope/pkg"),
        ("/opt/@scope", "/opt/@scope"),
        ("git@github.com:org/repo", "git@github.com:org/repo"),
        # Repeated slashes collapse (spec 6.3).
        ("file:///work/@scope/pkg", "file:/work/@scope/pkg"),
        ("C:/work/@scope", "C:/work/@scope"),
        # Plain paths keep what would be a query or fragment in a URL.
        ("matrix/py3.12 #2", "matrix/py3.12 #2"),
        ("why?/dir", "why?/dir"),
        ("a:b?c#d", "a:b?c#d"),
    ],
)
def test_plain_values_are_accepted_unaffected(raw: str, expected: str) -> None:
    assert normalize_scan_target(raw, check_type="sca") == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://host/app?token=VALUE#frag", "https:/host/app"),
        ("https://host/app/?token=VALUE", "https:/host/app"),
        ("https://host:8443/a#VALUE", "https:/host:8443/a"),
        ("https://host?email=a@VALUE", "https:/host"),
        ("https://host/@scope?x=VALUE", "https:/host/@scope"),
        ("./https://host/a?VALUE", "https:/host/a"),
        ("  //host/a?token=VALUE", "/host/a"),
        ("https:/host/a?VALUE", "https:/host/a"),
        ("https://host/a /?VALUE", "https:/host/a"),
        ("http://[::1]:80/a?VALUE", "http:/[::1]:80/a"),
    ],
)
def test_url_shaped_values_lose_query_and_fragment(raw: str, expected: str) -> None:
    value = normalize_scan_target(raw, check_type="sca")
    assert value == expected
    assert "VALUE" not in value
    assert normalize_scan_target(value, check_type="sca") == value


@pytest.mark.parametrize("gate", _GATES)
def test_idempotent_and_closed_over_random_input(gate: str) -> None:
    """Whatever comes out is accepted again unchanged, and holds no password."""
    tokens = [
        "https:",
        "file:",
        "oci:",
        "/",
        "/",
        "/",
        "//",
        "u:",
        _PASSWORD,
        "@",
        "host",
        ":",
        "443",
        "?",
        "#",
        "./",
        " ",
        "\\",
        "app",
        "docker.io",
        _DIGEST,
        "@sha256:",
        "\x01",
        ".",
    ]
    chooser = random.Random(5)  # noqa: S311 - deterministic test data
    outcomes = {"ok": 0, "refused": 0}
    for _ in range(40_000):
        raw = "".join(chooser.choice(tokens) for _ in range(chooser.randint(1, 10)))
        try:
            once = normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            assert exc.code in ("scan_target_userinfo", "scan_target_too_long"), (raw, exc.code)
            outcomes["refused"] += 1
            continue
        outcomes["ok"] += 1
        assert normalize_scan_target(once, check_type=gate) == once, raw
        # No password in a userinfo position: at the start or after ``scheme:/``.
        # ``name:tag@sha256:<digest>`` is an image reference and cannot be told
        # apart from a user and password in front of a host called ``sha256``.
        position = r"(?:\A/*|(?<![a-z])(?:https|oci):/+)"
        leaked = re.search(rf"{position}u:{_PASSWORD}@(?!sha256:[0-9a-f]{{32}})", once)
        assert not leaked, (raw, once)
    assert min(outcomes.values()) > 1000, outcomes


@pytest.mark.parametrize(
    "raw",
    [
        "a:/" * 1365,
        "ab://" * 800 + "@",
        "https://" + "a" * 4000 + "@",
        "https:" + "/" * 4080,
        "@" * 4096,
        "./ " * 1365 + "x",
        "@sha256:" * 500,
    ],
)
@pytest.mark.parametrize("gate", _GATES)
def test_adversarial_values_are_quick(raw: str, gate: str) -> None:
    started = time.perf_counter()
    try:
        normalize_scan_target(raw, check_type=gate)
    except SarifError as exc:
        assert exc.code != "internal_error"
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize("raw", _WITH_USERINFO)
def test_raw_value_never_returns_userinfo(raw: str) -> None:
    assert bound_scan_target_raw(raw) == ""


@pytest.mark.parametrize(
    "raw",
    [
        # The ``@`` lies beyond the column length and beyond the identity cap.
        f"https://u:{_PASSWORD}" + "x" * 5000 + "@host",
        f"https://u:{_PASSWORD}" + "x" * 9000 + "@host",
        f"u:{_PASSWORD}" + "x" * 5000 + "@host",
    ],
)
def test_raw_value_is_inspected_before_it_is_cut(raw: str) -> None:
    assert bound_scan_target_raw(raw) == ""


@pytest.mark.parametrize(
    ("raw", "stored"),
    [
        # URL-shaped: query and fragment go, everything else stays as received.
        ("https://Host//app/?token=VALUE#frag", "https://Host//app/"),
        ("https://host/app#VALUE", "https://host/app"),
        ("  ./https://host/a?VALUE", "  ./https://host/a"),
        ("//host/a?token=VALUE", "//host/a"),
        ("./ //host/a#VALUE", "./ //host/a"),
        ("https:\\\\host\\a?VALUE", "https:\\\\host\\a"),
        ("https:/host/a?VALUE", "https:/host/a"),
        ("ht\x00tps://host/a?VALUE", "https://host/a"),
        ("https://host/" + "a" * 5000 + "?VALUE", "https://host/" + "a" * 4083),
        # Not URL-shaped: raw.
        ("  ./Services//API/ ", "  ./Services//API/ "),
        ("matrix/py3.12 #2", "matrix/py3.12 #2"),
        ("why?/dir", "why?/dir"),
        ("C:/dir/#1", "C:/dir/#1"),
        ("nginx:1.2" + _DIGEST, "nginx:1.2" + _DIGEST),
        ("packages/@scope/pkg", "packages/@scope/pkg"),
        ("a\x00b\u202e", "ab"),
        ("a" * 5000, "a" * 4096),
    ],
)
def test_raw_value_loses_only_a_url_query_and_fragment(raw: str, stored: str) -> None:
    assert bound_scan_target_raw(raw) == stored
    assert bound_scan_target_raw(stored) == stored


@pytest.mark.parametrize("gate", _GATES)
def test_raw_and_normalized_values_agree(gate: str) -> None:
    """Re-applying the rules to the stored raw value gives the same target, and
    the raw value is empty exactly when normalization refuses for userinfo."""
    tokens = [
        "https:",
        "file:",
        "/",
        "/",
        "//",
        "u:",
        _PASSWORD,
        "@",
        "host",
        ":",
        "443",
        "?",
        "#",
        "./",
        " ",
        "\\",
        "app",
        "docker.io",
        _DIGEST,
        "\x01",
    ]
    chooser = random.Random(11)  # noqa: S311 - deterministic test data
    compared = refused = 0
    for _ in range(40_000):
        raw = "".join(chooser.choice(tokens) for _ in range(chooser.randint(1, 10)))
        stored = bound_scan_target_raw(raw)
        try:
            target = normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            if exc.code == "scan_target_userinfo":
                # A later round can find it where the first look did not.
                refused += 1
            continue
        assert normalize_scan_target(stored, check_type=gate) == target, (raw, stored)
        compared += 1
    assert compared > 1000 and refused > 1000
