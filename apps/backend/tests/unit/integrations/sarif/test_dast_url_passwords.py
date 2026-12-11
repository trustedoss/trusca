# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Passwords in a URL written inside a DAST URL (contract 6.6)."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from integrations.sarif import normalize_dast_url

PASSWORD = "PWsecret9"
HOST = "https://scan.example"


@pytest.mark.parametrize(
    "nested",
    [
        f"https://user:{PASSWORD}@in.example/x",
        f"https:/user:{PASSWORD}@in.example/x",
        f"HTTP:/user:{PASSWORD}@in.example",
        f"ftp:/{PASSWORD}@in.example/x",
        f"https%3A%2F%2Fuser%3A{PASSWORD}%40in.example%2Fx",
        f"https%3a%2f%2fuser%3a{PASSWORD}%40in.example",
        f"https%3A%2Fuser%3A{PASSWORD}%40in.example",
        f"https:%2F%2Fuser:{PASSWORD}@in.example",
        f"https://user:{PASSWORD}%40in.example/x",
        f"wss%3A%2F%2Fuser%3Aa%40{PASSWORD}%40in.example",
        f"https:/user:a%2F{PASSWORD}@in.example/x",
        f"https:/user:a%3F{PASSWORD}@in.example",
        f"https:/user:a%23{PASSWORD}@in.example",
        f"%2F%2Fuser%3A{PASSWORD}%40in.example",
        f"%2f%2fuser:{PASSWORD}@in.example",
        # The encoded ``//`` is found whatever stands before it.
        f"%68ttps%3A%2F%2Fuser%3A{PASSWORD}%40in.example",
        f"ssh%3A%2F%2Fuser%3A{PASSWORD}%40in.example",
    ],
)
@pytest.mark.parametrize("place", ["{}/go/{}", "{}/go?{}"])
def test_a_nested_password_is_removed(nested: str, place: str) -> None:
    stored = normalize_dast_url(place.format(HOST, nested))
    assert PASSWORD not in stored
    assert "in.example" in stored


@pytest.mark.parametrize(
    "path",
    [
        "/npm/@scope/pkg",
        "/mail/a%40b.example",
        "/u/http-docs%40x",
        "/https:/in.example/a@b",
        "/r/%2F%2Fcdn.example%40x",
    ],
)
def test_an_at_sign_that_is_no_userinfo_stays(path: str) -> None:
    assert normalize_dast_url(HOST + path) == HOST + path


@pytest.mark.parametrize(
    "unhandled",
    [
        # Encoded twice.
        f"https%253A%252F%252Fuser%253A{PASSWORD}%2540in.example",
        # No scheme and no user name.
        f"%2F%2F{PASSWORD}%40in.example",
        # A scheme letter or another scheme, with one encoded slash.
        f"%68ttps%3A%2Fuser%3A{PASSWORD}%40in.example",
        f"ssh%3A%2Fuser%3A{PASSWORD}%40in.example",
        # Not a web scheme, with one slash.
        f"ssh:/user:{PASSWORD}@in.example",
    ],
)
def test_forms_that_are_not_handled(unhandled: str) -> None:
    """The list of what is known to pass through. Handling one means moving it
    to the test above."""
    assert PASSWORD in normalize_dast_url(f"{HOST}/go/{unhandled}")


@pytest.mark.parametrize("unit", ["http:/a", "https%3A%2Fa", "%40", "http%3A%2F%2F", "@"])
def test_matching_stays_linear(unit: str) -> None:
    started = time.perf_counter()
    normalize_dast_url(f"{HOST}/{unit * 20_000}")
    assert time.perf_counter() - started < 2.0


def test_a_password_in_a_url_nested_behind_another_scheme_is_removed() -> None:
    stored = normalize_dast_url(f"{HOST}/go/https:/x=http:/user:{PASSWORD}@in.example")
    assert PASSWORD not in stored


def test_a_very_long_uri_does_not_multiply_in_memory() -> None:
    url = f"{HOST}/go/http:/" + "a" * 4_000_000 + "@in.example"
    tracemalloc.start()
    try:
        normalize_dast_url(url)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 20 * len(url), peak
