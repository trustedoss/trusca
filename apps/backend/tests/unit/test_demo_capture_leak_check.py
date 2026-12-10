# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""The static demo bundle's leak check catches what it is meant to catch.

Each rule is planted into an otherwise clean stored response, in every form
the bundle stores bodies in (JSON, text, base64 bytes, a zip, gzip, a PDF
stream), and must be reported. A clean bundle must pass with the file count
it read, so a check that read nothing cannot pass for one that found nothing.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import zipfile
import zlib
from pathlib import Path

import pytest

from scripts.demo_capture import leak_check
from scripts.demo_capture.leak_check import (
    SHAPE_SAMPLES,
    SHAPES,
    KnownValue,
    check_bundle,
    check_text,
    known_values,
    self_test,
)

SECRET = "planted-signing-key-0123456789"
KNOWN = [KnownValue("SECRET_KEY", SECRET)]
CLEAN = {"status": 200, "headers": {"content-type": "application/json"}, "body": {"id": "x"}}


def _rules(stored: dict[str, object]) -> set[str]:
    return {f.rule for f in check_text("f.json", json.dumps(stored), KNOWN)}


def _zip(text: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("inner/report.xml", text)
    return buffer.getvalue()


def _pdf(text: str) -> bytes:
    stream = zlib.compress(text.encode())
    return b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + stream + b"\nendstream\n"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_the_samples_cover_every_rule() -> None:
    assert set(SHAPE_SAMPLES) == set(SHAPES)
    for rule, sample in SHAPE_SAMPLES.items():
        assert SHAPES[rule].search(sample), rule


def test_a_clean_response_has_no_findings() -> None:
    assert _rules(CLEAN) == set()


PLACES = {
    "json body": lambda text: {"status": 200, "body": {"error": f"x {text} y"}},
    "json key": lambda text: {"status": 200, "body": {text: 1}},
    "text body": lambda text: {"status": 200, "body_text": f"line\n{text}\n"},
    "bytes": lambda text: {"status": 200, "body_base64": _b64(f"..{text}..".encode())},
    "zip member": lambda text: {"status": 200, "body_base64": _b64(_zip(text))},
    "gzip": lambda text: {"status": 200, "body_base64": _b64(gzip.compress(text.encode()))},
    "pdf stream": lambda text: {"status": 200, "body_base64": _b64(_pdf(text))},
}


@pytest.mark.parametrize("place", sorted(PLACES))
@pytest.mark.parametrize("rule", sorted(SHAPE_SAMPLES))
def test_each_shape_is_caught_in_each_place(rule: str, place: str) -> None:
    assert rule in _rules(PLACES[place](SHAPE_SAMPLES[rule]))


@pytest.mark.parametrize("place", sorted(PLACES))
def test_a_known_value_is_caught_in_each_place(place: str) -> None:
    assert "known value SECRET_KEY" in _rules(PLACES[place](SECRET))


def test_a_known_value_with_json_escapes_is_caught() -> None:
    known = [KnownValue("DB password", 'pa"ss\\word/9')]
    raw = json.dumps({"status": 500, "body": {"detail": 'auth failed for pa"ss\\word/9'}})
    assert '\\"' in raw  # the file text holds the escaped form only
    assert {f.rule for f in check_text("f", raw, known)} == {"known value DB password"}


def test_an_undecodable_base64_body_is_not_silently_clean() -> None:
    findings = check_text("f", json.dumps({"status": 200, "body_base64": "%%%"}), KNOWN)
    assert findings == []  # nothing to find, but the decode attempt is visible:
    texts = dict(leak_check._texts(json.dumps({"status": 200, "body_base64": "%%%"})))
    assert texts["body_base64"] == "(undecodable)"


@pytest.mark.parametrize("value", [None, "", "short"])
def test_a_known_value_too_short_to_search_is_refused(value: str | None) -> None:
    with pytest.raises(ValueError, match="cannot be searched"):
        known_values([("THING", value)])


def test_check_bundle_counts_the_files_it_read(tmp_path: Path) -> None:
    for role in ("explore", "dev"):
        (tmp_path / role).mkdir()
        for i in range(3):
            (tmp_path / role / f"{i}.json").write_text(json.dumps(CLEAN), encoding="utf-8")
    report = check_bundle(tmp_path, KNOWN)
    assert report.files == 6
    assert report.findings == ()

    planted = dict(CLEAN, body={"note": SECRET})
    (tmp_path / "dev" / "1.json").write_text(json.dumps(planted), encoding="utf-8")
    report = check_bundle(tmp_path, KNOWN)
    assert [str(f) for f in report.findings] == [
        "dev/1.json: known value SECRET_KEY (file)",
        "dev/1.json: known value SECRET_KEY (decoded JSON)",
    ]


def test_self_test_passes_for_the_real_check() -> None:
    assert self_test(json.dumps(CLEAN), KNOWN) == []


def test_self_test_reports_a_rule_that_stopped_matching(monkeypatch: pytest.MonkeyPatch) -> None:
    import re

    monkeypatch.setitem(SHAPES, "webhook secret", re.compile(r"never-matches-anything"))
    missed = self_test(json.dumps(CLEAN), KNOWN)
    assert missed == ["webhook secret in JSON", "webhook secret inside a zip"]


def test_self_test_reports_a_check_that_stopped_opening_archives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(leak_check, "_expand", lambda data, depth=0: iter([("bytes", b"")]))
    missed = self_test(json.dumps(CLEAN), KNOWN)
    assert "known value SECRET_KEY inside a zip" in missed
    assert "known value SECRET_KEY in JSON" not in missed


def test_self_test_refuses_a_sample_that_is_not_clean() -> None:
    dirty = json.dumps(dict(CLEAN, body={"x": SECRET}))
    assert self_test(dirty, KNOWN) == [
        "the clean sample already has findings; plant test is meaningless"
    ]
