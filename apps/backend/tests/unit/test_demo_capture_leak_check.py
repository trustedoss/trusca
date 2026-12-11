# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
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
    assert set(SHAPE_SAMPLES) == set(SHAPES) | {leak_check.FOREIGN_EMAIL}
    for rule, sample in SHAPE_SAMPLES.items():
        assert rule in _rules({"status": 200, "body_text": sample}), rule


def test_a_clean_response_has_no_findings() -> None:
    assert _rules(CLEAN) == set()


PLACES = {
    "json body": lambda text: {"status": 200, "body": {"error": f"x {text} y"}},
    "json key": lambda text: {"status": 200, "body": {text: 1}},
    "text body": lambda text: {"status": 200, "body_text": f"line\n{text}\n"},
    "bytes": lambda text: {"status": 200, "body_base64": _b64(f"..{text}..".encode())},
    "zip member": lambda text: {"status": 200, "body_base64": _b64(_zip(text))},
    "gzip": lambda text: {"status": 200, "body_base64": _b64(gzip.compress(text.encode()))},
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


@pytest.mark.parametrize(
    ("stored", "rule"),
    [
        ({"status": 200, "body_base64": "%%%"}, leak_check.UNDECODABLE),
        (
            {"status": 200, "body_base64": _b64(b"PK\x03\x04 not a zip")},
            leak_check.UNREADABLE_ARCHIVE,
        ),
        ({"status": 200, "body_base64": _b64(b"\x1f\x8b not gzip")}, leak_check.UNREADABLE_ARCHIVE),
        ({"status": 200, "body_base64": _b64(_pdf("anything"))}, leak_check.PDF),
    ],
)
def test_content_the_check_cannot_read_is_a_finding(stored: dict[str, object], rule: str) -> None:
    assert rule in _rules(stored)


def test_a_file_that_is_not_json_is_a_finding() -> None:
    assert [f.rule for f in check_text("f", "{not json", KNOWN)] == [leak_check.UNDECODABLE]


def test_a_real_report_pdf_is_refused_even_though_its_text_is_unreadable() -> None:
    """The report generator writes glyph ids, so the planted value is not in
    the bytes in any form; the PDF itself has to be the finding."""
    from services.report_service import render_report_pdf

    pdf = render_report_pdf(f"<html><body><p>owner {SECRET}</p></body></html>")
    assert pdf.startswith(b"%PDF")
    assert SECRET.encode() not in pdf  # why a string search cannot be trusted here
    rules = _rules({"status": 200, "body_base64": _b64(pdf)})
    assert leak_check.PDF in rules
    assert "known value SECRET_KEY" not in rules


@pytest.mark.parametrize(
    ("form", "text"),
    [
        ("URL-encoded", "a=planted-signing-key-0123456789%21x"),
        ("upper case", SECRET.upper()),
        ("base64 offset 0", base64.b64encode(SECRET.encode()).decode()),
        ("base64 offset 1", base64.b64encode(b"x" + SECRET.encode()).decode()),
        ("base64 offset 2", base64.b64encode(b"xy" + SECRET.encode()).decode()),
        ("URL-safe base64", base64.urlsafe_b64encode(b"?>" + SECRET.encode()).decode()),
    ],
)
def test_a_known_value_is_caught_in_another_form(form: str, text: str) -> None:
    known = [KnownValue("SECRET_KEY", SECRET + "!")] if form == "URL-encoded" else KNOWN
    found = check_text("f", json.dumps({"status": 200, "body": {"v": text}}), known)
    assert "known value SECRET_KEY" in {f.rule for f in found}, form


@pytest.mark.parametrize(
    ("text", "caught"),
    [
        ("explore@demo.trustedoss.dev", False),
        ("DEV@Demo.TrustedOSS.dev", False),
        ("someone@example.org", True),
        ("pkg:npm/lodash@1.0.0", False),
        ("pkg:maven/org.springframework/spring-core@5.3.1", False),
        ("a@demo.trustedoss.dev.evil.io", True),
        ("git@github.com:org/repo.git", True),
        ("https://user:pw@host/x", True),
        ("https://host/x?a=b@c", False),
    ],
)
def test_emails_and_url_credentials(text: str, caught: bool) -> None:
    rules = _rules({"status": 200, "body_text": text})
    hit = bool(rules & {leak_check.FOREIGN_EMAIL, "credentials in a URL"})
    assert hit is caught, (text, rules)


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
        "dev/1.json: known value SECRET_KEY (file, as written)",
        "dev/1.json: known value SECRET_KEY (decoded JSON, as written)",
    ]
    # The report names rules and files, never the value it found.
    assert not any(SECRET in str(f) for f in report.findings)


def test_self_test_passes_for_the_real_check() -> None:
    assert self_test(json.dumps(CLEAN), KNOWN) == []


def test_self_test_reports_a_rule_that_stopped_matching(monkeypatch: pytest.MonkeyPatch) -> None:
    import re

    monkeypatch.setitem(SHAPES, "webhook secret", re.compile(r"never-matches-anything"))
    missed = self_test(json.dumps(CLEAN), KNOWN)
    assert missed == [
        "webhook secret in JSON",
        "webhook secret in body_text",
        "webhook secret inside a zip",
        "webhook secret inside gzip",
    ]


def test_self_test_reports_a_check_that_stopped_opening_archives(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(leak_check, "_expand", lambda data, depth=0: iter([("bytes", b"")]))
    missed = self_test(json.dumps(CLEAN), KNOWN)
    assert "known value SECRET_KEY inside a zip" in missed
    assert "known value SECRET_KEY inside gzip" in missed
    assert "known value SECRET_KEY in JSON" not in missed
    assert "known value SECRET_KEY in body_text" not in missed


def test_self_test_refuses_a_sample_that_is_not_clean() -> None:
    dirty = json.dumps(dict(CLEAN, body={"x": SECRET}))
    assert self_test(dirty, KNOWN) == [
        "the clean sample already has findings; plant test is meaningless"
    ]


# ---------------------------------------------------------------------------
# The two rules that scan runs of characters stay linear.
# ---------------------------------------------------------------------------

# The rules' first, plain forms. They match the same text, but try every
# character of a run as a start: on a captured base64 body (a CycloneDX XML
# download of 300 KB) the URL rule alone took about a minute.
PLAIN_CREDENTIALS = r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:\"'<>]+:[^\s/@\"'<>]+@"
PLAIN_EMAIL = r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![A-Za-z0-9-])"


def test_the_run_rules_match_what_their_plain_forms_match() -> None:
    import random
    import re

    plain_credentials = re.compile(PLAIN_CREDENTIALS)
    plain_email = re.compile(PLAIN_EMAIL)
    rng = random.Random(20261211)
    alphabet = "ab9+.-:/@ xZ._%\"'<>\n1"
    for _ in range(20000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 30)))
        assert bool(SHAPES["credentials in a URL"].search(text)) == bool(
            plain_credentials.search(text)
        ), text
        assert [m.group(1) for m in leak_check.EMAIL.finditer(text)] == [
            m.group(1) for m in plain_email.finditer(text)
        ], text


@pytest.mark.parametrize(
    "text",
    [
        "9http://user:pw@host",
        "x+y.z-1a://u:p@h",
        "a@b.co and c@d.ef",
        "...x@example.org",
    ],
)
def test_a_run_that_starts_with_a_non_letter_still_matches(text: str) -> None:
    assert SHAPES["credentials in a URL"].search(text) or leak_check.has_foreign_email(text)


def test_a_long_base64_run_is_checked_quickly() -> None:
    import time

    # Indented XML encodes to long runs with no `/` or `=` to break them
    # (`ICAgICAg...`), which is what made the plain forms slow. With them,
    # this body takes over ten seconds per rule.
    body = base64.b64encode(b" " * 112_000).decode()
    started = time.monotonic()
    assert _rules({"status": 200, "body_text": body}) == set()
    assert time.monotonic() - started < 2


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("cloned into /Us" + "ers/someone/src/app", True),
        ("see file:///ho" + "me/builder/x", True),
        ("project at C:" + "\\Users\\someone\\app", True),
        ('{"p": "C:' + '\\\\Users\\\\someone\\\\app"}', True),
        ("project at C:" + "/Users/someone/app", True),
        ("https://example.org/home/someone/page", False),
        ("/var/lib/trustedoss/security-checks/x", False),
        ("/ho" + "me/runner/work/app", False),
    ],
)
def test_a_home_folder_is_found_anywhere_in_a_string(text: str, found: bool) -> None:
    assert ("local home path" in _rules(dict(CLEAN, body_text=text))) is found
