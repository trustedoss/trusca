# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A web URL written with one slash is a URL with a host, in stored values too.

The stored columns and the cleaned copy follow one rule. DAST follows its own
(contract 6.6), unchanged.
"""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path
from typing import Any

import pytest

import core.pii_mask
import integrations.sarif
from integrations.sarif import normalize_dast_url, normalize_sarif
from integrations.sarif.uris import scrub_uri

PASSWORD = "PWsecret9"
TOKEN = "TOKENsecret9"
BOM = "\ufeff"
ZWSP = "\u200b"

#: ``(received, stored location_uri)``
WEB = [
    (f"https:/host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"http:/host.example/x#access_token={TOKEN}", "http:/host.example/x"),
    (f"HTTPS:/host.example/x?token={TOKEN}", "HTTPS:/host.example/x"),
    (f"ws:/host.example/x?token={TOKEN}", "ws:/host.example/x"),
    (f"wss:/host.example/x?token={TOKEN}", "wss:/host.example/x"),
    (f"ftp:/host.example/x?token={TOKEN}", "ftp:/host.example/x"),
    (f"./https:/host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"/https:/host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"file:https:/host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"  https:/host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"https:\\host.example\\x?token={TOKEN}", "https:/host.example/x"),
    (f"https:\\\\host.example\\x?token={TOKEN}", "https://host.example/x"),
    (f"https:/user:{PASSWORD}@host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"https:/\t/user:{PASSWORD}@host.example/x?token={TOKEN}", "https://host.example/x"),
    (f"{BOM}https:/user:{PASSWORD}@host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"{ZWSP}https:/host.example/x?token={TOKEN}", "https:/host.example/x"),
    (f"https:/{ZWSP}/user:{PASSWORD}@host.example/x", "https://host.example/x"),
    (f"./\u200d./{BOM}https:/user:{PASSWORD}@host.example/x", "https:/host.example/x"),
    (f"{BOM}https://host.example/x?token={TOKEN}", "https://host.example/x"),
]

#: Left exactly as before: not a web URL, so ``?`` and ``#`` may be file names.
NOT_WEB = [
    "src/what?.py",
    "src/a#1.py",
    "file:/home/r/a?b.py",
    "name:/a?b",
    "ssh:/host/a?b",
    "https-docs/a?b.md",
    "https/a?b.md",
    "C:/work/a#b.py",
    # An invisible character that is not in front of a scheme is part of the name.
    "src/a\u200db.py",
    f"{BOM}src/a.py",
]


def _document(uri: str, *, base: str | None = None, tool: str = "x", secret: bool = False) -> bytes:
    artifact: dict[str, Any] = {"uri": uri}
    run: dict[str, Any] = {}
    if base is not None:
        artifact["uriBaseId"] = "B"
        run["originalUriBaseIds"] = {"B": {"uri": base}}
    location = {"message": {"text": uri}, "physicalLocation": {"artifactLocation": artifact}}
    driver: dict[str, Any] = {"name": tool}
    if secret:
        driver["rules"] = [{"id": "r", "name": "Secret"}]
    run |= {
        "tool": {"driver": driver},
        "results": [{"ruleId": "r", "locations": [location]}],
        "invocations": [{"toolExecutionNotifications": [{"locations": [location]}]}],
    }
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode()


@pytest.mark.parametrize(("received", "stored"), WEB)
def test_the_stored_location_of_a_web_url(received, stored) -> None:
    document = normalize_sarif(_document(received), check_type="sast")

    [row] = document.results
    assert row.location_uri == stored
    assert row.finding_columns()["location_uri"] == stored
    assert document.run.tool_notification_uris == [stored]


@pytest.mark.parametrize(("received", "stored"), WEB)
def test_the_copy_follows_the_same_rule(received, stored) -> None:
    """One function: what the copy keeps is the stored value with its prefixes."""
    kept = scrub_uri(received)

    assert kept.endswith(stored)
    assert TOKEN not in kept and PASSWORD not in kept


@pytest.mark.parametrize(("received", "stored"), WEB)
def test_the_copy_of_the_path_a_secret_result_keeps(received, stored) -> None:
    """``raw_inputs.location_message`` of a secret result is a copy of the
    artifact URI."""
    document = normalize_sarif(
        _document(received, tool="Trivy", secret=True), check_type="container"
    )

    [row] = document.results
    assert row.secret_category
    assert TOKEN not in json.dumps(row.raw_inputs)
    assert PASSWORD not in json.dumps(row.raw_inputs)


def test_the_secret_raw_input_of_a_file_path_is_unchanged() -> None:
    path = "/opt/app/what?.env"

    [row] = normalize_sarif(
        _document(path, tool="Trivy", secret=True), check_type="container"
    ).results

    assert row.raw_inputs == {"location_message": path}


@pytest.mark.parametrize("uri", NOT_WEB)
def test_other_values_are_stored_as_before(uri) -> None:
    [row] = normalize_sarif(_document(uri), check_type="sast").results

    expected = uri.removeprefix("file:").lstrip("/")
    assert row.location_uri == expected


@pytest.mark.parametrize(
    "base", ["https:/host.example/src/", "https:\\host.example\\src\\", "HTTP:/h.example/"]
)
@pytest.mark.parametrize("relative", [True, False])
def test_an_artifact_under_a_single_slash_web_base_loses_its_query(base, relative) -> None:
    name = f"a.py?token={TOKEN}"
    uri = name if relative else base.replace("\\", "/") + name

    document = normalize_sarif(_document(uri, base=base), check_type="sast")

    assert document.results[0].location_uri == "a.py"


@pytest.mark.parametrize("url", ["https:/host.example/a.py", "https://host.example/a.py"])
def test_a_hidden_scheme_is_not_taken_for_a_relative_path(url) -> None:
    """Resolution happens before scrubbing: a URL it cannot recognize as
    absolute would be glued behind the base directory."""
    data = _document(f"{BOM}{url}?token={TOKEN}", base="src/")

    document = normalize_sarif(data, check_type="sast")

    assert document.results[0].location_uri == url


def test_a_base_with_a_hidden_scheme_is_still_a_url_root() -> None:
    document = normalize_sarif(
        _document(f"a.py?token={TOKEN}", base=f"{BOM}https:/host.example/src/"),
        check_type="sast",
    )

    assert document.results[0].location_uri == "a.py"


def test_one_slash_and_the_same_url_without_a_token_share_a_fingerprint() -> None:
    def fingerprint(uri: str) -> str:
        return normalize_sarif(_document(uri), check_type="sast").results[0].fingerprint

    assert fingerprint(f"https:/host.example/x?token={TOKEN}") == fingerprint(
        "https:/host.example/x"
    )


#: Recorded from the code before this change.
DAST_UNCHANGED = [
    (f"https:/host.example/x?id=1&b={TOKEN}", "https:/host.example/x?b&id"),
    ("HTTPS:/Host.example/x#frag", "HTTPS:/Host.example/x"),
    ("https://Host.example:443/x?b=2&a=1#f", "https://host.example/x?a&b"),
]


@pytest.mark.parametrize(("received", "stored"), DAST_UNCHANGED)
def test_the_dast_rule_is_unchanged(received, stored) -> None:
    assert normalize_dast_url(received) == stored
    [row] = normalize_sarif(_document(received), check_type="dast").results
    assert row.location_uri == stored


def test_the_parser_sources_spell_invisible_characters_as_escapes() -> None:
    """A literal one cannot be reviewed: the line shows as empty or reordered."""
    sources = sorted(Path(integrations.sarif.__file__).parent.glob("*.py"))
    sources.append(Path(core.pii_mask.__file__))
    sources.append(Path(__file__).with_name("test_invisible_characters.py"))
    assert len(sources) > 5

    found = [
        (source.name, number, f"U+{ord(character):04X}")
        for source in sources
        for number, line in enumerate(source.read_text().split("\n"), 1)
        for character in line
        if character != "\t" and unicodedata.category(character) in ("Cc", "Cf", "Cs")
    ]

    assert found == []
