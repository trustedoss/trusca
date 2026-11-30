# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Characters that display as nothing hide no credential and no token.

Both places that judge a URL are covered, the artifact URI (stored value,
DAST rule, cleaned copy) and ``scan_target`` (key, raw column, upload 422,
audit mask), by inserting such characters at every position before the path.
A value the rule does not act on keeps them, and ordinary values are exactly
what they were.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from core.audit import mask_sensitive_columns
from core.pii_mask import mask_scan_target
from integrations.sarif import (
    SarifError,
    bound_scan_target_raw,
    normalize_dast_url,
    normalize_sarif,
    normalize_scan_target,
)
from integrations.sarif.uris import scrub_uri
from services.security_check_errors import UploadInvalidField
from services.security_check_fields import validate_upload_fields

from . import _fixtures as fx

INVISIBLE = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")
#: One, and more than any bound a pattern over a scheme is likely to have.
RUNS = (1, 60)
SECRETS = ("PW9", "TOK9")
BS = "\\"

BASES: dict[str, str] = {
    "two-cred": "https://u:PW9@host.example/x?token=TOK9",
    "one-cred": "https:/u:PW9@host.example/x?token=TOK9",
    "backslash-cred": f"https:{BS}{BS}u:PW9@host.example{BS}x?token=TOK9",
    "one-backslash-cred": f"https:{BS}u:PW9@host.example{BS}x?token=TOK9",
    "relative-cred": "//u:PW9@host.example/x?token=TOK9",
    "bare-cred": "u:PW9@host.example/x",
    "bare-at-host": "PW9@host.example/x",
    "bare-at-ip": "PW9@10.0.0.1/x",
    "bare-at-localhost": "PW9@localhost/x",
    "scp": "PW9@host.example:org/repo",
    "slash-bare-cred": "/u:PW9@host.example/x",
    "dot-cred": "./https://u:PW9@host.example/x",
    "file-cred": "file:https://u:PW9@host.example/x",
    "nested-cred": "src/https://u:PW9@host.example/x",
    "two-query": "https://host.example/x?token=TOK9",
    "one-query": "https:/host.example/x?token=TOK9",
    "relative-query": "//host.example/x?token=TOK9",
    "bare-query": "host.example/x?token=TOK9",
    "ip-query": "10.0.0.1:8080/x?token=TOK9",
}


def _stored(gate: str) -> Callable[[str], str]:
    def stored(uri: str) -> str:
        location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        run = {
            "tool": {"driver": {"name": "x"}},
            "results": [{"ruleId": "r", "locations": [location]}],
        }
        data = json.dumps({"version": "2.1.0", "runs": [run]}).encode()
        return normalize_sarif(data, check_type=gate).results[0].location_uri or ""

    return stored


def _target(check_type: str) -> Callable[[str], str]:
    return lambda value: normalize_scan_target(value, check_type=check_type)


def _raw(check_type: str) -> Callable[[str], str]:
    return lambda value: bound_scan_target_raw(value, check_type=check_type)


FUNCTIONS: dict[str, Callable[[str], str]] = {
    "dast_url": normalize_dast_url,
    "dast_stored": _stored("dast"),
    "sast_stored": _stored("sast"),
    "copy": scrub_uri,
    "target_sast": _target("sast"),
    "target_dast": _target("dast"),
    "target_container": _target("container"),
    "raw_sast": _raw("sast"),
    "raw_dast": _raw("dast"),
    "raw_container": _raw("container"),
    "audit_mask": mask_scan_target,
}


def _outcome(function: Callable[[str], str], value: str) -> str:
    try:
        return function(value)
    except SarifError as exc:
        return f"<refused {exc.code}>"


#: The DAST rule empties every query without asking what stands before it, so
#: a schemeless value loses its token either way. It is not a URL to the reveal
#: rule, and keeps its characters.
KEEPS_THEM_IN_WHAT_IS_LEFT = {
    (function, base)
    for function in ("dast_url", "dast_stored")
    for base in ("bare-query", "ip-query")
}


URI_FUNCTIONS = ("dast_url", "dast_stored", "sast_stored", "copy")
#: Where the secret stays with no invisible character involved, so there is
#: nothing to compare. An artifact URI without a scheme is a file path, in which
#: ``name@dir`` is a name (contract 6.1) and, outside DAST, so is ``?``. The
#: DAST rule also leaves a URL nested in a path as it is.
KEPT_WITHOUT_ANY_INSERTION = (
    {
        (function, base)
        for function in URI_FUNCTIONS
        for base in ("bare-at-host", "bare-at-ip", "bare-at-localhost", "scp")
    }
    | {
        (function, base)
        for function in ("sast_stored", "copy")
        for base in ("bare-query", "ip-query")
    }
    | {(function, "nested-cred") for function in ("dast_url", "dast_stored")}
)


def _variants(base: str) -> Iterator[str]:
    """``base`` with a run of one invisible character at each position up to
    where its path starts."""
    stops = [base.find(marker) for marker in ("/x", f"{BS}x", ":org") if marker in base]
    stop = min(stops) if stops else len(base)
    for position in range(stop + 1):
        for character in INVISIBLE:
            for run in RUNS:
                yield base[:position] + character * run + base[position:]


@pytest.mark.parametrize("base", sorted(BASES))
@pytest.mark.parametrize("name", sorted(FUNCTIONS))
def test_invisible_characters_change_nothing_the_rule_does(name: str, base: str) -> None:
    """Whatever a function removes or refuses in the plain value, it removes or
    refuses with the characters in it, and the outcome is the same."""
    function, plain = FUNCTIONS[name], BASES[base]
    expected = _outcome(function, plain)
    secrets = [s for s in SECRETS if s in plain]
    kept = all(s in expected for s in secrets)
    assert kept == ((name, base) in KEPT_WITHOUT_ANY_INSERTION), expected
    if kept:
        return

    def found(value: str) -> str:
        outcome = _outcome(function, value)
        if (name, base) in KEEPS_THEM_IN_WHAT_IS_LEFT:
            for character in INVISIBLE:
                outcome = outcome.replace(character, "")
        return outcome

    different = [v for v in _variants(plain) if found(v) != expected]

    assert different == [], (len(different), ascii(different[:3]))


@pytest.mark.parametrize("check_type", ["sast", "dast", "container"])
@pytest.mark.parametrize(
    "base", ["bare-at-host", "bare-at-ip", "bare-at-localhost", "scp", "two-cred", "bare-cred"]
)
def test_the_userinfo_refusal_cannot_be_passed(check_type: str, base: str) -> None:
    for value in (BASES[base], *_variants(BASES[base])):
        outcome = _outcome(_target(check_type), value)
        assert outcome == "<refused scan_target_userinfo>", ascii(value)
        assert bound_scan_target_raw(value, check_type=check_type) == "", ascii(value)


@pytest.mark.parametrize(
    "value",
    [
        "PW9@ho\u200bst.example/repo",
        "https:/\u200b/u:PW9@host.example/repo",
        "\ufeff//u:PW9@host.example/repo",
    ],
)
def test_the_upload_refuses_the_hidden_userinfo_with_422(value: str) -> None:
    """The API validates with the same two functions."""
    with pytest.raises(UploadInvalidField) as raised:
        validate_upload_fields({"check_type": "sast", "scan_target": value})

    assert raised.value.extensions == {"field": "scan_target"}
    assert "PW9" not in str(raised.value)


@pytest.mark.parametrize("check_type", ["sast", "dast", "container"])
@pytest.mark.parametrize(
    "value",
    [
        "\ufeffhttps://host.example/app?token=TOK9",
        "https:/\u200b/host.example/app?token=TOK9",
        "ho\u200cst.example/app?token=TOK9",
        "\u2060//host.example/app?token=TOK9",
    ],
)
def test_the_upload_stores_the_value_as_it_reads(check_type: str, value: str) -> None:
    plain = value
    for character in INVISIBLE:
        plain = plain.replace(character, "")

    found = validate_upload_fields({"check_type": check_type, "scan_target": value})
    expected = validate_upload_fields({"check_type": check_type, "scan_target": plain})

    assert (found.scan_target, found.scan_target_raw) == (
        expected.scan_target,
        expected.scan_target_raw,
    )
    assert "TOK9" not in f"{found.scan_target} {found.scan_target_raw}"


@pytest.mark.parametrize("column", ["scan_target", "scan_target_raw"])
def test_the_audit_diff_masks_the_hidden_userinfo(column: str) -> None:
    payload = {column: "https:/\u200b/PW9@host.example/app?token=TOK9"}

    masked = mask_sensitive_columns(payload)[column]

    assert "PW9" not in masked and "TOK9" not in masked


#: Legitimate uses: a joiner inside a word or emoji, a byte order mark in front
#: of a file name.
FILE_NAMES = ["src/a\u200db.py", "\ufeffsrc/a.py", "docs/\u200cx y.md", "dir/\u200b?#.txt"]


@pytest.mark.parametrize("name", FILE_NAMES)
def test_a_file_name_keeps_its_characters(name: str) -> None:
    assert _stored("sast")(name) == name
    assert scrub_uri(name) == name
    assert normalize_scan_target(name, check_type="sast") == name
    assert bound_scan_target_raw(name, check_type="sast") == name
    if "?" not in name:
        assert mask_scan_target(name) == name


def test_the_two_lists_of_invisible_characters_are_one_list() -> None:
    from core.pii_mask import INVISIBLE_CHARS as masked_by_the_audit
    from integrations.sarif.text import INVISIBLE_CHARS as judged_by_the_rules

    assert set(masked_by_the_audit) == set(judged_by_the_rules) == set(INVISIBLE)


# ---------------------------------------------------------------------------
# Ordinary values are what they were
# ---------------------------------------------------------------------------

_ORDINARY = [
    "",
    "nginx",
    "nginx:1.27",
    "library/nginx@sha256:" + "ab" * 32,
    "registry.example:5000/team/app:1.2",
    "https://host.example/app?token=x#y",
    "HTTPS://Host.example:443/A/?b=2&a=1",
    "https:/host.example/app?token=x",
    "https:" + BS + BS + "host.example" + BS + "app?x=1",
    "//host.example/app?x=1",
    "host.example/app?x=1",
    "10.0.0.1:8080/app?x=1",
    "localhost:3000",
    "https://user:pw@host.example/app",
    "git@github.com:org/repo",
    "user:pw@host.example",
    "group:artifact@1.0",
    "name@1.0",
    "@scope/package",
    "pkg:npm/%40scope/name@1.0.0",
    "src/main/java/App.java",
    "./services/api/",
    "/var/lib/app?x#y",
    "C:" + BS + "work" + BS + "a#b.py",
    "file:///home/r/a?b.py",
    "file://host/share/a?b",
    "name:/a?b",
    "my service (staging)",
    "café/パス.py",
    "a b/c.py",
]


def _strings(value: Any) -> Iterator[str]:
    """Every URI and image reference of a recorded document."""
    if isinstance(value, dict):
        for key, member in value.items():
            if key in ("uri", "target", "imageName") and isinstance(member, str):
                yield member
            elif key in ("repoTags", "repoDigests") and isinstance(member, list):
                yield from (entry for entry in member if isinstance(entry, str))
            else:
                yield from _strings(member)
    elif isinstance(value, list):
        for member in value:
            yield from _strings(member)


def _corpus() -> list[str]:
    values = set(_ORDINARY)
    for fixture in fx.ALL_FIXTURES:
        values.update(_strings(fx.load(fixture)))
    return sorted(values)


def _digest(name: str) -> str:
    function = FUNCTIONS[name]
    outcomes = [(value, _outcome(function, value)) for value in _corpus()]
    return hashlib.sha256(json.dumps(outcomes).encode()).hexdigest()


#: Recorded from the code before invisible characters were considered.
ORDINARY_DIGESTS: dict[str, str] = {
    "audit_mask": (
        "c7a9816a93493a4fbf19783b0a7a0ac4b043551c1f2f1cf0ee2f39fac88de439"
    ),
    "copy": (
        "9c841c1415d9b65ef5f8d35ec5753ec140b8d5ff7b6476b6ae9586530fd31d61"
    ),
    "dast_stored": (
        "cb939dc4ad6000ade2589118f8d88114a79ab32b906d5f174b79a66b1ae1fb18"
    ),
    "dast_url": (
        "cb939dc4ad6000ade2589118f8d88114a79ab32b906d5f174b79a66b1ae1fb18"
    ),
    "raw_container": (
        "20075d5663faa3aa213779eab0a4a20c85baabc64306e3d49759def79d142865"
    ),
    "raw_dast": (
        "fb9ca6a6f9b84cc1e16cc6695f97b02a383a59a06a176b88ccc97e0f9ae5ff1d"
    ),
    "raw_sast": (
        "fb9ca6a6f9b84cc1e16cc6695f97b02a383a59a06a176b88ccc97e0f9ae5ff1d"
    ),
    "sast_stored": (
        "debcd66b2c8a9ba2b2375110bbba8060394843a37d2e9860a11da3eef8576c78"
    ),
    "target_container": (
        "000721e1caf55897c05ceee15c88d9f333ba3e629325128ad274d8f1f7c73c1f"
    ),
    "target_dast": (
        "f97659809b40161867873469ec4f76b1b62456cd0de5657e1c6acba83e0f9e53"
    ),
    "target_sast": (
        "f97659809b40161867873469ec4f76b1b62456cd0de5657e1c6acba83e0f9e53"
    ),
}
CORPUS_SIZE = 49


@pytest.mark.parametrize("name", sorted(FUNCTIONS))
def test_ordinary_values_are_what_they_were(name: str) -> None:
    assert len(_corpus()) == CORPUS_SIZE
    assert _digest(name) == ORDINARY_DIGESTS[name]
