# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Regressions from the security review, and the decisions taken after it.

Only the public entry points are used, so that each test can be run against the
code it was written to reject.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import textwrap
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from integrations.sarif import (
    NormalizedDocument,
    NormalizerLimits,
    SarifError,
    normalize_dast_url,
    normalize_sarif,
    normalize_scan_target,
    normalize_tool_family,
)

from . import _fixtures as fx

_BACKEND = Path(__file__).resolve().parents[4]


def _run(name: str, results: list[Any], rules: list[Any] | None = None, **extra: Any) -> Any:
    driver: dict[str, Any] = {"name": name}
    if rules is not None:
        driver["rules"] = rules
    return {"tool": {"driver": driver}, "results": results, **extra}


def _normalize(
    *runs: Any, gate: str = "sast", limits: NormalizerLimits | None = None
) -> NormalizedDocument:
    data = json.dumps({"version": "2.1.0", "runs": list(runs)}).encode()
    return normalize_sarif(data, check_type=gate, limits=limits)


def _at(uri: str, line: int = 1, **location: Any) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri, **location},
            "region": {"startLine": line},
        }
    }


# ---------------------------------------------------------------------------
# H1: the structure scan must not cost many times the document
# ---------------------------------------------------------------------------

_PEAK_RSS_PROBE = textwrap.dedent(
    """
    import resource, sys
    from integrations.sarif import SarifError, normalize_sarif

    data = b'{"version":"2.1.0","a":"' + b"\\\\n" * 4_000_000 + b'","runs":[]}'
    scale = 1 if sys.platform == "darwin" else 1024
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
    try:
        normalize_sarif(data, check_type="sast")
    except SarifError as exc:
        assert exc.code == "invalid_structure", exc.code
    after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
    print((after - before) / len(data))
    """
)


def test_a_string_full_of_escapes_costs_little_memory() -> None:
    """The regex engine's memory is invisible to tracemalloc: measure RSS.

    A fresh process, because the peak never goes down within one.
    """
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", _PEAK_RSS_PROBE],
        cwd=_BACKEND,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    # Greedy quantifiers: about 55 times the document. Possessive: under 3.
    assert float(done.stdout) < 12, done.stdout


# ---------------------------------------------------------------------------
# H2: a shared rule id must not be processed once per result
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "gate"),
    [("semgrep", "sast"), ("checkov", "iac"), ("trivy", "sca"), ("grype", "sca")],
)
def test_a_long_shared_rule_id_is_cheap(tool: str, gate: str) -> None:
    result = {"ruleIndex": 0, "locations": [{"message": {"text": "f: p@1"}}]}

    def seconds(rule_id: str) -> float:
        rule = {"id": rule_id, "properties": {"purls": ["pkg:npm/p@1"]}}
        raw = _run(tool, [result] * 20_000, [rule])
        started = time.perf_counter()
        document = _normalize(raw, gate=gate)
        assert document.run.result_count == 20_000
        return time.perf_counter() - started

    short = seconds("a.a")
    long = seconds("a." * 4096)
    # Compared with a short id on the same machine, so a slow runner does not
    # fail it. Per rule the long id costs about the same as the short one; per
    # result it cost 10 times as much or more.
    assert long < short * 4 + 1.0, (short, long)


@pytest.mark.parametrize(
    "rule_id",
    [
        "secrets",
        "secrets.a",
        "a.secrets",
        "a/secrets/b",
        "a.SECRETS.b",
        "mysecrets.a",
        "a.secretsx",
        "a-secrets-b",
        "sec\x00rets.a",
        "a.secrets\n",
        "a." * 5000 + "secrets.b",
    ],
)
def test_secrets_segment_matches_what_splitting_the_id_would(rule_id: str) -> None:
    cleaned = "".join(c for c in rule_id if ord(c) >= 32)
    expected = "secrets" in cleaned.lower().replace("/", ".").split(".")
    row = _normalize(_run("semgrep", [{"ruleId": rule_id}])).results[0]
    assert row.secret_category is expected


# ---------------------------------------------------------------------------
# M1: memory held per row
# ---------------------------------------------------------------------------


def test_rows_share_one_copy_of_a_rule_message_string() -> None:
    rule = {"id": "r", "messageStrings": {"m": {"text": "x" * 2000}}}
    results = [
        {"ruleId": "r", "message": {"id": "m"}, "locations": [_at("a", line)]}
        for line in range(1, 101)
    ]
    rows = _normalize(_run("x", results, [rule])).results
    assert len(rows) == 100
    assert len({id(row.message) for row in rows}) == 1


def _traced_peak(runs: list[Any], limits: NormalizerLimits) -> tuple[int, int]:
    data = json.dumps({"version": "2.1.0", "runs": runs}).encode()
    tracemalloc.start()
    try:
        document = normalize_sarif(data, check_type="sast", limits=limits)
        return tracemalloc.get_traced_memory()[1], document.run.results_stored
    finally:
        tracemalloc.stop()


def test_dropped_fingerprints_of_earlier_runs_are_released() -> None:
    """Eight large runs must cost about what one does, not eight times."""
    limits = NormalizerLimits(max_stored_results_per_run=10)

    def large(run: int) -> Any:
        return _run("x", [{"ruleId": f"r{run}-{i}"} for i in range(2_000)])

    one, _ = _traced_peak([large(0)], limits)
    eight, stored = _traced_peak([large(run) for run in range(8)], limits)
    assert stored == 80
    # The document itself grows by about 0.8 MB. Keeping every dropped entry
    # adds another 3 MB or more on top.
    assert eight - one < 2_500_000, (one, eight)


def test_repeated_value_keys_do_not_retain_the_strings() -> None:
    """A shared base makes every location long without making the document so."""

    def peak(with_resource: bool) -> int:
        region: dict[str, Any] = {"startLine": 1}
        if with_resource:
            region["snippet"] = {"text": "x = 1"}
        results = [
            {
                "ruleId": "r",
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"{i}.py", "uriBaseId": "B"},
                            "region": region,
                        }
                    }
                ],
            }
            for i in range(4_000)
        ]
        run = _run("semgrep", results, originalUriBaseIds={"B": {"uri": "d" * 900 + "/"}})
        return _traced_peak([run], NormalizerLimits(max_stored_results_per_run=10))[0]

    # Only results with a resource value have a key. Keeping the strings costs
    # over 4 MB for these 4,000; a digest per key costs under 1 MB.
    assert peak(True) - peak(False) < 2_000_000


def test_distinct_result_rule_ids_are_not_cached() -> None:
    """Memory per result that creates no new row stays near zero."""
    limits = NormalizerLimits(max_stored_results_per_run=10)

    def peak(distinct: bool) -> int:
        results = [{"ruleId": f"unlisted-{i if distinct else 0:06d}"} for i in range(8_000)]
        return _traced_peak([_run("x", results)], limits)[0]

    # Same document size either way. Distinct ids need one small aggregate
    # each (about 300 bytes); caching identity and traits adds about 500 more.
    assert peak(True) - peak(False) < 8_000 * 450


# ---------------------------------------------------------------------------
# M2: userinfo, and (decided) the query and fragment of URL-shaped locations
# ---------------------------------------------------------------------------

_CREDENTIAL = "hunter2"

_CREDENTIAL_URIS = [
    f"https://u:{_CREDENTIAL}@host/a.py",
    f"  https://u:{_CREDENTIAL}@host/a.py",
    f"\thttps://u:{_CREDENTIAL}@host/a.py",
    f"./https://u:{_CREDENTIAL}@host/a.py",
    f"/https://u:{_CREDENTIAL}@host/a.py",
    f"/./ https://u:{_CREDENTIAL}@host/a.py",
    f"file://u:{_CREDENTIAL}@host/a.py",
    f"./file://u:{_CREDENTIAL}@host/a.py",
    f"//u:{_CREDENTIAL}@host/a.py",
    f"//{_CREDENTIAL}@host/a.py",
    f"file://{_CREDENTIAL}@host/a.py",
    f"https:////u:{_CREDENTIAL}@host/a.py",
    f"https:\\\\u:{_CREDENTIAL}@host\\a.py",
    f"u:{_CREDENTIAL}@host/a.py",
    f"user:{_CREDENTIAL}@host/a.py",
    f"a:b@./u:{_CREDENTIAL}@host/a.py",
    # One slash.
    f"https:/u:{_CREDENTIAL}@host/a.py",
    f"  ./https:/u:{_CREDENTIAL}@host/a.py",
    f"https:/{_CREDENTIAL}@host/a.py",
    # Inside a query that is now kept.
    f"file:///a.py?src=https://u:{_CREDENTIAL}@host/x",
    f"ab:cd#https://u:{_CREDENTIAL}@host/x",
]


def _everything(document: NormalizedDocument) -> str:
    return repr(document)


@pytest.mark.parametrize("uri", _CREDENTIAL_URIS)
@pytest.mark.parametrize("gate", ["sast", "dast"])
def test_userinfo_never_survives_in_a_location_or_notification(uri: str, gate: str) -> None:
    invocation = {"toolExecutionNotifications": [{"locations": [_at(uri)]}]}
    document = _normalize(
        _run("zap", [{"ruleId": "r", "locations": [_at(uri)]}], invocations=[invocation]),
        gate=gate,
    )
    assert document.run.tool_notification_uris
    assert document.results[0].location_uri
    assert _CREDENTIAL not in _everything(document)


@pytest.mark.parametrize(
    "bases",
    [
        {"B": {"uri": f"u:{_CREDENTIAL}@host/"}},
        {"B": {"uri": f"  u:{_CREDENTIAL}@host/"}},
        {"B": {"uri": f"https://u:{_CREDENTIAL}@host/"}},
        {"B": {"uri": f"https:/u:{_CREDENTIAL}@host/"}},
        {"B": {"uri": f"u:{_CREDENTIAL}@host/", "uriBaseId": "C"}, "C": {"uri": "src/"}},
        {"B": {"uri": "src/", "uriBaseId": "C"}, "C": {"uri": f"u:{_CREDENTIAL}@host/"}},
    ],
)
def test_userinfo_never_survives_from_a_uri_base(bases: dict[str, Any]) -> None:
    document = _normalize(
        _run(
            "x",
            [{"ruleId": "r", "locations": [_at("a.py", uriBaseId="B")]}],
            originalUriBaseIds=bases,
        )
    )
    assert (document.results[0].location_uri or "").endswith("a.py")
    assert _CREDENTIAL not in _everything(document)


@pytest.mark.parametrize(
    "uri",
    [
        "node_modules/@scope/pkg.js",
        "@scope/pkg.js",
        "./@scope/pkg.js",
        "file:///@scope/pkg.js",
        "nginx:1.2@sha256:0123456789abcdef",
        "x:/@scope/pkg.js",
        "ab:/@scope/pkg.js",
        "C:/work/@scope/pkg.js",
    ],
)
def test_an_at_sign_in_a_path_is_kept(uri: str) -> None:
    stored = _normalize(_run("x", [{"ruleId": "r", "locations": [_at(uri)]}])).results[0]
    assert stored.location_uri == uri.removeprefix("./").removeprefix("file:///")


@pytest.mark.parametrize(
    ("uri", "stored"),
    [
        ("https://host/a.py?token=abc#L1", "https://host/a.py"),
        ("./https://host/a?token=abc", "https://host/a"),
        ("//host/a.py?token=abc", "host/a.py"),
        ("git+ssh://host/repo#main", "git+ssh://host/repo"),
        ("ab://host/a?token=abc", "ab://host/a"),
        # ``file:`` URIs and ``name:`` forms without a host: an unencoded "?" or
        # "#" is part of a file name.
        ("file:///work/C#/a.cs", "work/C#/a.cs"),
        ("file:///work/a?b.txt", "work/a?b.txt"),
        ("file://host/C#/a.cs", "host/C#/a.cs"),
        ("file:src/C#/a.cs", "src/C#/a.cs"),
        ("FILE:///work/C#/a.cs", "work/C#/a.cs"),
        ("ab:cd#1", "ab:cd#1"),
        ("ab:/dir/C#/a.cs", "ab:/dir/C#/a.cs"),
        ("webpack:///src/C#/a.js", "webpack:///src/C#/a.js"),
        # Plain file paths keep both characters.
        ("src/C#/a.cs", "src/C#/a.cs"),
        ("src/what?.txt", "src/what?.txt"),
        ("/opt/app#1/x?y", "opt/app#1/x?y"),
    ],
)
def test_url_shaped_locations_lose_query_and_fragment(uri: str, stored: str) -> None:
    invocation = {"toolExecutionNotifications": [{"locations": [_at(uri)]}]}
    document = _normalize(
        _run("x", [{"ruleId": "r", "locations": [_at(uri)]}], invocations=[invocation])
    )
    assert document.results[0].location_uri == stored
    assert document.run.tool_notification_uris == [stored]


@pytest.mark.parametrize(
    ("root", "uri", "stored"),
    [
        ("https://host/repo/", "https://host/repo/a.py?token=abc", "a.py"),
        ("https://host/repo/", "a.py?token=abc", "a.py"),
        ("//host/repo/", "a.py?token=abc", "a.py"),
        ("file:///home/runner/work/", "file:///home/runner/work/C#/a.cs", "C#/a.cs"),
        ("ab:/root/", "C#/a.cs", "C#/a.cs"),
        # A checkout root says nothing about the characters of a file name.
        ("file:///home/runner/work/", "C#/a.cs", "C#/a.cs"),
        ("/home/runner/work/", "C#/a.cs", "C#/a.cs"),
    ],
)
def test_values_resolved_against_a_base(root: str, uri: str, stored: str) -> None:
    location = _at(uri, uriBaseId="B")
    document = _normalize(
        _run(
            "x", [{"ruleId": "r", "locations": [location]}], originalUriBaseIds={"B": {"uri": root}}
        )
    )
    assert document.results[0].location_uri == stored


def test_a_changing_url_token_does_not_change_the_fingerprint() -> None:
    def fingerprint(token: str) -> str:
        location = _at(f"https://host/a.py?token={token}")
        return (
            _normalize(_run("x", [{"ruleId": "r", "locations": [location]}])).results[0].fingerprint
        )

    assert fingerprint("one") == fingerprint("two")


def test_dast_query_names_never_carry_userinfo() -> None:
    value = normalize_dast_url(f"http://h/x?https://u:{_CREDENTIAL}@evil&a=1")
    assert _CREDENTIAL not in value


# ---------------------------------------------------------------------------
# M3: secret classification fails closed
# ---------------------------------------------------------------------------

_SECRET_TAG = {"properties": {"tags": ["secret"]}}


@pytest.mark.parametrize(
    ("tool", "rules", "result"),
    [
        # A second descriptor with the same id.
        ("x", [{"id": "r"}, {"id": "r", **_SECRET_TAG}], {"ruleId": "r"}),
        ("x", [{"id": "r", **_SECRET_TAG}, {"id": "r"}], {"ruleId": "r", "ruleIndex": 1}),
        ("trivy", [{"id": "r"}, {"id": "r", "name": "Secret"}], {"ruleId": "r"}),
        (
            "semgrep",
            [{"id": "r"}, {"id": "r", "properties": {"tags": ["CWE-798: x"]}}],
            {"ruleId": "r"},
        ),
        # The indexed descriptor, although its id differs.
        ("x", [{"id": "other", **_SECRET_TAG}, {"id": "r"}], {"ruleId": "r", "ruleIndex": 0}),
        ("x", [{"id": "other", **_SECRET_TAG}], {"ruleId": "r", "rule": {"index": 0}}),
        # Parents of a hierarchical id.
        ("x", [{"id": "aws-key", **_SECRET_TAG}], {"ruleId": "aws-key/variant"}),
        ("x", [{"id": "a/b", **_SECRET_TAG}], {"ruleId": "a/b/c/d"}),
        ("trivy", [{"id": "aws-key", "name": "Secret"}], {"ruleId": "aws-key/v"}),
        ("x", [], {"ruleId": "/".join("p" * 40)}),
        # Spellings the alias table does not list.
        ("semgrep pro", [{"id": "r", "properties": {"tags": ["CWE-798"]}}], {"ruleId": "r"}),
        ("Semgrep Pro 1.2", [], {"ruleId": "generic.secrets.key"}),
    ],
)
def test_every_descriptor_that_could_be_meant_is_checked(
    tool: str, rules: list[Any], result: dict[str, Any]
) -> None:
    marker = "ZZ-value-ZZ"
    result = {**result, "message": {"text": marker}}
    row = _normalize(_run(tool, [result], rules)).results[0]
    assert row.secret_category
    assert marker not in repr(row)


def test_a_sibling_id_is_not_a_parent() -> None:
    rules = [{"id": "aws", **_SECRET_TAG}]
    row = _normalize(_run("x", [{"ruleId": "aws-key/variant"}], rules)).results[0]
    assert not row.secret_category


def test_an_unlisted_semgrep_spelling_keeps_its_own_family() -> None:
    rows = _normalize(_run("semgrep pro", [{"ruleId": "a.secrets.b"}])).results
    assert rows[0].rule_tool_family == "semgrep pro"


# ---------------------------------------------------------------------------
# M4 and L3: scan_target
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("gate", ["sca", "container"])
@pytest.mark.parametrize("raw", ["./ " * 1365 + "x", " /" * 2000, "x" + " /" * 2000])
def test_scan_target_never_recurses(raw: str, gate: str) -> None:
    try:
        normalize_scan_target(raw, check_type=gate)
    except SarifError:
        pass


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/org/app", "docker.io/org/app"),
        ("//ghcr.io/org/app", "ghcr.io/org/app"),
        ("a/:tag", "docker.io/library/a"),
        ("/ nginx", "docker.io/library/nginx"),
    ],
)
def test_container_target_has_no_leading_slash(raw: str, expected: str) -> None:
    assert normalize_scan_target(raw, check_type="container") == expected


@pytest.mark.parametrize("gate", ["sca", "container"])
def test_scan_target_is_idempotent_over_random_input(gate: str) -> None:
    tokens = [
        "docker.io",
        "ghcr.io",
        "localhost",
        "org",
        "App",
        "/",
        "/",
        ":",
        "@",
        ".",
        "./",
        " ",
        "\\",
        "1.2",
        "\x01",
    ]
    chooser = random.Random(99)  # noqa: S311 - deterministic test data
    for _ in range(20_000):
        raw = "".join(chooser.choice(tokens) for _ in range(chooser.randint(1, 9)))
        try:
            once = normalize_scan_target(raw, check_type=gate)
        except SarifError as exc:
            assert exc.code == "scan_target_userinfo", (raw, exc.code)
            continue
        assert normalize_scan_target(once, check_type=gate) == once, raw


def test_scan_target_rejects_a_non_string_with_the_module_error() -> None:
    with pytest.raises(SarifError):
        normalize_scan_target(None, check_type="sca")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# L1: the task's time limit is not a document error
# ---------------------------------------------------------------------------


class SoftTimeLimitExceeded(Exception):
    """Stands in for billiard's class of the same name."""


class _Subclass(SoftTimeLimitExceeded):
    pass


@pytest.mark.parametrize("error", [SoftTimeLimitExceeded, _Subclass])
def test_soft_time_limit_passes_through(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    from integrations.sarif import normalizer

    def expire(*args: object) -> object:
        raise error()

    monkeypatch.setattr(normalizer, "_find_repeated", expire)
    with pytest.raises(error):
        _normalize(_run("x", []))


def test_the_real_billiard_exception_passes_through(monkeypatch: pytest.MonkeyPatch) -> None:
    from billiard.exceptions import SoftTimeLimitExceeded as Real

    from integrations.sarif import normalizer

    def expire(*args: object) -> object:
        raise Real()

    monkeypatch.setattr(normalizer, "_find_repeated", expire)
    with pytest.raises(Real):
        _normalize(_run("x", []))


# ---------------------------------------------------------------------------
# L2: raw inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "kept"),
    [
        ('resource "t" "n" {', True),
        ('provider "aws" {', True),
        ("locals {", True),
        ('stage "build" {', False),
        ("run {", False),
        ('password "abc" {', False),
        ("ENV TOKEN=abc", False),
    ],
)
def test_only_terraform_openers_are_kept_as_header_input(line: str, kept: bool) -> None:
    region = {"startLine": 1, "snippet": {"text": f"{line}\n}}\n"}}
    result = {"ruleId": "CKV_1", "locations": [{"physicalLocation": {"region": region}}]}
    row = _normalize(_run("checkov", [result]), gate="iac").results[0]
    assert (row.raw_inputs is not None) is kept


@pytest.mark.parametrize(
    "purl",
    [
        f"pkg:npm/a@1?repository_url=https://u:{_CREDENTIAL}@host/x",
        f"pkg:npm/a@1?repository_url=https%3A%2F%2Fu%3A{_CREDENTIAL}%40host%2Fx",
        f"pkg:npm/a@git%2Bhttps%3A%2F%2Fu%3A{_CREDENTIAL}%40host",
    ],
)
def test_purl_credentials_are_removed(purl: str) -> None:
    document = _normalize(
        _run(
            "grype", [{"ruleId": "CVE-1-a"}], [{"id": "CVE-1-a", "properties": {"purls": [purl]}}]
        ),
        gate="sca",
    )
    assert document.results[0].package_purl
    assert _CREDENTIAL not in repr(document)


def test_an_ordinary_purl_input_is_unchanged() -> None:
    purl = "pkg:deb/debian/libstdc%2B%2B6@1%3A2?arch=arm64&distro=debian-12.0"
    document = _normalize(
        _run("grype", [{"ruleId": "CVE-1"}], [{"id": "CVE-1", "properties": {"purls": [purl]}}]),
        gate="sca",
    )
    assert document.results[0].raw_inputs == {"purl": purl}


def test_location_message_credentials_are_removed() -> None:
    message = f"package-lock.json: dep@https://u:{_CREDENTIAL}@host/dep.tgz"
    result = {"ruleId": "CVE-1", "locations": [{"message": {"text": message}}]}
    document = _normalize(_run("trivy", [result]), gate="sca")
    assert document.results[0].package_ref == "dep@https://host/dep.tgz"
    assert _CREDENTIAL not in repr(document)


# ---------------------------------------------------------------------------
# L4: long values sharing a prefix stay apart
# ---------------------------------------------------------------------------

_PREFIX = "p" * 9000


@pytest.mark.parametrize(
    "build",
    [
        lambda tail: _run("x", [{"ruleId": _PREFIX + tail}]),
        lambda tail: _run("x", [{"ruleIndex": 0}], [{"id": _PREFIX + tail}]),
        lambda tail: _run("x", [{"ruleId": "r", "locations": [_at(_PREFIX + tail)]}]),
        lambda tail: _run(
            "x",
            [
                {
                    "ruleId": "r",
                    "locations": [{"physicalLocation": {"artifactLocation": {"index": 0}}}],
                }
            ],
            artifacts=[{"location": {"uri": _PREFIX + tail}}],
        ),
        lambda tail: _run(
            "x",
            [{"ruleId": "r", "locations": [_at("a.py", uriBaseId="B")]}],
            originalUriBaseIds={"B": {"uri": _PREFIX + tail}},
        ),
    ],
    ids=["rule id", "indexed rule id", "uri", "artifact uri", "uri base"],
)
def test_values_sharing_a_long_prefix_do_not_merge(build: Any) -> None:
    one = _normalize(build("one")).results[0].fingerprint
    two = _normalize(build("two")).results[0].fingerprint
    assert one != two


def test_long_trivy_packages_do_not_merge() -> None:
    def fingerprint(tail: str) -> str:
        result = {"ruleId": "CVE-1", "locations": [{"message": {"text": f"f: n@{_PREFIX}{tail}"}}]}
        return _normalize(_run("trivy", [result]), gate="sca").results[0].fingerprint

    assert fingerprint("one") != fingerprint("two")


def test_long_dast_urls_stay_apart_but_ignore_query_values() -> None:
    assert normalize_dast_url(f"http://h/{_PREFIX}one") != normalize_dast_url(
        f"http://h/{_PREFIX}two"
    )
    names = "&".join(f"n{i}=VALUE" for i in range(2000))
    assert normalize_dast_url(f"http://h/x?{names}") == normalize_dast_url(
        f"http://h/x?{names.replace('VALUE', 'other')}"
    )
    assert normalize_dast_url(f"http://h/x?{names}") != normalize_dast_url(
        f"http://h/x?{names}&extra=1"
    )


# ---------------------------------------------------------------------------
# L5: secret help links and Trivy location messages
# ---------------------------------------------------------------------------


def test_secret_help_link_loses_its_query() -> None:
    rule = {"id": "r", "helpUri": "https://example.com/rule?match=VALUE#VALUE"}
    secret = _normalize(_run("gitleaks", [{"ruleId": "r"}], [rule]), gate="secret_detection")
    assert secret.results[0].help_uri == "https://example.com/rule"
    ordinary = _normalize(_run("x", [{"ruleId": "r"}], [rule]))
    assert ordinary.results[0].help_uri == rule["helpUri"]


@pytest.mark.parametrize(
    ("message", "kept"),
    [("/opt/app.env", True), ("/opt/app.env: KEY=VALUE", False), ("opt/app.env", False)],
)
def test_secret_location_message_is_kept_only_when_it_is_the_path(message: str, kept: bool) -> None:
    location = {**_at("/opt/app.env"), "message": {"text": message}}
    result = {"ruleId": "r", "locations": [location]}
    row = _normalize(
        _run("trivy", [result], [{"id": "r", "name": "Secret"}]), gate="container"
    ).results[0]
    assert (row.raw_inputs == {"location_message": message}) is kept
    if not kept:
        assert row.raw_inputs is None


def test_a_secret_path_that_could_hold_a_credential_is_not_kept() -> None:
    path = f"u:{_CREDENTIAL}@host/app.env"
    result = {"ruleId": "r", "locations": [{**_at(path), "message": {"text": path}}]}
    document = _normalize(
        _run("trivy", [result], [{"id": "r", "name": "Secret"}]), gate="container"
    )
    assert document.results[0].raw_inputs is None
    assert _CREDENTIAL not in repr(document)


# ---------------------------------------------------------------------------
# Decided: per-document cap and the alias lookup
# ---------------------------------------------------------------------------


def _leveled(prefix: str, level: str, count: int) -> list[dict[str, Any]]:
    return [{"ruleId": f"{prefix}{i}", "level": level} for i in range(count)]


def test_document_cap_keeps_the_most_severe_across_runs() -> None:
    limits = NormalizerLimits(max_stored_results_per_document=5)
    document = _normalize(
        _run("x", _leveled("low", "note", 4) + _leveled("med", "warning", 2)),
        _run("x", _leveled("high", "error", 3)),
        limits=limits,
    )
    assert document.run.truncated and document.ineligible_reasons == ("truncated",)
    assert sorted(row.rule_id for row in document.results) == [
        "high0",
        "high1",
        "high2",
        "med0",
        "med1",
    ]
    assert document.run.result_count == 9
    assert (document.run.high_count, document.run.medium_count, document.run.low_count) == (3, 2, 4)


def test_document_cap_at_the_limit_is_not_truncated() -> None:
    limits = NormalizerLimits(max_stored_results_per_document=6)
    document = _normalize(
        _run("x", _leveled("a", "error", 3)), _run("x", _leveled("b", "error", 3)), limits=limits
    )
    assert not document.run.truncated
    assert document.run.results_stored == 6


def test_the_per_run_cap_still_applies_under_the_document_cap() -> None:
    limits = NormalizerLimits(max_stored_results_per_run=2, max_stored_results_per_document=100)
    document = _normalize(_run("x", _leveled("a", "error", 3)), limits=limits)
    assert document.run.truncated and document.run.results_stored == 2


def test_default_caps() -> None:
    limits = NormalizerLimits()
    assert limits.max_stored_results_per_run == 25_000
    assert limits.max_stored_results_per_document == 100_000


def test_versioned_name_of_an_aliased_tool_is_the_same_family() -> None:
    assert normalize_tool_family("Semgrep OSS 1.0") == "semgrep"
    versioned = fx.normalize(
        fx.SEMGREP,
        change=lambda d: d["runs"][0]["tool"]["driver"].__setitem__("name", "Semgrep OSS 1.0"),
    )
    assert fx.fingerprints(versioned) == fx.fingerprints(fx.normalize(fx.SEMGREP))


# ---------------------------------------------------------------------------
# R1 and N1: URI bases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scheme", ["https://host/", "file:///", "/"])
def test_a_large_base_shared_by_many_results_is_cheap(scheme: str) -> None:
    location = _at("a.py", uriBaseId="B")
    run = _run(
        "x",
        [{"ruleId": "r", "locations": [location]}] * 3_000,
        originalUriBaseIds={"B": {"uri": scheme + "a" * (8 * 1024 * 1024)}},
    )
    started = time.perf_counter()
    document = _normalize(run)
    elapsed = time.perf_counter() - started
    assert document.run.result_count == 3_000
    assert document.results[0].location_uri == "a.py"
    # Copying the base once per result took over 3 ms each (``/`` roots never
    # did); deciding it once, the whole call takes well under a second.
    assert elapsed < 4.0, elapsed


def _chained_bases(count: int) -> dict[str, Any]:
    bases: dict[str, Any] = {
        f"p{i}": {"uri": "d" * 1000 + "/", **({"uriBaseId": f"p{i + 1}"} if i < 6 else {})}
        for i in range(7)
    }
    bases.update({f"b{n}": {"uri": f"s{n}/", "uriBaseId": "p0"} for n in range(count)})
    return bases


def test_many_distinct_base_ids_do_not_grow_the_cache_without_bound() -> None:
    limits = NormalizerLimits(max_stored_results_per_run=10)
    bases = _chained_bases(8_000)

    def peak(distinct: bool) -> int:
        results = [
            {"locations": [_at("a", uriBaseId=f"b{n if distinct else 0}")]} for n in range(8_000)
        ]
        return _traced_peak([_run("x", results, originalUriBaseIds=bases)], limits)[0]

    # Caching a joined prefix of 7 KB per distinct id added about 60 MB.
    assert peak(True) - peak(False) < 15_000_000


# The entry limit and the length bound each keep the cache small, so each would
# hide the loss of the other from the memory test. Each is asserted alone.
def test_the_base_cache_is_bounded_in_entries_and_in_entry_size() -> None:
    from integrations.sarif.uris import UriResolver

    resolver = UriResolver(_chained_bases(5_000), None, dast=False)
    for n in range(5_000):
        resolver.resolve({"uri": "a", "uriBaseId": f"b{n}"})
    assert len(resolver._base_cache) == 4096
    assert max(len(prefix) for prefix, _, _ in resolver._base_cache.values()) <= 1025


def test_long_base_chains_stay_apart_and_ids_past_the_cache_still_resolve() -> None:
    results = [{"ruleId": "r", "locations": [_at("a", uriBaseId=f"b{n}")]} for n in range(5_000)]
    run = _run("x", results, originalUriBaseIds=_chained_bases(5_000))
    rows = _normalize(run).results
    assert len({row.fingerprint for row in rows}) == 5_000
    assert all(len(row.location_uri or "") == 1024 for row in rows)
