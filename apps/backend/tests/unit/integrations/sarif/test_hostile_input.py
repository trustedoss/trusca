# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The document is untrusted."""

from __future__ import annotations

import json
import random
from typing import Any

import pytest
from sqlalchemy import String

from integrations.sarif import NormalizedDocument, NormalizerLimits, SarifError, normalize_sarif
from integrations.sarif import normalizer as normalizer_module
from integrations.sarif import rules as rules_module
from models.security_check import (
    RAW_INPUTS_MAX_BYTES,
    TAGS_MAX_ITEMS,
    SecurityCheckResult,
    SecurityCheckRun,
)

from . import _fixtures as fx


def _document(results: list[object], rules: list[object] | None = None, name: str = "x") -> bytes:
    driver: dict[str, Any] = {"name": name}
    if rules is not None:
        driver["rules"] = rules
    return fx.encode(
        {"version": "2.1.0", "runs": [{"tool": {"driver": driver}, "results": results}]}
    )


def _code(data: bytes, limits: NormalizerLimits | None = None) -> str:
    with pytest.raises(SarifError) as caught:
        normalize_sarif(data, check_type="sast", limits=limits)
    return caught.value.code


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"", "not_json_object"),
        (b"[1]", "not_json_object"),
        (b'"x"', "not_json_object"),
        (b"\xff\xfe{}", "invalid_encoding"),
        (b"{", "invalid_json"),
        (b"{]", "invalid_json"),
        (b'{"a"}', "invalid_json"),
        (b'{"a":}', "invalid_json"),
        (b'{"a":1,}', "invalid_json"),
        (b'{"a":1 "b":2}', "invalid_json"),
        (b'{"a":NaN}', "invalid_json"),
        (b'{"a":' + b"9" * 5000 + b"}", "invalid_json"),
        (b'{"a":"unterminated', "invalid_json"),
        (b'{"version":"2.1.0","runs":[]} x', "invalid_json"),
        (b'{"version":"2.1.0","runs":[{},]}', "invalid_json"),
        (b"{}", "unsupported_version"),
        (b'{"version":"2.0.0","runs":[{"tool":{"driver":{"name":"x"}}}]}', "unsupported_version"),
        (b'{"version":"2.1.0"}', "invalid_structure"),
        (b'{"version":"2.1.0","runs":[]}', "invalid_structure"),
        (b'{"version":"2.1.0","runs":{}}', "invalid_structure"),
        (b'{"version":"2.1.0","runs":[1]}', "invalid_structure"),
        (b'{"version":"2.1.0","runs":[{}]}', "tool_name_missing"),
        (b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":7}}}]}', "tool_name_missing"),
        (_document([1]), "invalid_structure"),
        (_document([None]), "invalid_structure"),
        (_document([[]]), "invalid_structure"),
    ],
)
def test_broken_documents(data: bytes, code: str) -> None:
    assert _code(data) == code


def test_byte_order_mark_is_skipped() -> None:
    assert normalize_sarif(b"\xef\xbb\xbf" + _document([]), check_type="sast").results == ()


@pytest.mark.parametrize("depth", [65, 100_000])
def test_deep_nesting(depth: int) -> None:
    data = b'{"a":' + b"[" * depth + b"]" * depth + b"}"
    assert _code(data) == "nesting_too_deep"


def test_nesting_at_the_limit_and_brackets_inside_strings_are_fine() -> None:
    # object, runs array, run, results array, result, properties = 6 levels.
    value: object = "[{[{" * 100
    for _ in range(57):
        value = [value]
    document = _document([{"properties": {"a": value}}])
    assert len(normalize_sarif(document, check_type="sast").results) == 1


def test_value_budget() -> None:
    data = b'{"a":[' + b"1," * 100 + b"1]}"
    assert _code(data, NormalizerLimits(max_json_values=50)) == "resource_limit"


def test_document_byte_limit() -> None:
    assert _code(_document([]), NormalizerLimits(max_document_bytes=10)) == "resource_limit"


def test_run_limit() -> None:
    run = {"tool": {"driver": {"name": "x"}}, "results": []}
    ok = fx.encode({"version": "2.1.0", "runs": [run] * 20})
    assert normalize_sarif(ok, check_type="sast").results == ()
    assert _code(fx.encode({"version": "2.1.0", "runs": [run] * 21})) == "too_many_runs"


def test_mixed_tools_are_named_but_safely() -> None:
    runs = [
        {"tool": {"driver": {"name": name}}, "results": []}
        for name in ("Trivy", "gry\x00pe‮" + "z" * 1000)
    ]
    with pytest.raises(SarifError) as caught:
        normalize_sarif(fx.encode({"version": "2.1.0", "runs": runs}), check_type="sca")
    assert caught.value.code == "multiple_tool_families"
    assert "Trivy" in caught.value.message
    assert "\x00" not in caught.value.message and "‮" not in caught.value.message
    assert len(caught.value.message) < 400


def test_same_family_under_two_spellings_is_one_tool() -> None:
    runs = [{"tool": {"driver": {"name": name}}, "results": []} for name in ("ZAP", "OWASP ZAP")]
    document = normalize_sarif(fx.encode({"version": "2.1.0", "runs": runs}), check_type="dast")
    assert document.run.tool_family == "zap"


def test_unexpected_errors_are_wrapped_without_their_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*args: object) -> object:
        raise KeyError("planted-value")

    monkeypatch.setattr(normalizer_module, "_find_repeated", boom)
    with pytest.raises(SarifError) as caught:
        normalize_sarif(_document([]), check_type="sast")
    assert caught.value.code == "internal_error"
    assert "planted-value" not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


def test_memory_error_is_reported_as_a_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: object) -> object:
        raise MemoryError

    monkeypatch.setattr(normalizer_module, "_find_repeated", boom)
    assert _code(_document([])) == "resource_limit"


def _assert_fits_the_tables(document: NormalizedDocument) -> None:
    """Every output value is storable: lengths, characters, JSON caps."""
    for model, values in [(SecurityCheckRun, document.run.run_columns())] + [
        (SecurityCheckResult, row.result_columns()) for row in document.results
    ]:
        for name, value in values.items():
            column_type = model.__table__.columns[name].type
            if isinstance(column_type, String) and column_type.length and value is not None:
                assert isinstance(value, str), name
                assert len(value) <= column_type.length, name
            _assert_clean(value, name)
    for row in document.results:
        assert len(row.tags) <= TAGS_MAX_ITEMS
        if row.raw_inputs is not None:
            size = len(json.dumps(row.raw_inputs, ensure_ascii=False).encode())
            assert size <= RAW_INPUTS_MAX_BYTES
        assert not (row.secret_category and row.snippet_sha256)
        assert not (row.package_purl and row.package_ref)
    assert document.run.results_stored <= document.run.result_count


def _assert_clean(value: object, name: str) -> None:
    if isinstance(value, str):
        value.encode("utf-8")  # no lone surrogates
        allowed = "\n\t" if name == "message" else ""
        bad = [c for c in value if (ord(c) < 32 and c not in allowed) or c in "\x7f‮⁦"]
        # raw_inputs keeps no control characters either.
        assert not bad, (name, bad[:3])
    elif isinstance(value, list):
        for item in value:
            _assert_clean(item, name)
    elif isinstance(value, dict):
        for item in value.values():
            _assert_clean(item, name)


_NASTY = "\x00\x1b[31m‮⁦\ud800\r\n" + "é" * 3000 + "A" * 9000


def test_hostile_strings_everywhere_still_fit_the_tables() -> None:
    rule = {
        "id": _NASTY,
        "name": _NASTY,
        "helpUri": "https://example.com/" + _NASTY,
        "shortDescription": {"text": _NASTY},
        "defaultConfiguration": {"level": _NASTY},
        "properties": {
            "tags": [_NASTY + str(i) for i in range(100)],
            "security-severity": _NASTY,
            "purls": [f"pkg:npm/{_NASTY[:3000]}{i}@{i}" for i in range(500)],
        },
    }
    result = {
        "ruleId": _NASTY,
        "level": _NASTY,
        "kind": _NASTY,
        "baselineState": _NASTY,
        "message": {"text": _NASTY},
        "partialFingerprints": {"commitSha": _NASTY},
        "properties": {"tags": [_NASTY]},
        "webRequest": {"method": _NASTY},
        "locations": [
            {
                "message": {"text": f"{_NASTY}: {_NASTY}@{_NASTY}"},
                "physicalLocation": {
                    "artifactLocation": {"uri": _NASTY, "uriBaseId": _NASTY},
                    "region": {"startLine": 10**40, "endLine": 1.5, "snippet": {"text": _NASTY}},
                },
            }
        ],
    }
    for name in ("grype", "trivy", "checkov", "zap", "semgrep", "gitleaks", _NASTY):
        for gate in ("sca", "container", "iac", "dast", "sast", "secret_detection"):
            document = normalize_sarif(_document([result], [rule], name=name), check_type=gate)
            _assert_fits_the_tables(document)


_JUNK: tuple[object, ...] = (
    None,
    True,
    False,
    0,
    -1,
    2**64,
    1.5,
    1e308,
    "",
    "x",
    _NASTY,
    [],
    {},
    [None],
    [[]],
    [{}],
    {"uri": 5},
    {"text": []},
    {"index": 10**20},
)


def _paths(node: object, prefix: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
    found: list[tuple[object, ...]] = []
    items: list[tuple[object, object]] = []
    if isinstance(node, dict):
        items = list(node.items())
    elif isinstance(node, list):
        items = list(enumerate(node[:2]))
    for key, child in items:
        found.append((*prefix, key))
        found.extend(_paths(child, (*prefix, key)))
    return found


def _small(name: str) -> dict[str, Any]:
    document = fx.load(name)
    run = document["runs"][0]
    run["results"] = run["results"][:3]
    driver = run["tool"]["driver"]
    wanted = {result["ruleId"] for result in run["results"]}
    driver["rules"] = [rule for rule in driver["rules"] if rule["id"] in wanted]
    # Keep results pointing by index too, so that a descriptor of the wrong
    # type is actually looked up.
    position = {rule["id"]: index for index, rule in enumerate(driver["rules"])}
    for result in run["results"]:
        result["ruleIndex"] = position[result["ruleId"]]
    return document


@pytest.mark.parametrize("descriptor", [5, None, "x", [1]])
def test_an_indexed_rule_descriptor_of_the_wrong_type(descriptor: object) -> None:
    result = {"ruleIndex": 0, "ruleId": "r"}
    document = _document([result, {"ruleIndex": 0}], [descriptor])
    rows = normalize_sarif(document, check_type="sast").results
    assert {row.rule_id for row in rows} == {"r", ""}


@pytest.mark.parametrize(
    "name", [fx.SEMGREP, fx.GRYPE_CVE, fx.TRIVY_FS, fx.ZAP, fx.CHECKOV, fx.GITLEAKS_SWAP]
)
def test_wrong_types_at_any_path_never_raise_anything_else(name: str) -> None:
    """Replace each node of a real document with values of the wrong shape."""
    original = _small(name)
    if name == fx.SEMGREP:
        original["runs"][0]["artifacts"] = [{"location": {"uri": "a"}}]
        original["runs"][0]["originalUriBaseIds"] = {"%SRCROOT%": {"uri": "a/"}}
    chooser = random.Random(1234)  # noqa: S311 - deterministic test data
    outcomes = {"ok": 0, "error": 0}
    paths = _paths(original)
    for path in paths:
        for junk in chooser.sample(_JUNK, 6):
            document = json.loads(json.dumps(original))
            target = document
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = junk
            try:
                result = normalize_sarif(fx.encode(document), check_type=fx.ALL_FIXTURES[name])
            except SarifError as exc:
                assert exc.code != "internal_error", (path, junk, exc.message)
                outcomes["error"] += 1
            else:
                _assert_fits_the_tables(result)
                outcomes["ok"] += 1
    assert outcomes["ok"] > len(paths) and outcomes["error"] > 0


def test_random_truncation_never_raises_anything_else() -> None:
    data = fx.encode(_small(fx.SEMGREP))
    for end in range(0, len(data), 97):
        with pytest.raises(SarifError) as caught:
            normalize_sarif(data[:end], check_type="sast")
        assert caught.value.code != "internal_error"


@pytest.mark.parametrize(
    ("function", "rule_properties"),
    [
        ("secret_markers", {"tags": ["a"] * 50}),
        ("normalize_purl", {"purls": ["pkg:npm/a@1"]}),
        ("clean_tags", {"tags": ["a"] * 50}),
    ],
)
def test_rule_derived_values_are_computed_once_not_per_result(
    monkeypatch: pytest.MonkeyPatch, function: str, rule_properties: dict[str, object]
) -> None:
    """A document picks the rule size and the result count: no product of both."""
    calls: list[int] = []
    real = getattr(rules_module, function)

    def counting(value: Any) -> Any:
        calls.append(1)
        return real(value)

    monkeypatch.setattr(rules_module, function, counting)
    results: list[object] = [
        {"ruleId": "r", "locations": [{"physicalLocation": {"region": {"startLine": i}}}]}
        for i in range(1, 201)
    ]
    document = _document(results, [{"id": "r", "properties": rule_properties}], name="grype")
    assert normalize_sarif(document, check_type="sca").run.result_count == 200
    assert len(calls) == 1


def _over_only_when_rendered_with_spaces(entries: int = 100) -> list[str]:
    """Purls whose compact JSON fits 4096 bytes and whose spaced form does not."""
    for size in range(15, 40):
        purls = [f"{i:0{size}d}" for i in range(entries)]
        value = {"purl": purls}
        compact = len(json.dumps(value, separators=(",", ":")))
        if compact <= RAW_INPUTS_MAX_BYTES < len(json.dumps(value)):
            return purls
    raise AssertionError("no such size")


# Two layers keep ``raw_inputs`` within the column: the per-rule value and the
# per-row fit. Each hides the other end to end, so each is asserted alone.
def test_rule_purl_input_is_measured_as_postgresql_renders_it() -> None:
    purls = _over_only_when_rendered_with_spaces()
    assert rules_module.RuleInfo({"properties": {"purls": purls}}).raw_purl_input is None
    fitting = rules_module.RuleInfo({"properties": {"purls": purls[:50]}})
    assert fitting.raw_purl_input == purls[:50]


def test_row_raw_inputs_fit_is_measured_as_postgresql_renders_it() -> None:
    purls = _over_only_when_rendered_with_spaces()
    assert normalizer_module._fit_raw_inputs({"purl": purls}) is None
    # A value that does not fit is dropped alone; the others stay.
    assert normalizer_module._fit_raw_inputs({"a": "x", "purl": purls, "b": "y"}) == {
        "a": "x",
        "b": "y",
    }
