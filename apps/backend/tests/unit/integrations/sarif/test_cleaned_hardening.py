# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a hostile document can make the cleaned copy cost, raise or keep.

Four properties, over documents built to break each:

* the output stays within a small multiple of the input;
* work per result does not grow with a value many results share;
* whatever the normalizer accepts, the cleaner accepts;
* no credential survives in any URI the copy keeps.

Measurements of size, time and memory, and the sweep over odd values, run in an
untraced interpreter (:mod:`._untraced`): CI's coverage tracer slows them
several times over and distorts the ratios.
"""

from __future__ import annotations

import copy
import io
import json
import random
import time
import tracemalloc
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from integrations.sarif import SarifError, normalize_sarif
from integrations.sarif.cleaned import write_cleaned_sarif

from . import _fixtures as fx
from ._untraced import tracer, untraced

KIB = 1024
MIB = 1024 * 1024
#: The ceiling the cleaner enforces: twice the input, never under the floor.
MAX_RATIO = 2.0
FLOOR = MIB


def cleaned_bytes(data: bytes, gate: str) -> bytes:
    out = io.BytesIO()
    write_cleaned_sarif(data, out, check_type=gate)
    return out.getvalue()


def _doc(
    results: list[Any],
    *,
    tool: str = "semgrep",
    rules: list[Any] | None = None,
    **run: Any,
) -> dict[str, Any]:
    driver: dict[str, Any] = {"name": tool}
    if rules is not None:
        driver["rules"] = rules
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results, **run}],
    }


def _raw(document: Any) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode()


# ---------------------------------------------------------------------------
# H1: output size
# ---------------------------------------------------------------------------

LONG = "d" * 2000


def _shared_description(tool: str, gate: str, count: int) -> tuple[bytes, str]:
    rule = {"id": "r", "shortDescription": {"text": LONG}, "properties": {"tags": []}}
    if gate != "sca":
        rule["properties"] = {"tags": ["secret"]}
    result = {"ruleId": "r", "message": {"text": "m"}}
    return _raw(_doc([result] * count, tool=tool, rules=[rule])), gate


#: Each is large enough that a copy growing by a few dozen bytes per item would
#: pass both the 1 MiB floor and twice its input.
AMPLIFIERS: dict[str, Callable[[], tuple[bytes, str]]] = {
    "secret-results-sharing-a-long-description": lambda: _shared_description(
        "semgrep", "sast", 4_000
    ),
    "grype-results-sharing-a-long-description": lambda: _shared_description(
        "grype", "sca", 4_000
    ),
    "grype-results-without-a-message": lambda: (
        _raw(_doc([{}] * 50_000, tool="grype")),
        "sca",
    ),
    "secret-results-without-a-message": lambda: (
        _raw(_doc([{}] * 50_000, tool="gitleaks")),
        "sast",
    ),
    "secret-result-of-empty-locations": lambda: (
        _raw(_doc([{"locations": [0] * 175_000}], tool="gitleaks")),
        "sast",
    ),
    "secret-result-of-bare-location-objects": lambda: (
        _raw(_doc([{"locations": [{}] * 125_000}], tool="gitleaks")),
        "sast",
    ),
    "secret-result-of-empty-suppressions": lambda: (
        _raw(_doc([{"suppressions": [{}] * 125_000}], tool="gitleaks")),
        "sast",
    ),
    "empty-notifications": lambda: (
        _raw(_doc([], invocations=[{"toolExecutionNotifications": [{}] * 125_000}])),
        "sast",
    ),
    "non-object-notifications": lambda: (
        _raw(_doc([], invocations=[{"toolExecutionNotifications": [0] * 175_000}])),
        "sast",
    ),
    "non-object-invocations": lambda: (_raw(_doc([], invocations=[0] * 175_000)), "sast"),
}


def _sizes(data: bytes, gate: str) -> dict[str, Any]:
    """The input's size, and the copy's or the code it was refused with."""
    assert normalize_sarif(data, check_type=gate)
    try:
        size = len(cleaned_bytes(data, gate))
    except SarifError as exc:
        return {"input": len(data), "size": None, "refused": exc.code}
    return {"input": len(data), "size": size, "refused": None}


def _amplified(name: str) -> dict[str, Any]:
    return _sizes(*AMPLIFIERS[name]())


@pytest.mark.parametrize("name", sorted(AMPLIFIERS))
def test_the_copy_never_outgrows_its_input_by_more_than_the_ratio(name) -> None:
    found = untraced(_amplified, name)

    assert found["refused"] is None, f"{found['input']} bytes refused: {found['refused']}"
    assert found["size"] <= max(FLOOR, MAX_RATIO * found["input"]), found


def test_exceeding_the_ceiling_is_a_document_failure(monkeypatch) -> None:
    """Numbers are the one thing re-encoding can lengthen: ``1e15`` becomes
    ``1000000000000000.0``."""
    numbers = ",".join(["1e15"] * 400_000)
    data = (
        '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[],'
        '"artifacts":[' + numbers + "]}]}"
    ).encode()
    assert normalize_sarif(data, check_type="sast")
    written = io.BytesIO()

    with pytest.raises(SarifError) as refused:
        write_cleaned_sarif(data, written, check_type="sast")

    assert refused.value.code == "resource_limit"
    assert len(written.getvalue()) <= MAX_RATIO * len(data)


def test_the_ceiling_has_an_absolute_maximum() -> None:
    from integrations.sarif.cleaned import cleaned_output_limit

    assert cleaned_output_limit(10) == FLOOR
    assert cleaned_output_limit(10 * MIB) == 20 * MIB
    assert cleaned_output_limit(64 * MIB) == 128 * MIB
    # The largest document the configuration allows still fits unchanged.
    assert cleaned_output_limit(256 * MIB) == cleaned_output_limit(10_000 * MIB)
    assert 256 * MIB <= cleaned_output_limit(10_000 * MIB) <= 260 * MIB


@pytest.mark.parametrize(
    ("name", "gate"),
    sorted((n, g) for n, g in fx.ALL_FIXTURES.items() if g != "secret_detection"),
)
def test_recorded_outputs_are_far_inside_the_ceiling(name, gate) -> None:
    data = (fx.FIXTURES / name).read_bytes()

    size = len(cleaned_bytes(data, gate))

    assert size <= 1.1 * len(data), size / len(data)


def _compact(tool: str, gate: str) -> dict[str, Any]:
    rule = {"id": "r", "name": "Secret", "shortDescription": {"text": LONG}}
    results = [
        {
            "ruleId": "r",
            "message": {"text": "x"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"f{i}"}}}],
        }
        for i in range(15_000)
    ]
    return _sizes(_raw(_doc(results, tool=tool, rules=[rule])), gate)


@pytest.mark.parametrize(
    ("tool", "gate"),
    [("gitleaks", "sast"), ("grype", "sca"), ("trivy", "container")],
)
def test_the_most_compact_legitimate_results_fit(tool, gate) -> None:
    """The case where the replacement message weighs most: many results holding
    little besides an id, a message and one location."""
    found = untraced(_compact, tool, gate)

    assert found["input"] > FLOOR, "the precondition: the ratio decides, not the floor"
    assert found["refused"] is None, found
    assert found["size"] <= 1.5 * found["input"], found


# ---------------------------------------------------------------------------
# H2: work per result against a shared document-sized value
# ---------------------------------------------------------------------------


def _best_of(runs: int, work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - started)
    return best


def _huge(unit: str) -> str:
    return unit * (2 * MIB // len(unit))


def _by_index(rules: list[Any], results: int, index: int, tool: str) -> bytes:
    result = {"ruleIndex": index, "message": {"text": "m"}}
    return _raw(_doc([result] * results, tool=tool, rules=rules))


SHARED: dict[str, Callable[[int], tuple[bytes, str]]] = {
    "secret-rule-id-of-slashes": lambda n: (
        _by_index([{"id": _huge("a/")}], n, 0, "gitleaks"),
        "sast",
    ),
    "secret-rule-id-with-few-slashes": lambda n: (
        _by_index([{"id": _huge("a") + "/b" * 30}], n, 0, "gitleaks"),
        "sast",
    ),
    "two-rules-with-the-same-huge-id": lambda n: (
        _by_index([{"id": _huge("a")}, {"id": _huge("a")}], n, 1, "gitleaks"),
        "sast",
    ),
    "huge-tag-list": lambda n: (
        _by_index(
            [{"id": "r", "properties": {"tags": ["t"] * 200_000 + ["secret"]}}], n, 0, "x"
        ),
        "sast",
    ),
    "huge-descriptions": lambda n: (
        _by_index(
            [{"id": "r", "name": "Secret", "shortDescription": {"text": _huge("d")}}],
            n,
            0,
            "grype",
        ),
        "sca",
    ),
    "huge-uri-base": lambda n: (
        _raw(
            _doc(
                [
                    {
                        "ruleId": "r",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "f", "uriBaseId": "R"}
                                }
                            }
                        ],
                    }
                ]
                * n,
                originalUriBaseIds={"R": {"uri": "file:///" + _huge("a") + "/"}},
            )
        ),
        "sast",
    ),
}


def _shared_timings(name: str, step: str) -> list[float]:
    """Seconds for one result and for 300, over the same shared value."""
    one, gate = SHARED[name](1)
    many, _ = SHARED[name](300)

    def work(data: bytes) -> Callable[[], object]:
        if step == "normalize":
            return lambda: normalize_sarif(data, check_type=gate)
        return lambda: cleaned_bytes(data, gate)

    return [_best_of(3, work(one)), _best_of(3, work(many))]


@pytest.mark.parametrize("step", ["normalize", "clean"])
@pytest.mark.parametrize("name", sorted(SHARED))
def test_work_per_result_does_not_grow_with_a_shared_value(name, step) -> None:
    """A ratio, not a time bound: 300 results over a 2 MB shared value cost
    about what one result does, because that value is read once."""
    base, scaled = untraced(_shared_timings, name, step)

    assert scaled < 4 * base + 0.05, (base, scaled, scaled / base)


def test_descriptors_with_one_id_share_one_string() -> None:
    """Below what the timing test can see: looking a result's id up must not
    compare two equal copies of a long id, once per result."""
    from integrations.sarif.rules import RuleIndex

    tool = json.loads(
        json.dumps(
            {
                "driver": {"name": "t", "rules": [{"id": "x" * 100}, {"id": "x" * 100}]},
                "extensions": [{"rules": [{"id": "x" * 100}]}],
            }
        )
    )
    def listed() -> list[str]:
        rules = tool["driver"]["rules"] + tool["extensions"][0]["rules"]
        return [rule["id"] for rule in rules]

    assert len({id(value) for value in listed()}) == 3, "the precondition: three copies"

    index = RuleIndex(tool)

    assert len({id(value) for value in listed()}) == 1
    for result in (
        {"ruleIndex": 1},
        {"rule": {"index": 0, "toolComponent": {"index": 0}}},
    ):
        assert index.lookup(result)[0].raw is listed()[0]


def _allocation_peak(work: Callable[[], object]) -> int:
    tracemalloc.start()
    try:
        work()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def _rule_peaks(tool: str, descriptor: str) -> list[int]:
    """``[normalizer, cleaner]`` allocation peaks."""
    rules: list[Any] = []
    for number in range(100_000):
        if descriptor == "plain":
            rules.append({})
        elif descriptor == "with-id":
            rules.append({"id": f"{number:x}"})
        else:
            rules.append({"id": f"{number:x}", "properties": {"tags": ["secret"]}})
    data = _raw(_doc([], tool=tool, rules=rules))
    del rules
    discard = _Discard()

    normalizer = _allocation_peak(lambda: normalize_sarif(data, check_type="sast"))
    cleaner = _allocation_peak(lambda: write_cleaned_sarif(data, discard, check_type="sast"))
    return [normalizer, cleaner]


@pytest.mark.parametrize(
    ("tool", "descriptor"),
    [
        ("x", "plain"),
        ("x", "with-id"),
        ("gitleaks", "with-id"),
        ("semgrep", "with-id"),
        ("x", "secret-tag"),
    ],
)
def test_rules_nobody_refers_to_do_not_multiply_the_memory(tool, descriptor) -> None:
    """Every descriptor is classified, results or not. Doing so must not keep
    something per descriptor: the normalizer does not, and the worker's memory
    limit is sized from its peak."""
    normalizer, cleaner = untraced(_rule_peaks, tool, descriptor)

    assert cleaner < 1.25 * normalizer, (cleaner, normalizer, cleaner / normalizer)


_ONE = {"physicalLocation": {"artifactLocation": {"uri": "a"}, "region": {"startLine": 1}}}
_NOTICE = {"message": {"text": "m"}}

MANY_OF_ONE_THING: dict[str, Callable[[], tuple[bytes, str]]] = {
    "notifications-of-one-invocation": lambda: (
        _raw(_doc([], invocations=[{"toolExecutionNotifications": [_NOTICE] * 60_000}])),
        "sast",
    ),
    "invocations": lambda: (_raw(_doc([], invocations=[{"exitCode": 1}] * 60_000)), "sast"),
    "artifacts": lambda: (
        _raw(_doc([], artifacts=[{"location": {"uri": "a"}}] * 60_000)),
        "sast",
    ),
    "locations-of-one-secret-result": lambda: (
        _raw(_doc([{"locations": [_ONE] * 32_000}], tool="gitleaks")),
        "sast",
    ),
    "extension-rules": lambda: (
        _raw(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {"name": "x"},
                            "extensions": [{"rules": [{"name": "n"}] * 60_000}],
                        },
                        "results": [],
                    }
                ],
            }
        ),
        "sast",
    ),
}


def _many_peaks(name: str) -> list[int]:
    """``[normalizer, cleaner]`` allocation peaks."""
    data, gate = MANY_OF_ONE_THING[name]()
    discard = _Discard()

    normalizer = _allocation_peak(lambda: normalize_sarif(data, check_type=gate))
    cleaner = _allocation_peak(lambda: write_cleaned_sarif(data, discard, check_type=gate))
    return [normalizer, cleaner]


@pytest.mark.parametrize("name", sorted(MANY_OF_ONE_THING))
def test_many_of_one_thing_do_not_double_the_memory(name) -> None:
    normalizer, cleaner = untraced(_many_peaks, name)

    # Measured at 1.00 to 1.01. Allocation counts do not depend on the machine's
    # load, and encoding whole members in one piece costs 1.18 to 1.23.
    assert cleaner < 1.1 * normalizer, (cleaner, normalizer, cleaner / normalizer)


class _Discard:
    """A writer that keeps nothing, so only the cleaner's own memory counts."""

    def write(self, data: bytes) -> None:
        return None


# ---------------------------------------------------------------------------
# M1: whatever the normalizer accepts
# ---------------------------------------------------------------------------

#: Written into the text after encoding: ``json.dumps`` cannot produce it.
_INFINITE = "__INFINITE__"

WEIRD: list[Any] = [
    None,
    True,
    0,
    -1,
    10**40,
    1.5,
    _INFINITE,
    "",
    "x" * 300,
    "\ud800",
    "a/b/c",
    [],
    [1],
    [[1]],
    [{}],
    {},
    {"index": "x"},
    {"id": [1]},
    {"text": _INFINITE},
]


def _template(secret: bool) -> dict[str, Any]:
    """A document using every member the cleaner copies or rewrites."""
    rule = {
        "id": "rule/variant",
        "name": "n",
        "guid": "g",
        "helpUri": "https://h/x",
        "shortDescription": {"text": "s"},
        "fullDescription": {"text": "f"},
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["secret" if secret else "plain"],
            "security-severity": "7.0",
            "purls": ["pkg:npm/a@1"],
        },
    }
    location = {
        "message": {"text": "lm"},
        "logicalLocations": [{"name": "n"}],
        "properties": {"attack": "a"},
        "physicalLocation": {
            "artifactLocation": {"uri": "a.py", "uriBaseId": "R", "index": 0},
            "region": {"startLine": 1, "endLine": 2, "snippet": {"text": "s"}},
        },
    }
    result = {
        "ruleId": "rule/variant",
        "ruleIndex": 0,
        "rule": {"id": "rule/variant", "index": 0, "toolComponent": {"index": 0}},
        "level": "error",
        "kind": "fail",
        "baselineState": "new",
        "guid": "g",
        "correlationGuid": "g",
        "message": {"text": "m", "id": "default", "arguments": ["a"]},
        "locations": [location],
        "relatedLocations": [location],
        "suppressions": [{"kind": "inSource", "status": "accepted"}],
        "partialFingerprints": {"commitSha": "abc123"},
        "properties": {"security-severity": 7.0, "tags": ["t"]},
        "workItemUris": ["https://w/1"],
    }
    run = {
        "tool": {
            "driver": {"name": "semgrep", "version": "1", "rules": [rule]},
            "extensions": [{"name": "e", "rules": [copy.deepcopy(rule)]}],
        },
        "results": [result],
        "invocations": [
            {
                "executionSuccessful": True,
                "exitCode": 0,
                "startTimeUtc": "2026-01-01T00:00:00Z",
                "toolExecutionNotifications": [
                    {
                        "level": "warning",
                        "descriptor": {"id": "d", "index": 0},
                        "message": {"text": "m"},
                        "locations": [location],
                        "timeUtc": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        ],
        "conversion": {"tool": {"driver": {"name": "c"}}, "invocation": {}},
        "artifacts": [{"location": {"uri": "a.py"}, "length": 1}],
        "originalUriBaseIds": {"R": {"uri": "file:///r/"}},
        "versionControlProvenance": [{"repositoryUri": "https://r/x"}],
        "logicalLocations": [{"name": "n"}],
        "properties": {"p": 1},
    }
    return {"version": "2.1.0", "runs": [run]}


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    items: Any = []
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list):
        items = enumerate(value)
    for key, item in items:
        yield (*prefix, key)
        yield from _paths(item, (*prefix, key))


def _replace(document: Any, path: tuple[Any, ...], value: Any) -> None:
    for key in path[:-1]:
        document = document[key]
    document[path[-1]] = copy.deepcopy(value)


def _encode_weird(document: Any) -> bytes:
    return json.dumps(document).replace(f'"{_INFINITE}"', "1e999").encode()


def _check_differential(data: bytes, gate: str, label: str) -> bool:
    """True when the normalizer accepted the document (so it was compared)."""
    try:
        normalize_sarif(data, check_type=gate)
    except SarifError:
        return False
    try:
        out = cleaned_bytes(data, gate)
    except Exception as exc:  # noqa: BLE001 - the assertion is that none escapes
        raise AssertionError(f"{label}: normalized but not cleaned: {exc!r}") from exc
    json.loads(out.decode("utf-8"), parse_constant=_no_constant)
    assert len(out) <= max(FLOOR, MAX_RATIO * len(data)), label
    return True


def _no_constant(name: str) -> None:
    raise AssertionError(f"the copy holds {name}")


def _odd_value_sweep(tool: str, secret: bool) -> list[int]:
    """``[documents the normalizer took, documents tried]``. Fails on the first
    one the cleaner does not handle."""
    gate = {"grype": "sca", "zap": "dast", "trivy": "container", "checkov": "iac"}.get(
        tool, "sast"
    )
    template = _template(secret)
    template["runs"][0]["tool"]["driver"]["name"] = tool
    compared = total = 0
    for path in list(_paths(template)):
        for number, value in enumerate(WEIRD):
            document = copy.deepcopy(template)
            _replace(document, path, value)
            total += 1
            compared += _check_differential(
                _encode_weird(document), gate, f"{path} = WEIRD[{number}]"
            )
    return [compared, total]


@pytest.mark.parametrize("tool", ["semgrep", "grype", "zap", "trivy", "checkov"])
@pytest.mark.parametrize("secret", [False, True])
def test_every_member_replaced_by_every_odd_value(tool, secret) -> None:
    compared, total = untraced(_odd_value_sweep, tool, secret)

    # Most mutations leave a document the normalizer takes.
    assert total > 1000 and compared > total * 0.9, (compared, total)


def test_odd_values_at_the_cleaners_branches_in_this_interpreter() -> None:
    """A few documents of the sweep above, run here as well: its child process
    is not counted by coverage."""
    result = ("runs", 0, "results", 0)
    rule = ("runs", 0, "tool", "driver", "rules", 0)
    cases: list[tuple[tuple[Any, ...], Any]] = [
        ((*result, "properties", "security-severity"), _INFINITE),
        ((*result, "properties", "security-severity"), "9" * 300),
        ((*result, "properties", "security-severity"), True),
        ((*result, "workItemUris"), [[1], "https://w/1"]),
        ((*result, "message"), {"id": "not-in-the-table"}),
        ((*rule, "id"), "a/" * 100),
        ((*rule, "id"), [1]),
    ]
    for secret in (False, True):
        for path, value in cases:
            document = _template(secret)
            if path[-1] == "message":
                _replace(document, (*rule, "messageStrings"), {"other": {"text": "t"}})
            _replace(document, path, value)
            assert _check_differential(_encode_weird(document), "sast", f"{path}")


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_random_mutations_of_recorded_outputs(name) -> None:
    gate = fx.ALL_FIXTURES[name]
    if gate == "secret_detection":
        gate = "sast"  # the same document uploaded to a gate that keeps a copy
    original = fx.load(name)
    run = original["runs"][0]
    # A few results and rules are enough, and keep the test fast.
    run["results"] = run.get("results", [])[:3]
    driver = run["tool"]["driver"]
    if "rules" in driver:
        used = {r.get("ruleId") for r in run["results"]}
        driver["rules"] = [r for r in driver["rules"] if r.get("id") in used][:3] or driver[
            "rules"
        ][:2]
        for result in run["results"]:
            result.pop("ruleIndex", None)
    paths = list(_paths(original))
    chooser = random.Random(name)
    for iteration in range(250):
        document = copy.deepcopy(original)
        for _ in range(chooser.randint(1, 3)):
            path = chooser.choice(paths)
            try:
                _replace(document, path, chooser.choice(WEIRD))
            except (KeyError, IndexError, TypeError):
                continue  # an earlier replacement removed this path
        _check_differential(_encode_weird(document), gate, f"{name} #{iteration}")


@pytest.mark.parametrize(
    "error", [TypeError, ValueError, KeyError, RecursionError, AssertionError, MemoryError]
)
def test_what_the_cleaner_did_not_expect_is_reported_as_its_own_fault(
    monkeypatch, error
) -> None:
    import integrations.sarif.cleaned as cleaned

    def defect(*_args: Any, **_kwargs: Any) -> Any:
        raise error("sensitive-value")

    monkeypatch.setattr(cleaned, "_write_run", defect)

    with pytest.raises(SarifError) as raised:
        cleaned_bytes((fx.FIXTURES / fx.SEMGREP).read_bytes(), "sast")

    assert raised.value.code == "internal_error"
    assert "sensitive-value" not in raised.value.message


# ---------------------------------------------------------------------------
# M3: credentials in URIs
# ---------------------------------------------------------------------------

PASSWORD = "PWsecret9"
TOKEN = "TOKENsecret9"

#: ``(uri, text that must be gone)``
CREDENTIAL_URIS = [
    (f"https://user:{PASSWORD}@host.example/x", PASSWORD),
    (f"https:/user:{PASSWORD}@host.example/x", PASSWORD),
    (f"https:\\\\user:{PASSWORD}@host.example\\x", PASSWORD),
    (f"user:{PASSWORD}@host.example/x", PASSWORD),
    (f"./user:{PASSWORD}@host.example/x", PASSWORD),
    (f"//user:{PASSWORD}@host.example/x", PASSWORD),
    (f"file://user:{PASSWORD}@host.example/x", PASSWORD),
    (f"  ./https://user:{PASSWORD}@host.example/x", PASSWORD),
    (f"https://{PASSWORD}@host.example/x", PASSWORD),
    (f"https://host.example/x?private_token={TOKEN}", TOKEN),
    (f"https://host.example/x#access_token={TOKEN}", TOKEN),
    (f"./https://host.example/x?token={TOKEN}", TOKEN),
    (f"//host.example/x?token={TOKEN}", TOKEN),
    (f"/https://host.example/x?token={TOKEN}", TOKEN),
    # Only turning backslashes into slashes finds these.
    (f"https:\\\\host.example\\x?token={TOKEN}", TOKEN),
    (f"\\\\{PASSWORD}@host.example\\x", PASSWORD),
    # One slash: clients read a web URL either way.
    (f"https:/host.example/x?token={TOKEN}", TOKEN),
    (f"./HTTP:/host.example/x#access_token={TOKEN}", TOKEN),
    (f"https:/user:{PASSWORD}@host.example/x?token={TOKEN}", TOKEN),
]


def _everywhere(uri: str) -> dict[str, Any]:
    """The URI in every kind of place that holds one."""
    location = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
    return _doc(
        [
            {
                "ruleId": "plain",
                "message": {"text": "m"},
                "locations": [location],
                "relatedLocations": [location],
                "workItemUris": [uri, uri],
                "hostedViewerUri": uri,
            },
            {"ruleId": "key/secrets/x", "message": {"text": "m"}, "locations": [location]},
        ],
        rules=[{"id": "plain", "helpUri": uri}],
        artifacts=[{"location": {"uri": uri}}],
        versionControlProvenance=[{"repositoryUri": uri, "mappedTo": {"uri": uri}}],
        invocations=[
            {"toolExecutionNotifications": [{"locations": [location], "message": {"text": "m"}}]}
        ],
        conversion={
            "tool": {"driver": {"name": "c", "informationUri": uri, "downloadUri": uri}},
            "analysisToolLogFiles": [{"uri": uri}],
        },
    )


@pytest.mark.parametrize("gate", ["sast", "dast"])
@pytest.mark.parametrize(("uri", "secret"), CREDENTIAL_URIS)
def test_no_credential_survives_in_any_uri(uri, secret, gate) -> None:
    text = cleaned_bytes(_raw(_everywhere(uri)), gate).decode()

    assert secret not in text, [m.start() for m in __import__("re").finditer(secret, text)]


@pytest.mark.parametrize(
    ("uri", "kept"),
    [
        ("src/a.py", "src/a.py"),
        ("./src/a.py", "./src/a.py"),
        ("/abs/a.py", "/abs/a.py"),
        ("src/what?.py", "src/what?.py"),
        ("file:///home/r/a#b.py", "file:///home/r/a#b.py"),
        ("node_modules/@scope/pkg/i.js", "node_modules/@scope/pkg/i.js"),
        ("https://host.example/a/b", "https://host.example/a/b"),
    ],
)
def test_ordinary_paths_are_left_as_they_were(uri, kept) -> None:
    cleaned = json.loads(cleaned_bytes(_raw(_everywhere(uri)), "sast"))

    result = cleaned["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == kept


# ---------------------------------------------------------------------------
# Allow lists
# ---------------------------------------------------------------------------

CANARY = "CANARY-91c2"


def test_invocations_and_notifications_keep_only_listed_members() -> None:
    free = {"text": CANARY}
    notification = {
        "level": "warning",
        "descriptor": {"id": "parse-error", "index": 2, "name": CANARY},
        "associatedRule": {"id": "r"},
        "message": {"text": CANARY},
        "timeUtc": "2026-01-01T00:00:00Z",
        "locations": [
            {
                "message": free,
                "logicalLocations": [{"name": CANARY}],
                "annotations": [{"message": free}],
                "physicalLocation": {
                    "artifactLocation": {"uri": "a.py", "description": free},
                    "region": {"startLine": 3, "message": free},
                },
            }
        ],
        "relatedLocations": [{"message": free}],
        "exception": {"message": CANARY},
        "properties": {"x": CANARY},
        "madeUp": CANARY,
    }
    invocation = {
        "executionSuccessful": False,
        "exitCode": 2,
        "startTimeUtc": "2026-01-01T00:00:00Z",
        "endTimeUtc": CANARY,
        "processStartFailureMessage": CANARY,
        "exitCodeDescription": CANARY,
        "exitSignalName": CANARY,
        "ruleConfigurationOverrides": [{"configuration": {"parameters": {"x": CANARY}}}],
        "notificationConfigurationOverrides": [{"configuration": {"x": CANARY}}],
        "madeUp": CANARY,
        "toolExecutionNotifications": [notification],
        "toolConfigurationNotifications": [notification],
    }
    document = _doc(
        [],
        invocations=[invocation],
        conversion={"tool": {"driver": {"name": "c"}}, "invocation": invocation},
        artifacts=[
            {"location": {"uri": "a.py"}, "description": free, "properties": {"x": CANARY}}
        ],
        properties={"x": CANARY},
    )

    text = cleaned_bytes(_raw(document), "sast").decode()

    assert CANARY not in text
    run = json.loads(text)["runs"][0]
    [kept] = run["invocations"]
    assert kept["executionSuccessful"] is False and kept["exitCode"] == 2
    assert kept["startTimeUtc"] == "2026-01-01T00:00:00Z"
    [notice] = kept["toolExecutionNotifications"]
    assert notice["message"] == {"text": "removed"}
    assert (notice["level"], notice["descriptor"]) == ("warning", {"id": "parse-error", "index": 2})
    assert notice["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}
    ]
    assert run["artifacts"] == [{"location": {"uri": "a.py"}}]
    assert "properties" not in run


@pytest.mark.parametrize("member", ["level", "kind", "baselineState", "guid", "correlationGuid"])
def test_a_secret_result_keeps_only_values_of_the_vocabulary(member) -> None:
    document = _doc([{"ruleId": "r", member: CANARY}], tool="gitleaks")

    assert CANARY not in cleaned_bytes(_raw(document), "sast").decode()


@pytest.mark.parametrize("member", ["kind", "status"])
def test_a_secret_suppression_keeps_only_values_of_the_vocabulary(member) -> None:
    document = _doc([{"ruleId": "r", "suppressions": [{member: CANARY}]}], tool="gitleaks")

    assert CANARY not in cleaned_bytes(_raw(document), "sast").decode()


def test_valid_vocabulary_values_of_a_secret_result_are_kept() -> None:
    original = {
        "ruleId": "r",
        "level": "warning",
        "kind": "review",
        "baselineState": "unchanged",
        "guid": "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
        "suppressions": [{"kind": "external", "status": "underReview"}],
        "properties": {"security-severity": "9.5"},
    }

    kept = json.loads(cleaned_bytes(_raw(_doc([original], tool="gitleaks")), "sast"))

    [result] = kept["runs"][0]["results"]
    assert {k: result[k] for k in original} == original


@pytest.mark.parametrize(
    ("tool", "rule"),
    [
        ("trivy", {"id": "stripe", "name": "Secret"}),
        ("semgrep", {"id": "a.secrets.b"}),
        ("semgrep", {"id": "r", "properties": {"tags": ["CWE-798: x"]}}),
        ("checkov", {"id": "CKV_SECRET_2"}),
        ("gitleaks", {"id": "anything"}),
        ("x", {"id": "r", "properties": {"tags": ["secret"]}}),
        ("x", {"id": "parent/variant"}),
    ],
)
@pytest.mark.parametrize("where", ["driver", "extension"])
def test_a_secret_rule_without_results_loses_its_free_text(tool, rule, where) -> None:
    quoted = {"text": CANARY, "markdown": CANARY}
    described = {
        **rule,
        "shortDescription": {"text": "A key"},
        "fullDescription": quoted,
        "help": quoted,
        "messageStrings": {"default": quoted},
        "helpUri": f"https://h.example/{CANARY}",
        "properties": {**rule.get("properties", {}), "solution": quoted},
    }
    rules = [described]
    if rule["id"] == "parent/variant":
        # Secret only because its parent id is.
        rules.append({"id": "parent", "properties": {"tags": ["secret"]}})
    document = _doc([], tool=tool, rules=rules if where == "driver" else [])
    if where == "extension":
        document["runs"][0]["tool"]["extensions"] = [{"name": "e", "rules": rules}]

    cleaned = json.loads(cleaned_bytes(_raw(document), "sast"))

    assert CANARY not in json.dumps(cleaned)
    driver = cleaned["runs"][0]["tool"]
    first = (driver["driver"] if where == "driver" else driver["extensions"][0])["rules"][0]
    assert first["id"] == rule["id"] and first["shortDescription"] == {"text": "A key"}


# ---------------------------------------------------------------------------
# What was scanned: four run properties
# ---------------------------------------------------------------------------

IDENTITY_KEYS = ("imageName", "imageID", "repoDigests", "repoTags")


def _run_properties(properties: Any) -> Any:
    cleaned = json.loads(
        cleaned_bytes(_raw(_doc([], tool="trivy", properties=properties)), "container")
    )
    return cleaned["runs"][0].get("properties")


def test_the_scanned_image_of_a_recorded_trivy_run_is_kept() -> None:
    original = fx.load(fx.TRIVY_IMAGE)["runs"][0]["properties"]
    assert set(IDENTITY_KEYS) <= set(original), "the precondition: the fixture has them"

    cleaned = json.loads(cleaned_bytes((fx.FIXTURES / fx.TRIVY_IMAGE).read_bytes(), "container"))

    assert cleaned["runs"][0]["properties"] == {key: original[key] for key in IDENTITY_KEYS}


def test_no_other_run_property_is_kept() -> None:
    kept = _run_properties(
        {
            "imageName": "app:1",
            "imageId": CANARY,
            "ImageName": CANARY,
            "os": {"name": CANARY},
            "env": CANARY,
        }
    )

    assert kept == {"imageName": "app:1"}


DIGEST = "sha256:" + "ab" * 32

#: ``(received, kept)``
REFERENCES = [
    ("registry.example:5000/team/app:1.2", "registry.example:5000/team/app:1.2"),
    (f"app@{DIGEST}", f"app@{DIGEST}"),
    (f"app:1.2@{DIGEST}", f"app:1.2@{DIGEST}"),
    (f"registry.example/app@{DIGEST}", f"registry.example/app@{DIGEST}"),
    (DIGEST, DIGEST),
    (f"user:{PASSWORD}@registry.example/app:1", "registry.example/app:1"),
    (f"{PASSWORD}@registry.example/app:1", "registry.example/app:1"),
    (f"user:{PASSWORD}@registry.example/app@{DIGEST}", f"registry.example/app@{DIGEST}"),
    (f"user:pa/{PASSWORD}@registry.example/app", "registry.example/app"),
    (f"user:pa?{PASSWORD}@registry.example/app", "registry.example/app"),
    (f"https://user:{PASSWORD}@registry.example/app", "registry.example/app"),
    (f"https:/user:{PASSWORD}@registry.example/app", "registry.example/app"),
    (f"\ufeffhttps:/user:{PASSWORD}@registry.example/app", "registry.example/app"),
    (f"https:/\t/user:{PASSWORD}@registry.example/app", "registry.example/app"),
    (f"registry.example/app?token={TOKEN}", "registry.example/app"),
    (f"https://registry.example/app#token={TOKEN}", "https://registry.example/app"),
    (f"app@sha256:{PASSWORD}", f"sha256:{PASSWORD}"),
]


@pytest.mark.parametrize("key", IDENTITY_KEYS)
@pytest.mark.parametrize(("received", "kept"), REFERENCES[:-1])
def test_a_reference_keeps_no_credential(key, received, kept) -> None:
    is_list = key.startswith("repo")

    found = _run_properties({key: [received] if is_list else received})

    assert found == {key: [kept] if is_list else kept}


def test_only_a_real_digest_may_follow_an_at_sign() -> None:
    """``@sha256:`` followed by something else is not a digest."""
    found = _run_properties({"imageName": f"user:{PASSWORD}@sha256:nothex/app"})

    assert PASSWORD not in json.dumps(found)


@pytest.mark.parametrize(
    ("properties", "kept"),
    [
        ({"imageName": ["a"]}, None),
        ({"imageName": {"a": CANARY}}, None),
        ({"imageName": 7}, None),
        ({"imageID": None}, None),
        ({"repoTags": "a:1"}, None),
        ({"repoTags": {"a": 1}}, None),
        ({"repoTags": [1, None, {"a": CANARY}, ["b"], "a:1"]}, {"repoTags": ["a:1"]}),
        ({"repoTags": []}, None),
        ({"imageName": ""}, None),
        ({"imageName": "a" * 1025}, None),
        ({"imageName": "a" * 1024}, {"imageName": "a" * 1024}),
        ({"repoDigests": ["a" * 1025, "b"]}, {"repoDigests": ["b"]}),
        (
            {"repoTags": [f"a:{n}" for n in range(500)]},
            {"repoTags": [f"a:{n}" for n in range(100)]},
        ),
        ("not an object", None),
        (["imageName"], None),
    ],
)
def test_run_properties_are_type_and_size_checked(properties, kept) -> None:
    assert _run_properties(properties) == kept


# ---------------------------------------------------------------------------
# Characters a URL reader skips
# ---------------------------------------------------------------------------

INVISIBLE = {
    "tab": "\t",
    "newline": "\n",
    "return": "\r",
    "bom": "\ufeff",
    "zero-width-space": "\u200b",
    "zero-width-non-joiner": "\u200c",
    "zero-width-joiner": "\u200d",
    "word-joiner": "\u2060",
    "bidi-override": "\u202e",
}

PLACEMENTS: dict[str, Callable[[str], str]] = {
    "before": lambda c: f"{c}https:/user:{PASSWORD}@host.example/x?token={TOKEN}",
    "behind-prefixes": lambda c: f"./{c}./https:/user:{PASSWORD}@host.example/x?token={TOKEN}",
    "after-the-colon": lambda c: f"https:{c}/user:{PASSWORD}@host.example/x?token={TOKEN}",
    "after-one-slash": lambda c: f"https:/{c}/user:{PASSWORD}@host.example/x?token={TOKEN}",
    "after-two-slashes": lambda c: f"https://{c}user:{PASSWORD}@host.example/x?token={TOKEN}",
    "two-slashes-before": lambda c: f"{c}https://host.example/x?token={TOKEN}",
    "another-scheme": lambda c: f"{c}ssh:/user:{PASSWORD}@host.example/x",
}


@pytest.mark.parametrize("gate", ["sast", "dast"])
@pytest.mark.parametrize("placement", sorted(PLACEMENTS))
@pytest.mark.parametrize("character", sorted(INVISIBLE))
def test_a_skipped_character_shields_nothing_in_the_copy(character, placement, gate) -> None:
    uri = PLACEMENTS[placement](INVISIBLE[character])

    text = cleaned_bytes(_raw(_everywhere(uri)), gate).decode()

    assert PASSWORD not in text
    # The DAST rule keeps query parameter names and drops the values.
    assert TOKEN not in text


def test_the_measuring_interpreter_is_not_traced() -> None:
    """Under coverage this process is traced and the child must not be."""
    assert untraced(tracer) is None
