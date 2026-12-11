# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The cleaned copy (upload contract section 8).

Two oracles: the recorded tool outputs (what real documents carry), and the
same outputs with a marked value planted in every place the contract names, so
that a place the cleaner misses is found by name.
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from integrations.sarif import SarifError, normalize_sarif
from integrations.sarif.cleaned import REPLACED_MESSAGE, write_cleaned_sarif

from . import _fixtures as fx

KEPT_GATES = {name: gate for name, gate in fx.ALL_FIXTURES.items() if gate != "secret_detection"}

FORBIDDEN_KEYS = {
    "snippet",
    "contextRegion",
    "contents",
    "fixes",
    "webRequest",
    "webResponse",
    "originalUriBaseIds",
    "fullyQualifiedName",
}


def clean_bytes(data: bytes, gate: str) -> bytes:
    out = io.BytesIO()
    write_cleaned_sarif(data, out, check_type=gate)
    return out.getvalue()


def clean(document: dict[str, Any], gate: str) -> dict[str, Any]:
    cleaned = json.loads(clean_bytes(fx.encode(document), gate))
    assert isinstance(cleaned, dict)
    return cleaned


def _walk(value: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield key, item
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


@pytest.mark.parametrize(("name", "gate"), sorted(KEPT_GATES.items()))
def test_every_recorded_output_stays_a_sarif_document_without_the_listed_members(
    name, gate
) -> None:
    original = fx.load(name)

    cleaned = clean(original, gate)

    assert cleaned["version"] == "2.1.0"
    assert len(cleaned["runs"]) == len(original["runs"])
    for before, after in zip(original["runs"], cleaned["runs"], strict=True):
        assert len(after.get("results", [])) == len(before.get("results", []))
        assert ("results" in after) == ("results" in before)
        assert after["tool"]["driver"]["name"] == before["tool"]["driver"]["name"]
        assert len(after["tool"]["driver"].get("rules", [])) == len(
            before["tool"]["driver"].get("rules", [])
        )
        assert [r.get("ruleId") for r in after.get("results", [])] == [
            r.get("ruleId") for r in before.get("results", [])
        ]
    found = {key for key, _ in _walk(cleaned)} & FORBIDDEN_KEYS
    assert not found
    # What a reader needs is still there: the gate's counts come out the same.
    again = normalize_sarif(fx.encode(cleaned), check_type=gate)
    first = normalize_sarif(fx.encode(original), check_type=gate)
    assert again.run.result_count == first.run.result_count


def test_the_recorded_outputs_really_carry_what_is_removed() -> None:
    """Otherwise the test above would pass on documents with nothing to remove."""
    carried: set[str] = set()
    for name in KEPT_GATES:
        carried |= {key for key, _ in _walk(fx.load(name))}
    assert {"snippet", "webRequest", "webResponse", "fullyQualifiedName"} <= carried


CANARY = "CANARY-7f3a9c"


def _plant(document: dict[str, Any]) -> list[str]:
    """Put a marked value in every place section 8 names. Returns the places."""
    run = document["runs"][0]
    result = run["results"][0]
    location = result["locations"][0]
    physical = location["physicalLocation"]

    def mark(place: str) -> str:
        places.append(place)
        return f"{CANARY}-{len(places)}"

    places: list[str] = []
    physical.setdefault("region", {})["snippet"] = {"text": mark("region.snippet")}
    physical["contextRegion"] = {"snippet": {"text": mark("contextRegion")}}
    location["logicalLocations"] = [{"fullyQualifiedName": mark("fullyQualifiedName")}]
    run["logicalLocations"] = [{"fullyQualifiedName": mark("run.fullyQualifiedName")}]
    run["originalUriBaseIds"] = {"ROOT": {"uri": f"file:///{mark('originalUriBaseIds')}/"}}
    run["artifacts"] = [{"contents": {"text": mark("artifacts.contents")}}]
    result["fixes"] = [
        {"artifactChanges": [{"replacements": [{"insertedContent": {"text": mark("fixes")}}]}]}
    ]
    result["codeFlows"] = [
        {
            "threadFlows": [
                {
                    "locations": [
                        {
                            "location": {
                                "physicalLocation": {
                                    "region": {"snippet": {"text": mark("codeFlow.snippet")}}
                                }
                            }
                        }
                    ]
                }
            ]
        }
    ]
    result["webRequest"] = {"headers": {"cookie": mark("webRequest")}}
    result["webResponse"] = {"body": {"text": mark("webResponse")}}
    run["webRequests"] = [{"headers": {"cookie": mark("run.webRequests")}}]
    run["webResponses"] = [{"body": {"text": mark("run.webResponses")}}]
    invocation: dict[str, Any] = {
        "executionSuccessful": True,
        "commandLine": mark("commandLine"),
        "arguments": [mark("arguments")],
        "environmentVariables": {"TOKEN": mark("environmentVariables")},
        "workingDirectory": {"uri": mark("workingDirectory")},
        "machine": mark("machine"),
        "account": mark("account"),
        "responseFiles": [{"uri": mark("responseFiles")}],
        "executableLocation": {"uri": mark("executableLocation")},
        "properties": {"env": mark("invocation.properties")},
    }
    for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
        invocation[key] = [
            {
                "message": {"text": mark(f"{key}.message"), "markdown": mark(f"{key}.markdown")},
                "exception": {"message": mark(f"{key}.exception")},
                "properties": {"line": mark(f"{key}.properties")},
            }
        ]
    run["invocations"] = [invocation]
    run["conversion"] = {
        "tool": {"driver": {"name": "c"}},
        "invocation": {"commandLine": mark("conversion.commandLine")},
    }
    run["versionControlProvenance"] = [
        {"repositoryUri": f"https://user:{mark('repositoryUri')}@example.com/r.git"}
    ]
    physical.setdefault("artifactLocation", {})["uri"] = (
        f"https://bot:{mark('uri.userinfo')}@host.example/a?token={mark('uri.query')}"
    )
    document["inlineExternalProperties"] = [{"properties": {"x": mark("inlineExternal")}}]
    document["properties"] = {"x": mark("document.properties")}
    return places


def test_no_planted_value_survives() -> None:
    document = fx.load(fx.SEMGREP)
    places = _plant(document)

    text = clean_bytes(fx.encode(document), "sast").decode()

    survivors = [
        place for index, place in enumerate(places, start=1)
        if f'{CANARY}-{index}"' in text or f"{CANARY}-{index}@" in text
        or f"{CANARY}-{index}/" in text or f"{CANARY}-{index}&" in text
    ]
    assert survivors == []
    assert CANARY not in text


def test_notification_messages_become_removed_and_keep_their_count() -> None:
    original = fx.load(fx.SEMGREP_PARSE_ERROR)
    notices = original["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert notices and notices[0]["message"]["text"] != "removed"

    cleaned = clean(original, "sast")

    after = cleaned["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert [n["message"] for n in after] == [{"text": "removed"}] * len(notices)
    assert after[0]["descriptor"] == notices[0]["descriptor"]


def test_trivy_secret_results_lose_the_match_everywhere() -> None:
    original = fx.load(fx.TRIVY_IMAGE)
    text_before = json.dumps(original)
    assert "STRIPE_KEY" in text_before

    cleaned = clean(original, "container")

    assert "STRIPE_KEY" not in json.dumps(cleaned)
    rules = {r["id"]: r for r in cleaned["runs"][0]["tool"]["driver"]["rules"]}
    secrets = [
        r for r in cleaned["runs"][0]["results"] if r["ruleId"] == "stripe-secret-token"
    ]
    assert secrets
    # The description stays once, on the rule; the result points at it.
    assert rules["stripe-secret-token"]["shortDescription"]["text"]
    for result in secrets:
        assert result["message"] == {"text": REPLACED_MESSAGE}
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert "fullDescription" not in rules["stripe-secret-token"]
    # An ordinary rule keeps its description.
    assert any("fullDescription" in r for i, r in rules.items() if i.startswith("CVE-"))


@pytest.mark.parametrize(
    "member",
    [
        "message",
        "relatedLocations",
        "codeFlows",
        "properties",
        "partialFingerprints",
        "fingerprints",
        "suppressions",
        "locations-message",
        "region-message",
        "attachments",
        "stacks",
        "made-up-member",
    ],
)
def test_a_secret_result_keeps_nothing_it_was_not_given_leave_to(member) -> None:
    """A secret found by a SAST scan: it can sit anywhere in the result."""
    document = fx.load(fx.SEMGREP)
    run = document["runs"][0]
    result = run["results"][0]
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == result["ruleId"])
    rule.setdefault("properties", {})["tags"] = ["CWE-798: Use of Hard-coded Credentials"]
    rule["fullDescription"] = {"text": f"{CANARY} in fullDescription"}
    rule["help"] = {"text": f"{CANARY} in help"}
    if member == "message":
        result["message"] = {"text": CANARY, "arguments": [CANARY]}
    elif member == "locations-message":
        result["locations"][0]["message"] = {"text": CANARY}
    elif member == "region-message":
        result["locations"][0]["physicalLocation"]["region"]["message"] = {"text": CANARY}
    elif member in ("properties", "partialFingerprints", "fingerprints"):
        result[member] = {"anything": CANARY, "commitMessage": CANARY, "email": CANARY}
    elif member == "suppressions":
        result["suppressions"] = [{"kind": "inSource", "justification": CANARY}]
    else:
        result[member] = [{"message": {"text": CANARY}}]

    text = clean_bytes(fx.encode(document), "sast").decode()

    assert CANARY not in text


def test_a_secret_result_keeps_its_place_commit_and_suppression_state() -> None:
    document = fx.load(fx.GITLEAKS_PR)
    original = document["runs"][0]["results"][0]
    original["suppressions"] = [{"kind": "external", "status": "accepted"}]

    # A gitleaks result uploaded to another gate is still a secret.
    result = clean(document, "sast")["runs"][0]["results"][0]

    assert result["partialFingerprints"] == {
        "commitSha": original["partialFingerprints"]["commitSha"]
    }
    assert result["suppressions"] == [{"kind": "external", "status": "accepted"}]
    assert (
        result["locations"][0]["physicalLocation"]["region"]["startLine"]
        == original["locations"][0]["physicalLocation"]["region"]["startLine"]
    )
    assert original["partialFingerprints"]["email"] not in json.dumps(result)


def test_grype_messages_give_way_to_the_rule_description() -> None:
    original = fx.load(fx.GRYPE_IMAGE)
    assert "/scan-root/" in original["runs"][0]["results"][0]["message"]["text"]

    cleaned = clean(original, "container")

    rules = {r["id"]: r for r in cleaned["runs"][0]["tool"]["driver"]["rules"]}
    for result in cleaned["runs"][0]["results"]:
        assert result["message"] == {"text": REPLACED_MESSAGE}
        assert rules[result["ruleId"]]["shortDescription"]["text"]
    assert "/scan-root/" not in json.dumps(cleaned)


@pytest.mark.parametrize("gate", ["dast", "sast"])
def test_zap_traffic_and_query_values_are_removed_in_any_gate(gate) -> None:
    document = fx.load(fx.ZAP)
    result = document["runs"][0]["results"][0]
    location = result["locations"][0]
    location["physicalLocation"]["artifactLocation"]["uri"] = (
        "HTTP://Host.Example:80/item.html?id=SECRETVALUE&b=2#frag"
    )
    location["properties"] = {"attack": CANARY, "evidence": CANARY, "kept": "yes"}

    cleaned = clean(document, gate)["runs"][0]["results"][0]

    assert "webRequest" not in cleaned and "webResponse" not in cleaned
    assert (
        cleaned["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "http://host.example/item.html?b&id"
    )
    assert cleaned["locations"][0]["properties"] == {"kept": "yes"}


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("src/a.py", "src/a.py"),
        ("src/what?.py", "src/what?.py"),
        ("file:///home/runner/a#b.py", "file:///home/runner/a#b.py"),
        ("https://h.example/p?token=1#x", "https://h.example/p"),
        ("//h.example/p?token=1", "//h.example/p"),
        ("https://u:pw@h.example/p", "https://h.example/p"),
        ("//u:pw@h.example/p", "//h.example/p"),
    ],
)
def test_uri_scrubbing(uri, expected) -> None:
    document = fx.load(fx.SEMGREP)
    location = document["runs"][0]["results"][0]["locations"][0]
    location["physicalLocation"]["artifactLocation"]["uri"] = uri

    cleaned = clean(document, "sast")

    after = cleaned["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert after["artifactLocation"]["uri"] == expected


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d["runs"][0]["results"][0].update(rank=float("inf")), id="inf"),
        pytest.param(
            lambda d: d["runs"][0]["results"][0]["message"].update(text="bad \ud800 pair"),
            id="lone-surrogate",
        ),
    ],
)
def test_values_json_cannot_carry_back_do_not_stop_the_copy(
    mutate: Callable[[dict[str, Any]], None],
) -> None:
    document = fx.load(fx.SEMGREP)
    mutate(document)
    raw = json.dumps(document).replace("Infinity", "1e999").encode()

    cleaned = json.loads(clean_bytes(raw, "sast").decode("utf-8"))

    assert len(cleaned["runs"][0]["results"]) == len(document["runs"][0]["results"])


def test_secret_detection_keeps_no_copy() -> None:
    with pytest.raises(SarifError):
        clean(fx.load(fx.GITLEAKS_PR), "secret_detection")
