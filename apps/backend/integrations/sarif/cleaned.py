# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""The cleaned copy of an uploaded document (upload contract section 8).

The unprocessed original may hold source lines, request headers and secret
values, so it is deleted after processing. What is kept as evidence is this
copy. ``secret_detection`` runs keep none, and the caller must not ask for one.

Removed or replaced, on top of the contract's list where that is the safer
direction:

* everywhere: ``snippet``, ``contextRegion``, embedded file ``contents``,
  ``fixes`` (they carry replacement source), HTTP requests and responses,
  ``originalUriBaseIds``, ``fullyQualifiedName``, the ``graphs`` and
  ``threadFlowLocations`` caches and inline external property files;
* URIs: userinfo is dropped; a URL with a host also loses query and fragment;
  DAST and ZAP URIs follow the DAST rule (spec 6.6);
* invocations: command line, arguments, environment, paths of the scan
  machine, process streams and property bags; every notification message
  becomes ``removed`` and its exception and properties are dropped;
* secret-category results are rebuilt from an allow list, so nothing the tool
  put anywhere else in them survives, and the descriptions of their rules
  that quote the match (Trivy) are removed;
* grype result and location messages (they hold absolute paths) and ZAP
  ``attack`` and ``evidence`` properties.

What a rule outside the secret catalogue writes into its own message stays
(a documented residual of the contract).

Only one decoded result is held at a time and output is written as it is
produced, so the memory used on top of the decoded text is small.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Protocol

from .catalog import PACKAGE_CHECK_TYPES
from .errors import SarifError
from .normalizer import (
    SARIF_VERSION,
    SECRET_MESSAGE_FALLBACK,
    NormalizerLimits,
    _commit,
    _Context,
    _iter_results,
    _open_document,
    _Run,
)
from .text import as_dict, as_list, scrub_urls
from .uris import normalize_dast_url

#: Check types that keep no document at all.
NO_DOCUMENT_CHECK_TYPES: frozenset[str] = frozenset({"secret_detection"})

REMOVED_MESSAGE = "removed"

_DROP_EVERYWHERE = frozenset(
    {
        "snippet",
        "contextRegion",
        "contents",
        "fixes",
        "webRequest",
        "webResponse",
        "webRequests",
        "webResponses",
        "originalUriBaseIds",
        "fullyQualifiedName",
        "graphs",
        "graphTraversals",
        "threadFlowLocations",
        "inlineExternalProperties",
    }
)

_DROP_FROM_INVOCATION = frozenset(
    {
        "commandLine",
        "arguments",
        "environmentVariables",
        "workingDirectory",
        "machine",
        "account",
        "responseFiles",
        "executableLocation",
        "stdin",
        "stdout",
        "stderr",
        "stdoutStderr",
        "properties",
    }
)
_NOTIFICATION_LISTS = ("toolExecutionNotifications", "toolConfigurationNotifications")
_DROP_FROM_NOTIFICATION = frozenset({"exception", "properties"})

#: Parts of a rule descriptor that can quote what a secret rule matched.
_DROP_FROM_SECRET_RULE = frozenset(
    {"fullDescription", "help", "messageStrings", "helpUri", "deprecatedNames"}
)

_REGION_NUMBERS = (
    "startLine",
    "startColumn",
    "endLine",
    "endColumn",
    "charOffset",
    "charLength",
    "byteOffset",
    "byteLength",
)

_HOSTED_URL = re.compile(r"(?!file:)(?:[A-Za-z][A-Za-z0-9+.-]{1,31}:)?//(?=[^/?#])", re.IGNORECASE)
_AUTHORITY_USERINFO = re.compile(r"\A((?:[A-Za-z][A-Za-z0-9+.-]{0,31}:)?//)[^/?#]*@")


class _Writer(Protocol):
    def write(self, data: bytes, /) -> object: ...


def _location_uri(value: str, *, dast: bool) -> str:
    if dast:
        return normalize_dast_url(value)
    hosted = _HOSTED_URL.match(value.lstrip()) is not None
    cleaned = scrub_urls(_AUTHORITY_USERINFO.sub(r"\1", value.lstrip()))
    if hosted:
        cleaned = cleaned.partition("#")[0].partition("?")[0]
    return cleaned


def _sanitize(value: Any, *, dast: bool) -> Any:
    """Clean a decoded value **in place** and return it.

    In place because a member such as ``artifacts`` can hold millions of small
    objects: a cleaned copy beside the decoded tree would double the peak
    memory of the whole task.
    """
    if isinstance(value, dict):
        for key in [key for key in value if key in _DROP_EVERYWHERE]:
            del value[key]
        for key, item in value.items():
            if key == "uri" and isinstance(item, str):
                value[key] = _location_uri(item, dast=dast)
            elif key.endswith("Uri") and isinstance(item, str):
                value[key] = scrub_urls(_AUTHORITY_USERINFO.sub(r"\1", item))
            else:
                value[key] = _sanitize(item, dast=dast)
        return value
    if isinstance(value, list):
        for index, item in enumerate(value):
            value[index] = _sanitize(item, dast=dast)
        return value
    if isinstance(value, float) and not math.isfinite(value):
        # ``1e999`` parses to infinity, which JSON cannot carry back.
        return None
    return value


def _invocation(value: Any, *, dast: bool) -> Any:
    if not isinstance(value, dict):
        return _sanitize(value, dast=dast)
    kept: dict[str, Any] = {}
    for key, item in value.items():
        if key in _DROP_FROM_INVOCATION:
            continue
        if key in _NOTIFICATION_LISTS:
            kept[key] = [_notification(entry, dast=dast) for entry in as_list(item)]
        else:
            kept[key] = item
    return _sanitize(kept, dast=dast)


def _notification(value: Any, *, dast: bool) -> dict[str, Any]:
    kept = {k: v for k, v in as_dict(value).items() if k not in _DROP_FROM_NOTIFICATION}
    kept["message"] = {"text": REMOVED_MESSAGE}
    cleaned: dict[str, Any] = _sanitize(kept, dast=dast)
    return cleaned


def _pick(source: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {key: source[key] for key in keys if key in source}


def _numbers(source: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {key: source[key] for key in keys if type(source.get(key)) is int}


def _secret_location(value: object, *, dast: bool) -> dict[str, Any]:
    physical = as_dict(as_dict(value).get("physicalLocation"))
    artifact = _pick(as_dict(physical.get("artifactLocation")), ("uri", "uriBaseId", "index"))
    return {
        "physicalLocation": {
            "artifactLocation": _sanitize(artifact, dast=dast),
            "region": _numbers(as_dict(physical.get("region")), _REGION_NUMBERS),
        }
    }


def _secret_result(
    result: dict[str, Any], description: str, commit: str, *, dast: bool
) -> dict[str, Any]:
    """Rebuilt from an allow list: a secret can sit in any other member."""
    kept: dict[str, Any] = {}
    for key in ("ruleId", "level", "kind", "baselineState", "guid", "correlationGuid"):
        if isinstance(result.get(key), str):
            kept[key] = result[key]
    kept.update(_numbers(result, ("ruleIndex",)))
    reference = as_dict(result.get("rule"))
    if reference:
        rule = _pick(reference, ("id", "index"))
        component = _numbers(as_dict(reference.get("toolComponent")), ("index",))
        if component:
            rule["toolComponent"] = component
        kept["rule"] = rule
    kept["message"] = {"text": description or SECRET_MESSAGE_FALLBACK}
    kept["locations"] = [
        _secret_location(item, dast=dast) for item in as_list(result.get("locations"))
    ]
    suppressions = [
        _pick(item, ("kind", "status"))
        for item in as_list(result.get("suppressions"))
        if isinstance(item, dict)
    ]
    if suppressions:
        kept["suppressions"] = suppressions
    if commit:
        kept["partialFingerprints"] = {"commitSha": commit}
    score = as_dict(result.get("properties")).get("security-severity")
    if isinstance(score, str | int | float) and len(str(score)) <= 8:
        kept["properties"] = {"security-severity": score}
    return kept


def _plain_result(
    result: dict[str, Any], message_override: str | None, *, zap: bool, dast: bool
) -> dict[str, Any]:
    cleaned: dict[str, Any] = _sanitize(result, dast=dast)
    if message_override is not None:
        cleaned["message"] = {"text": message_override}
        for key in ("locations", "relatedLocations"):
            for location in as_list(cleaned.get(key)):
                if isinstance(location, dict):
                    location.pop("message", None)
    if zap:
        for location in as_list(cleaned.get("locations")):
            bag = as_dict(location).get("properties")
            if isinstance(bag, dict):
                bag.pop("attack", None)
                bag.pop("evidence", None)
    return cleaned


def _secret_rule_ids(identity: str) -> list[str]:
    """The id and, for ``parent/variant``, each parent."""
    parts = identity.split("/")[:32]
    return ["/".join(parts[: end + 1]) for end in range(len(parts))]


def _tool(
    tool: object, secret_ids: set[str], secret_positions: set[tuple[int, int]], *, dast: bool
) -> Any:
    cleaned = _sanitize(tool, dast=dast)
    components = [as_dict(cleaned).get("driver")]
    components += as_list(as_dict(cleaned).get("extensions"))
    for component, descriptor_list in enumerate(components):
        for position, rule in enumerate(as_list(as_dict(descriptor_list).get("rules"))):
            if not isinstance(rule, dict):
                continue
            if rule.get("id") in secret_ids or (component, position) in secret_positions:
                for key in _DROP_FROM_SECRET_RULE:
                    rule.pop(key, None)
    return cleaned


def _referenced_position(result: dict[str, Any]) -> tuple[int, int] | None:
    reference = as_dict(result.get("rule"))
    component = as_dict(reference.get("toolComponent")).get("index")
    position = result.get("ruleIndex", reference.get("index"))
    if type(position) is not int:
        return None
    return (component + 1 if type(component) is int else 0), position


def _encode(value: Any) -> bytes:
    # ``replace`` covers lone surrogates, which JSON escapes can produce.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8", "replace"
    )


def _write_member(out: _Writer, value: Any) -> None:
    """A large array goes out element by element, not as one string."""
    if not isinstance(value, list):
        out.write(_encode(value))
        return
    out.write(b"[")
    for index, item in enumerate(value):
        if index:
            out.write(b",")
        out.write(_encode(item))
    out.write(b"]")


def _write_run(out: _Writer, text: str, run: _Run, context: _Context, *, dast: bool) -> None:
    zap = context.tool_family == "zap"
    uri_dast = dast or zap
    secret_ids: set[str] = set()
    secret_positions: set[tuple[int, int]] = set()
    out.write(b"{")
    first = True
    if run.results_at is not None:
        out.write(b'"results":[')
        for position, result in _iter_results(text, run):
            view, _ = context._view(result, run)
            if context._is_secret(view):
                secret_ids.update(_secret_rule_ids(view.identity.raw))
                referenced = _referenced_position(result)
                if referenced is not None:
                    secret_positions.add(referenced)
                cleaned = _secret_result(
                    result, view.rule.short_description, _commit(result), dast=uri_dast
                )
            else:
                override = None
                if context.check_type in PACKAGE_CHECK_TYPES or context.tool_family == "grype":
                    override = context.adapter.message_override(view)
                cleaned = _plain_result(result, override, zap=zap, dast=uri_dast)
            if position:
                out.write(b",")
            out.write(_encode(cleaned))
        out.write(b"]")
        first = False
    for key, value in run.members.items():
        if key in _DROP_EVERYWHERE or key == "tool":
            continue
        if key == "invocations":
            cleaned_value: Any = [_invocation(item, dast=uri_dast) for item in as_list(value)]
        elif key == "conversion":
            conversion = dict(as_dict(value))
            if "invocation" in conversion:
                conversion["invocation"] = _invocation(conversion["invocation"], dast=uri_dast)
            cleaned_value = _sanitize(conversion, dast=uri_dast)
        else:
            cleaned_value = _sanitize({key: value}, dast=uri_dast).get(key)
        out.write((b"" if first else b",") + _encode(key) + b":")
        _write_member(out, cleaned_value)
        first = False
    if "tool" in run.members:
        # Last, because which rules are secret rules is known only now.
        tool = _tool(run.members["tool"], secret_ids, secret_positions, dast=uri_dast)
        out.write((b"" if first else b",") + b'"tool":' + _encode(tool))
    out.write(b"}")


def write_cleaned_sarif(
    data: bytes, out: _Writer, *, check_type: str, limits: NormalizerLimits | None = None
) -> None:
    """Write the cleaned copy of ``data`` (decompressed bytes) to ``out``.

    Call it only for a document :func:`.normalize_sarif` accepted. Errors are
    not wrapped: unlike a normalization failure, anything raised here is the
    server's problem (a full disk, or a defect in this module). Their messages
    may quote document content, so a caller logs the type only.
    """
    if check_type in NO_DOCUMENT_CHECK_TYPES:
        raise SarifError("invalid_argument", "This check type keeps no document.")
    text, _, _, runs, context = _open_document(data, check_type, limits or NormalizerLimits())
    out.write(b'{"version":' + _encode(SARIF_VERSION) + b',"runs":[')
    for index, run in enumerate(runs):
        if index:
            out.write(b",")
        _write_run(out, text, run, context, dast=check_type == "dast")
    out.write(b"]}")


__all__ = ["NO_DOCUMENT_CHECK_TYPES", "REMOVED_MESSAGE", "write_cleaned_sarif"]
