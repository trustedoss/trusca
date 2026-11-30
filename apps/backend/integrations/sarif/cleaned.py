# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""The cleaned copy of an uploaded document (upload contract section 8).

The unprocessed original may hold source lines, request headers and secret
values, so it is deleted after processing. What is kept as evidence is this
copy. ``secret_detection`` runs keep none, and the caller must not ask for one.

Removed or replaced. This is the contract's list, widened where that is the
safer direction.

Everywhere:

* ``snippet``, ``contextRegion``, embedded file ``contents``, ``fixes`` (they
  carry replacement source), HTTP requests and responses,
  ``originalUriBaseIds``, ``fullyQualifiedName``, the ``graphs`` and
  ``threadFlowLocations`` caches and inline external property files;
* every ``uri``, ``*Uri`` and ``*Uris`` string loses its userinfo, and one with
  a host also its query and fragment, by the scrubber ``location_uri`` uses
  (:mod:`.uris`). In DAST and ZAP documents ``uri`` follows the DAST rule
  (spec 6.6) instead, which keeps the query parameter names;
* the run's ``properties`` except the four that say what was scanned
  (``imageName``, ``imageID``, ``repoDigests``, ``repoTags``): strings, or
  lists of at most 100 strings, of at most 1024 characters, read as image
  references (nothing before an ``@`` that does not introduce a digest, no
  query or fragment, and the URI rule above);
* ``description`` and ``properties`` of every entry of ``artifacts``. Of the
  top level only ``version`` and ``runs`` stay.

Rebuilt from a list of allowed members (anything else is gone):

* invocations: ``executionSuccessful``, ``exitCode``, start and end time and
  the two notification lists;
* notifications: ``level``, the ids of ``descriptor`` and ``associatedRule``,
  time, thread, and for each location the artifact URI and the region numbers.
  A message that had text becomes ``removed``;
* ``conversion``: its tool, its invocation and its log file locations;
* secret-category results: rule reference, level, kind, baseline state and
  suppression state (values of the SARIF vocabularies only), GUIDs of GUID
  shape, ``security-severity``, the commit, and per location the artifact URI
  and the region numbers. A message that had text becomes
  :data:`REPLACED_MESSAGE`;
* the descriptor of every secret rule, whether or not a result refers to it:
  ``id``, ``name``, ``guid``, ``shortDescription.text``, the default level and
  of its properties ``tags`` and ``security-severity``. Everything else,
  ``fullDescription`` and ``help`` first, can quote what the rule matched.

Also: grype result messages become :data:`REPLACED_MESSAGE` and their location
messages are removed (they hold absolute paths); ZAP location ``attack`` and
``evidence`` properties are removed.

A replaced message points at the rule's ``shortDescription``, which the copy
keeps once, instead of repeating it in every result.

What a rule outside the secret catalogue writes into its own message, or any
other free text of a result that is not secret (code flow messages, property
bags), stays. That is a documented residual of the contract.

Size and cost. The output never exceeds :func:`cleaned_output_limit` of the
input; a document that would is refused as ``resource_limit``. Nothing is done
per result that grows with a value many results share. Only one decoded result
is held at a time. Members are cleaned and lists rebuilt in place, large
values are written member by member, and nothing is kept per rule descriptor,
so the peak stays near the normalizer's.

Errors. :class:`~.errors.SarifError`. A deliberate refusal keeps its own
code (the ceiling is ``resource_limit``) and is the document's. Anything
unexpected, running out of memory included, is ``internal_error``, as from the
normalizer. ``OSError`` (the writer's) and the task time limits pass through.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable
from typing import Any, Protocol

from .adapters import ResultView
from .catalog import PACKAGE_CHECK_TYPES
from .errors import SarifError
from .normalizer import (
    _PASSTHROUGH_EXCEPTIONS,
    SARIF_VERSION,
    NormalizerLimits,
    _commit,
    _Context,
    _iter_results,
    _open_document,
    _Run,
)
from .rules import MAX_RULE_ID_PARENTS
from .severity import parse_security_severity
from .text import as_dict, as_list, strip_unsafe
from .uris import normalize_dast_url, reveal_scheme, scrub_uri

#: Check types that keep no document at all.
NO_DOCUMENT_CHECK_TYPES: frozenset[str] = frozenset({"secret_detection"})

#: A notification message that had text.
REMOVED_MESSAGE = "removed"
#: A result message that had text and may not stay. Short on purpose: it is
#: written once per result, and the description it points at once per rule.
REPLACED_MESSAGE = "see the rule"

#: The output may be this many times the input...
_MAX_OUTPUT_RATIO = 2
#: ...or this much for a small one...
_OUTPUT_FLOOR = 1024 * 1024
#: ...and never more than this: the largest document the configuration allows,
#: unchanged, plus the floor.
_OUTPUT_MAXIMUM = 256 * 1024 * 1024 + _OUTPUT_FLOOR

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
#: The run properties that say what was scanned (Trivy). The rest of a run's
#: property bag is left out.
_SCANNED_TEXT_KEYS = ("imageName", "imageID")
_SCANNED_LIST_KEYS = ("repoDigests", "repoTags")
_REFERENCE_MAX_CHARS = 1024
_REFERENCE_MAX_ENTRIES = 100
#: What may follow an ``@`` in an image reference.
_IMAGE_DIGEST = re.compile(r"sha(?:256|384|512):[0-9A-Fa-f]{32,}+(?=[?#]|\Z)")
_DROP_FROM_ARTIFACT = ("description", "properties")
_NOTIFICATION_LISTS = ("toolExecutionNotifications", "toolConfigurationNotifications")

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

# SARIF 2.1.0 vocabularies.
_LEVELS = frozenset({"none", "note", "warning", "error"})
_KINDS = frozenset({"notApplicable", "pass", "fail", "review", "open", "informational"})
_BASELINE_STATES = frozenset({"new", "unchanged", "updated", "absent"})
_SUPPRESSION_KINDS = frozenset({"inSource", "external"})
_SUPPRESSION_STATUSES = frozenset({"accepted", "underReview", "rejected"})

_GUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_UTC_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z")
#: Output is handed on in blocks of this size.
_BLOCK_BYTES = 64 * 1024
#: How far into a value the writer goes before encoding what is left in one
#: piece. A run member: list, invocation, notification list, notification.
_MEMBER_DEPTH = 4
#: The same for one result: its members, then the entries of each.
_RESULT_DEPTH = 2
#: An id kept inside an allow-listed object.
_SHORT_ID_MAX = 255
_INT_MAX = 2**63 - 1
_SCORE_CHARS = 8


class _Writer(Protocol):
    def write(self, data: bytes, /) -> object: ...


def cleaned_output_limit(input_bytes: int) -> int:
    """The most the cleaned copy of a document of this size may take."""
    return min(max(_OUTPUT_FLOOR, _MAX_OUTPUT_RATIO * input_bytes), _OUTPUT_MAXIMUM)


class _BoundedWriter:
    """Refuses the write that would pass the limit, before it happens.

    Gathers small pieces into blocks, since a large value is written member by
    member and the file behind may compress.
    """

    def __init__(self, out: _Writer, limit: int) -> None:
        self._out = out
        self._left = limit
        self._pending = bytearray()

    def write(self, data: bytes, /) -> object:
        if len(data) > self._left:
            raise SarifError(
                "resource_limit",
                "The cleaned copy of the document would be too large to keep.",
            )
        self._left -= len(data)
        self._pending += data
        if len(self._pending) >= _BLOCK_BYTES:
            self.flush()
        return len(data)

    def flush(self) -> None:
        if self._pending:
            self._out.write(bytes(self._pending))
            self._pending.clear()


# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return type(value) is int and -_INT_MAX <= value <= _INT_MAX


def _one_of(allowed: frozenset[str]) -> Callable[[object], bool]:
    return lambda value: isinstance(value, str) and value in allowed


def _matches(pattern: re.Pattern[str]) -> Callable[[object], bool]:
    return lambda value: isinstance(value, str) and pattern.fullmatch(value) is not None


def _is_text(value: object) -> bool:
    return isinstance(value, str)


def _is_short_text(value: object) -> bool:
    return isinstance(value, str) and len(value) <= _SHORT_ID_MAX


def _is_score(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    if isinstance(value, str) and len(value) > _SCORE_CHARS:
        return False
    return parse_security_severity(value) is not None


def _allowed(
    source: object, rules: tuple[tuple[str, Callable[[object], bool]], ...]
) -> dict[str, Any]:
    """The members of ``source`` that are listed and pass their check."""
    members = as_dict(source)
    return {key: members[key] for key, check in rules if key in members and check(members[key])}


def _rebuild(items: list[Any], build: Callable[[Any], Any]) -> list[Any]:
    """``[build(item) for item in items]`` in the same list.

    Each original is freed as its replacement is made. A second list would hold
    every one of both, and one of these can be as long as the document.
    """
    for index, item in enumerate(items):
        items[index] = build(item)
    return items


def _with(target: dict[str, Any], key: str, value: Any) -> None:
    """Set ``key`` unless the value is empty: an allow list must not make an
    empty member out of nothing, or a small document grows."""
    if value or value == 0:
        target[key] = value


def _location_uri(value: str, *, dast: bool) -> str:
    if dast:
        return normalize_dast_url(reveal_scheme(strip_unsafe(value).replace("\\", "/")))
    return scrub_uri(value)


def _image_reference(value: str) -> str:
    """An image reference with nothing that could be a credential.

    The only ``@`` a reference has introduces its digest. Anything up to any
    other one is taken for user information and dropped, whatever stands in it,
    and a query or fragment goes as it does for a container ``scan_target``.
    """
    text = reveal_scheme(strip_unsafe(value)).strip()
    cut = 0
    at = text.find("@")
    while at >= 0:
        if _IMAGE_DIGEST.match(text, at + 1) is None:
            cut = at + 1
        at = text.find("@", at + 1)
    return scrub_uri(text[cut:]).partition("#")[0].partition("?")[0]


def _reference(value: object) -> str:
    """``value`` cleaned, or ``""`` when it is not a reference we keep."""
    if not isinstance(value, str) or len(value) > _REFERENCE_MAX_CHARS:
        return ""
    return _image_reference(value)


def _scanned(properties: object) -> dict[str, Any]:
    """What of a run's property bag says what was scanned."""
    members = as_dict(properties)
    kept: dict[str, Any] = {}
    for key in _SCANNED_TEXT_KEYS:
        _with(kept, key, _reference(members.get(key)))
    for key in _SCANNED_LIST_KEYS:
        entries: list[str] = []
        for entry in as_list(members.get(key)):
            reference = _reference(entry)
            if reference:
                entries.append(reference)
                if len(entries) >= _REFERENCE_MAX_ENTRIES:
                    break
        _with(kept, key, entries)
    return kept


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
                value[key] = scrub_uri(item)
            elif key.endswith("Uris") and isinstance(item, list):
                _rebuild(
                    item,
                    lambda entry: scrub_uri(entry)
                    if isinstance(entry, str)
                    else _sanitize(entry, dast=dast),
                )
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


def _artifact_location(value: object, *, dast: bool) -> dict[str, Any]:
    kept = _allowed(value, (("uri", _is_text), ("uriBaseId", _is_short_text), ("index", _is_int)))
    cleaned: dict[str, Any] = _sanitize(kept, dast=dast)
    return cleaned


def _bare_location(value: object, *, dast: bool) -> dict[str, Any]:
    """Which file and where in it, nothing else."""
    physical = as_dict(as_dict(value).get("physicalLocation"))
    kept: dict[str, Any] = {}
    _with(
        kept,
        "artifactLocation",
        _artifact_location(physical.get("artifactLocation"), dast=dast),
    )
    _with(
        kept,
        "region",
        _allowed(physical.get("region"), tuple((name, _is_int) for name in _REGION_NUMBERS)),
    )
    return {"physicalLocation": kept} if kept else {}


def _had_text(message: object) -> bool:
    members = as_dict(message)
    return "text" in members or "id" in members


def _message_instead(source: dict[str, Any], target: dict[str, Any], text: str) -> None:
    """A message saying something is replaced by ``text``. One that said
    nothing stays empty, and a missing one stays missing."""
    if "message" in source:
        target["message"] = {"text": text} if _had_text(source["message"]) else {}


# ---------------------------------------------------------------------------
# Invocations and notifications
# ---------------------------------------------------------------------------


def _rule_pointer(value: object) -> dict[str, Any]:
    """A ``reportingDescriptorReference``: ids only."""
    kept = _allowed(
        value, (("id", _is_short_text), ("index", _is_int), ("guid", _matches(_GUID)))
    )
    component = _allowed(as_dict(value).get("toolComponent"), (("index", _is_int),))
    _with(kept, "toolComponent", component)
    return kept


def _notification(value: object, *, dast: bool) -> dict[str, Any]:
    source = as_dict(value)
    kept = _allowed(
        source,
        (
            ("level", _one_of(_LEVELS)),
            ("timeUtc", _matches(_UTC_TIME)),
            ("threadId", _is_int),
        ),
    )
    for key in ("descriptor", "associatedRule"):
        _with(kept, key, _rule_pointer(source.get(key)))
    _message_instead(source, kept, REMOVED_MESSAGE)
    if isinstance(source.get("locations"), list):
        kept["locations"] = _rebuild(
            as_list(source["locations"]), lambda item: _bare_location(item, dast=dast)
        )
    return kept


def _invocation(value: object, *, dast: bool) -> dict[str, Any]:
    source = as_dict(value)
    kept = _allowed(
        source,
        (
            ("executionSuccessful", lambda item: isinstance(item, bool)),
            ("exitCode", _is_int),
            ("startTimeUtc", _matches(_UTC_TIME)),
            ("endTimeUtc", _matches(_UTC_TIME)),
        ),
    )
    for key in _NOTIFICATION_LISTS:
        if isinstance(source.get(key), list):
            kept[key] = _rebuild(
                as_list(source[key]), lambda item: _notification(item, dast=dast)
            )
    return kept


def _conversion(value: object, *, dast: bool) -> dict[str, Any]:
    source = as_dict(value)
    kept: dict[str, Any] = {}
    if "tool" in source:
        kept["tool"] = _sanitize(source["tool"], dast=dast)
    if "invocation" in source:
        kept["invocation"] = _invocation(source["invocation"], dast=dast)
    if isinstance(source.get("analysisToolLogFiles"), list):
        kept["analysisToolLogFiles"] = _rebuild(
            as_list(source["analysisToolLogFiles"]),
            lambda item: _artifact_location(item, dast=dast),
        )
    return kept


def _artifacts(value: object, *, dast: bool) -> Any:
    for entry in as_list(value):
        if isinstance(entry, dict):
            for key in _DROP_FROM_ARTIFACT:
                entry.pop(key, None)
            location = entry.get("location")
            if isinstance(location, dict):
                location.pop("description", None)
    return _sanitize(value, dast=dast)


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


def _secret_result(result: dict[str, Any], commit: str, *, dast: bool) -> dict[str, Any]:
    """Rebuilt from an allow list: a secret can sit in any other member."""
    kept = _allowed(
        result,
        (
            ("ruleId", _is_text),
            ("ruleIndex", _is_int),
            ("level", _one_of(_LEVELS)),
            ("kind", _one_of(_KINDS)),
            ("baselineState", _one_of(_BASELINE_STATES)),
            ("guid", _matches(_GUID)),
            ("correlationGuid", _matches(_GUID)),
        ),
    )
    reference = as_dict(result.get("rule"))
    rule = _allowed(reference, (("id", _is_text), ("index", _is_int)))
    _with(
        rule,
        "toolComponent",
        _allowed(reference.get("toolComponent"), (("index", _is_int),)),
    )
    _with(kept, "rule", rule)
    _message_instead(result, kept, REPLACED_MESSAGE)
    if isinstance(result.get("locations"), list):
        kept["locations"] = _rebuild(
            as_list(result["locations"]), lambda item: _bare_location(item, dast=dast)
        )
    if isinstance(result.get("suppressions"), list):
        suppressions = as_list(result["suppressions"])
        suppressions[:] = (item for item in suppressions if isinstance(item, dict))
        kept["suppressions"] = _rebuild(
            suppressions,
            lambda item: _allowed(
                item,
                (
                    ("kind", _one_of(_SUPPRESSION_KINDS)),
                    ("status", _one_of(_SUPPRESSION_STATUSES)),
                ),
            ),
        )
    if commit:
        kept["partialFingerprints"] = {"commitSha": commit}
    _with(
        kept,
        "properties",
        _allowed(result.get("properties"), (("security-severity", _is_score),)),
    )
    return kept


def _plain_result(
    result: dict[str, Any], *, replace_message: bool, zap: bool, dast: bool
) -> dict[str, Any]:
    cleaned: dict[str, Any] = _sanitize(result, dast=dast)
    if replace_message:
        _message_instead(cleaned, cleaned, REPLACED_MESSAGE)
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


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def _components(tool: object) -> list[list[object]]:
    """The rule lists of ``driver`` and then of each extension."""
    members = as_dict(tool)
    found = [as_list(as_dict(members.get("driver")).get("rules"))]
    found += [as_list(as_dict(item).get("rules")) for item in as_list(members.get("extensions"))]
    return found


def _descriptor_judge(run: _Run, context: _Context) -> Callable[[int, int], bool]:
    """Whether the descriptor at ``(component, position)`` is a secret rule by
    itself, asked the way a result naming it would be."""
    classify = run.rules.descriptor_classifier()

    def is_secret(component: int, position: int) -> bool:
        identity, info, traits = classify(component, position)
        view = ResultView(result={}, identity=identity, rule=info, traits=traits)
        return context._is_secret(view)

    return is_secret


def _with_parents(identities: set[str], listed: dict[str, str]) -> set[str]:
    """The listed ids among ``identities`` and their ``parent/...`` prefixes.

    Once per distinct id, after all results, and without ever splitting the
    string: an id can be as long as the document. A prefix is cut only when
    some listed id has that length.
    """
    lengths = {len(rule_id) for rule_id in listed}
    found: set[str] = set()
    for identity in identities:
        if identity in listed:
            found.add(listed[identity])
        end = identity.find("/")
        for _ in range(MAX_RULE_ID_PARENTS):
            if end < 0:
                break
            if end in lengths:
                parent = listed.get(identity[:end])
                if parent is not None:
                    found.add(parent)
            end = identity.find("/", end + 1)
    return found


def _secret_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """A secret rule's descriptor, from an allow list."""
    kept = _allowed(
        rule, (("id", _is_text), ("name", _is_short_text), ("guid", _matches(_GUID)))
    )
    short = _allowed(rule.get("shortDescription"), (("text", _is_text),))
    _with(kept, "shortDescription", short)
    _with(
        kept,
        "defaultConfiguration",
        _allowed(rule.get("defaultConfiguration"), (("level", _one_of(_LEVELS)),)),
    )
    bag = as_dict(rule.get("properties"))
    properties = _allowed(bag, (("security-severity", _is_score),))
    if isinstance(bag.get("tags"), list):
        properties["tags"] = [tag for tag in as_list(bag["tags"]) if _is_short_text(tag)]
    _with(kept, "properties", properties)
    return kept


def _tool(
    tool: object,
    secret_ids: set[str],
    secret_positions: set[tuple[int, int]],
    is_secret: Callable[[int, int], bool],
    *,
    dast: bool,
) -> Any:
    """``secret_ids`` and ``secret_positions`` are what the results made
    secret; ``is_secret`` adds the descriptors that are secret by themselves."""
    secret: set[str] = set()
    if secret_ids:
        listed: dict[str, str] = {}
        for rules in _components(tool):
            for rule in rules:
                rule_id = as_dict(rule).get("id")
                if isinstance(rule_id, str):
                    listed.setdefault(rule_id, rule_id)
        secret = _with_parents(secret_ids, listed)
    for component, rules in enumerate(_components(tool)):
        for position, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            rule_id = rule.get("id")
            if (
                is_secret(component, position)
                or (component, position) in secret_positions
                or (isinstance(rule_id, str) and rule_id in secret)
            ):
                # In place: the lists are the ones inside ``tool``.
                rules[position] = _secret_rule(rule)
    return _sanitize(tool, dast=dast)


def _referenced_position(result: dict[str, Any]) -> tuple[int, int] | None:
    reference = as_dict(result.get("rule"))
    component = as_dict(reference.get("toolComponent")).get("index")
    position = result.get("ruleIndex", reference.get("index"))
    if type(position) is not int:
        return None
    return (component + 1 if type(component) is int else 0), position


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


_ENCODER = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _encode(value: Any) -> bytes:
    # ``replace`` covers lone surrogates, which JSON escapes can produce.
    return _ENCODER.encode(value).encode("utf-8", "replace")


def _write_value(out: _Writer, value: Any, depth: int) -> None:
    """Write ``value`` member by member down to ``depth``.

    Encoding a large object in one piece builds a string for every token and
    then the whole text, beside the object itself.
    """
    if depth > 0 and isinstance(value, dict) and value:
        for index, (key, item) in enumerate(value.items()):
            out.write((b"," if index else b"{") + _encode(key) + b":")
            _write_value(out, item, depth - 1)
        out.write(b"}")
    elif depth > 0 and isinstance(value, list) and value:
        out.write(b"[")
        for index, item in enumerate(value):
            if index:
                out.write(b",")
            _write_value(out, item, depth - 1)
        out.write(b"]")
    else:
        out.write(_encode(value))


def _write_run(out: _Writer, text: str, run: _Run, context: _Context, *, dast: bool) -> None:
    zap = context.tool_family == "zap"
    uri_dast = dast or zap
    packages = context.check_type in PACKAGE_CHECK_TYPES or context.tool_family == "grype"
    secret_positions: set[tuple[int, int]] = set()
    secret_ids: set[str] = set()
    out.write(b"{")
    first = True
    if run.results_at is not None:
        out.write(b'"results":[')
        for position, result in _iter_results(text, run):
            view, _ = context._view(result, run)
            if context._is_secret(view):
                # The id only. Its parents are worked out once, afterwards.
                secret_ids.add(view.identity.raw)
                referenced = _referenced_position(result)
                if referenced is not None:
                    secret_positions.add(referenced)
                cleaned = _secret_result(result, _commit(result), dast=uri_dast)
            else:
                replace = packages and context.adapter.message_override(view) is not None
                cleaned = _plain_result(result, replace_message=replace, zap=zap, dast=uri_dast)
            if position:
                out.write(b",")
            _write_value(out, cleaned, _RESULT_DEPTH)
        out.write(b"]")
        first = False
    for key, value in run.members.items():
        if key in _DROP_EVERYWHERE or key == "tool":
            continue
        if key == "properties":
            cleaned_value: Any = _scanned(value)
            if not cleaned_value:
                continue
        elif key == "invocations":
            cleaned_value = _rebuild(
                as_list(value), lambda item: _invocation(item, dast=uri_dast)
            )
        elif key == "conversion":
            cleaned_value = _conversion(value, dast=uri_dast)
        elif key == "artifacts":
            cleaned_value = _artifacts(value, dast=uri_dast)
        else:
            cleaned_value = _sanitize({key: value}, dast=uri_dast).get(key)
        out.write((b"" if first else b",") + _encode(key) + b":")
        _write_value(out, cleaned_value, _MEMBER_DEPTH)
        first = False
    if "tool" in run.members:
        # Last, because which rules the results made secret is known only now.
        # The descriptors are untouched until here, as their judge needs.
        tool = _tool(
            run.members["tool"],
            secret_ids,
            secret_positions,
            _descriptor_judge(run, context),
            dast=uri_dast,
        )
        out.write((b"" if first else b",") + b'"tool":')
        _write_value(out, tool, _MEMBER_DEPTH)
    out.write(b"}")


def _write(data: bytes, out: _Writer, check_type: str, limits: NormalizerLimits) -> None:
    text, _, _, runs, context = _open_document(data, check_type, limits)
    bounded = _BoundedWriter(out, cleaned_output_limit(len(data)))
    bounded.write(b'{"version":' + _encode(SARIF_VERSION) + b',"runs":[')
    for index, run in enumerate(runs):
        if index:
            bounded.write(b",")
        _write_run(bounded, text, run, context, dast=check_type == "dast")
    bounded.write(b"]}")
    bounded.flush()


def write_cleaned_sarif(
    data: bytes, out: _Writer, *, check_type: str, limits: NormalizerLimits | None = None
) -> None:
    """Write the cleaned copy of ``data`` (decompressed bytes) to ``out``.

    Call it only for a document :func:`.normalize_sarif` accepted. Raises
    :class:`~.errors.SarifError`: a deliberate refusal such as too large a copy
    (``resource_limit``), or ``internal_error`` for anything this module did
    not expect, which the caller treats as it treats the normalizer's.
    ``OSError`` and the task time limits pass through. Part of the output may
    have been written when it raises, so the caller writes to a file it
    discards on failure.
    """
    if check_type in NO_DOCUMENT_CHECK_TYPES:
        raise SarifError("invalid_argument", "This check type keeps no document.")
    try:
        _write(data, out, check_type, limits or NormalizerLimits())
    except (SarifError, OSError):
        raise
    except Exception as exc:
        # ``MemoryError`` included: the normalizer accepted this document, so
        # failing here is not yet a statement about it.
        if any(base.__name__ in _PASSTHROUGH_EXCEPTIONS for base in type(exc).__mro__):
            raise
        # Not chained: the original message can quote the document.
        raise SarifError(
            "internal_error",
            f"The cleaned copy of the document could not be made ({type(exc).__name__}).",
        ) from None


__all__ = [
    "NO_DOCUMENT_CHECK_TYPES",
    "REMOVED_MESSAGE",
    "REPLACED_MESSAGE",
    "cleaned_output_limit",
    "write_cleaned_sarif",
]
