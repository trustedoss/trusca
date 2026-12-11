# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""SARIF 2.1.0 to ``security_check_*`` rows. Pure: no I/O, no logging.

The results are read in four passes over the same text, each holding one decoded
result at a time:

1. structure: validate the JSON, record where each ``results`` array starts and
   decode everything else;
2. repeated values (spec 6.5): find ``resource`` values that appear on more than
   one start line within a rule and file;
3. aggregate: final fingerprint, severity and counts per result, keeping only a
   small record per fingerprint and applying the storage cap;
4. materialize: build the full row for the one representative of each kept
   fingerprint.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from models.security_check import RAW_INPUTS_MAX_BYTES, TAGS_MAX_ITEMS
from models.security_check_vocab import (
    BASELINE_INELIGIBLE_NORMALIZER_REASONS,
    BASELINE_STATE_VALUES,
    CHECK_TYPE_VALUES,
    DEFAULT_RESULT_KIND,
    RESULT_KIND_VALUES,
)

from . import json_reader
from .adapters import (
    WARNING_AMBIGUOUS_PURL,
    WARNING_PACKAGE_IDENTITY_MISSING,
    PackageIdentity,
    ResultView,
    ToolAdapter,
    adapter_for,
    is_semgrep_secret,
    is_snippet_gate,
)
from .catalog import (
    PACKAGE_CHECK_TYPES,
    RULES_FIRED_ONLY,
    RULES_FULL,
    effective_tool_version,
    rules_listing_for,
)
from .errors import SarifError
from .fingerprint import (
    BASIS_LINE,
    BASIS_PACKAGE,
    BASIS_RESOURCE,
    FINGERPRINT_VERSION,
    PACKAGE_KIND_PURL,
    PACKAGE_KIND_REF,
    PACKAGE_VALUE_MAX,
    VULNERABILITY_REF_MAX,
    line_value,
    package_fingerprint,
    secret_line_value,
    snippet_sha256,
    tool_fingerprint,
)
from .records import NormalizedDocument, NormalizedResult, RunSummary
from .rules import RuleIndex, RuleText, clean_tags, secret_markers
from .severity import (
    LEVEL_SEVERITY,
    SEVERITY_RANK,
    SOURCE_SECURITY_SEVERITY,
    SOURCE_TOOL,
    parse_security_severity,
    resolve_level,
    severity_from_score,
)
from .targets import clean_tool_name, normalize_tool_family
from .text import as_dict, as_list, bound_identity, clean_display
from .uris import LOCATION_URI_MAX, UriResolver, scrub_uri

NORMALIZER_VERSION = 1
SARIF_VERSION = "2.1.0"

MESSAGE_MAX = 2000
RESOURCE_KEY_MAX = 512
NOTIFICATION_URIS_MAX = 50
SECRET_MESSAGE_FALLBACK = "Secret finding (tool message removed)"  # noqa: S105

REASON_PROCESSING_FAILED = "processing_failed"
REASON_TOOL_EXECUTION_FAILED = "tool_execution_failed"
REASON_TRUNCATED = "truncated"
REASON_RESULTS_MISSING = "results_missing"

#: SARIF ``result.kind`` values that are only counted.
NON_FAILING_KINDS: frozenset[str] = frozenset({"pass", "notApplicable", "informational"})
_BASELINE_ABSENT = "absent"

_COMMIT = re.compile(r"[0-9a-f]{4,64}")
_INT32_MAX = 2**31 - 1
#: Celery's soft time limit exception, matched by name so that this module does
#: not import the task runtime.
_PASSTHROUGH_EXCEPTIONS = frozenset({"SoftTimeLimitExceeded", "TimeLimitExceeded"})


@dataclass(frozen=True)
class NormalizerLimits:
    """Bounds. Defaults follow spec 2.4; the caller reads any overrides."""

    #: ``SECURITY_CHECK_DOCUMENT_MAX_BYTES``
    max_document_bytes: int = 64 * 1024 * 1024
    max_nesting_depth: int = 64
    #: Containers plus separators. Bounds the decoded object tree.
    max_json_values: int = 8_000_000
    max_sarif_runs: int = 20
    #: Stored occurrence rows per SARIF run.
    max_stored_results_per_run: int = 25_000
    #: Stored occurrence rows per document, most severe first. Reaching either
    #: cap marks the run truncated.
    max_stored_results_per_document: int = 100_000
    #: ``SECURITY_CHECK_RULES_MAX``
    max_rule_ids: int = 20_000


@dataclass
class _Run:
    members: dict[str, object]
    results_at: int | None
    rules: RuleIndex
    uris: UriResolver


@dataclass(frozen=True)
class _Evaluated:
    """Identity inputs of one storable result."""

    view: ResultView
    location_uri: str
    start_line: int | None
    secret: bool
    commit: str
    result_kind: str
    baseline_state: str | None
    suppressed: bool
    rule_id: str
    package: PackageIdentity | None
    package_missing: bool
    resource_key: str | None
    snippet_hash: str | None
    #: The ``resource`` value before repeated-value detection, if any.
    resource_value: str | None


@dataclass(slots=True)
class _Aggregate:
    """Everything kept per fingerprint until the representative is built."""

    rank: int
    suppressed: bool
    run_index: int
    position: int
    count: int
    all_suppressed: bool
    downgraded: bool

    def order(self) -> tuple[bool, int, int, int]:
        """Representative order: open before suppressed, then most severe."""
        return (self.suppressed, self.rank, self.run_index, self.position)

    def merge(self, other: _Aggregate) -> None:
        self.count += other.count
        self.all_suppressed = self.all_suppressed and other.all_suppressed
        if other.order() < self.order():
            self.rank = other.rank
            self.suppressed = other.suppressed
            self.run_index = other.run_index
            self.position = other.position
            self.downgraded = other.downgraded


# ---------------------------------------------------------------------------
# Structure
# ---------------------------------------------------------------------------


def _structure_error(message: str) -> SarifError:
    return SarifError("invalid_structure", message)


def _decode_text(data: bytes, limits: NormalizerLimits) -> str:
    if len(data) > limits.max_document_bytes:
        raise SarifError("resource_limit", "The document is larger than the size limit.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SarifError("invalid_encoding", "The document is not valid UTF-8.") from None


def _read_run(text: str, pos: int) -> tuple[dict[str, object], int | None, int]:
    members: dict[str, object] = {}
    results_at: int | None = None

    def check_result(at: int) -> int:
        value, end = json_reader.decode_value(text, at)
        if not isinstance(value, dict):
            raise _structure_error("Every entry of a results array must be an object.")
        return end

    def member(key: str, at: int) -> int:
        nonlocal results_at
        if key == "results":
            if json_reader.peek(text, at) == "[":
                results_at = at
                return json_reader.walk_array(text, at, check_result)
            results_at = None
        value, end = json_reader.decode_value(text, at)
        if key != "results":
            members[key] = value
        return end

    end = json_reader.walk_object(text, pos, member)
    return members, results_at, end


def _read_document(
    text: str, limits: NormalizerLimits
) -> list[tuple[dict[str, object], int | None]]:
    if json_reader.peek(text, 0) != "{":
        raise SarifError("not_json_object", "The document is not a JSON object.")
    version: object = None
    runs: list[tuple[dict[str, object], int | None]] | None = None

    def run_element(at: int) -> int:
        assert runs is not None
        if len(runs) >= limits.max_sarif_runs:
            raise SarifError(
                "too_many_runs",
                f"The document has more than {limits.max_sarif_runs} SARIF runs.",
            )
        if json_reader.peek(text, at) != "{":
            raise _structure_error("Every entry of the runs array must be an object.")
        members, results_at, end = _read_run(text, at)
        runs.append((members, results_at))
        return end

    def top_member(key: str, at: int) -> int:
        nonlocal version, runs
        if key == "runs":
            if json_reader.peek(text, at) != "[":
                raise _structure_error("runs must be an array.")
            runs = []
            return json_reader.walk_array(text, at, run_element)
        value, end = json_reader.decode_value(text, at)
        if key == "version":
            version = value
        return end

    end = json_reader.walk_object(text, 0, top_member)
    if json_reader.skip_ws(text, end) != len(text):
        raise SarifError("invalid_json", "The document is not valid JSON.")
    if version != SARIF_VERSION:
        raise SarifError("unsupported_version", f"Only SARIF {SARIF_VERSION} is supported.")
    if not runs:
        raise _structure_error("The document has no SARIF run.")
    return runs


def _tool_driver(members: dict[str, object]) -> dict[str, object]:
    return as_dict(as_dict(members.get("tool")).get("driver"))


def _identify_tool(runs: list[tuple[dict[str, object], int | None]]) -> tuple[str, str]:
    """``(tool_name, tool_family)``; every run must share one family."""
    names: dict[str, str] = {}
    first_name = ""
    for members, _ in runs:
        name = clean_tool_name(_tool_driver(members).get("name"))
        family = normalize_tool_family(name)
        if not family:
            raise SarifError("tool_name_missing", "A SARIF run has no tool.driver.name.")
        first_name = first_name or name
        names.setdefault(family, name)
    if len(names) > 1:
        listed = ", ".join(list(names.values())[:5])
        raise SarifError(
            "multiple_tool_families",
            f"One document may hold results of one tool only. Found: {listed}.",
        )
    return first_name, next(iter(names))


# ---------------------------------------------------------------------------
# Per-result evaluation
# ---------------------------------------------------------------------------


def _line_number(value: object) -> int | None:
    return value if type(value) is int and 1 <= value <= _INT32_MAX else None


def _result_kind(result: dict[str, object]) -> str | None:
    """The stored kind, or ``None`` when the result is only counted."""
    kind = result.get("kind")
    if isinstance(kind, str):
        if kind in NON_FAILING_KINDS:
            return None
        if kind in RESULT_KIND_VALUES:
            return kind
    # Absent means ``fail``; so does a value outside SARIF, which must not
    # make a finding disappear.
    return DEFAULT_RESULT_KIND


def _is_suppressed(result: dict[str, object]) -> bool:
    return any(
        isinstance(item, dict) and item.get("status") != "rejected"
        for item in as_list(result.get("suppressions"))
    )


def _commit(result: dict[str, object]) -> str:
    """``partialFingerprints.commitSha``, the only partial fingerprint read."""
    value = as_dict(result.get("partialFingerprints")).get("commitSha")
    if not isinstance(value, str) or len(value) > 64:
        return ""
    lowered = value.strip().lower()
    return lowered if _COMMIT.fullmatch(lowered) else ""


class _Context:
    def __init__(self, check_type: str, tool_family: str, adapter: ToolAdapter) -> None:
        self.check_type = check_type
        self.tool_family = tool_family
        self.adapter = adapter

    def _view(self, result: dict[str, object], run: _Run) -> tuple[ResultView, dict[str, object]]:
        identity, rule, traits = run.rules.lookup(result)
        locations = result.get("locations")
        first = as_dict(locations[0]) if isinstance(locations, list) and locations else {}
        physical = as_dict(first.get("physicalLocation"))
        message = as_dict(first.get("message")).get("text")
        artifact_location = as_dict(physical.get("artifactLocation"))
        artifact_uri = artifact_location.get("uri")
        view = ResultView(
            result=result,
            identity=identity,
            rule=rule,
            traits=traits,
            region=as_dict(physical.get("region")),
            location_message=message if isinstance(message, str) else "",
            artifact_uri=artifact_uri if isinstance(artifact_uri, str) else "",
        )
        return view, artifact_location

    def _is_secret(self, view: ResultView) -> bool:
        if self.check_type == "secret_detection":
            return True
        if view.traits.secret_tag or self.adapter.is_secret_rule(view):
            return True
        # Defense in depth for spellings the alias table does not list: the
        # family (and so the fingerprint) stays as it is.
        if self.tool_family.startswith("semgrep") and is_semgrep_secret(view):
            return True
        result_tags = as_list(as_dict(view.result.get("properties")).get("tags"))
        return secret_markers(result_tags)[0]

    def evaluate(self, result: dict[str, object], run: _Run) -> _Evaluated | None:
        """``None`` for results that create no row (non-failing, absent)."""
        kind = _result_kind(result)
        state = result.get("baselineState")
        if kind is None or state == _BASELINE_ABSENT:
            return None
        view, artifact_location = self._view(result, run)
        location_uri = run.uris.resolve(artifact_location)
        start_line = _line_number(view.region.get("startLine"))
        secret = self._is_secret(view)

        package: PackageIdentity | None = None
        package_missing = False
        resource_key: str | None = None
        snippet_hash: str | None = None
        resource_value: str | None = None
        commit = _commit(result) if secret else ""
        if secret:
            resource_key = commit or None
        elif self.check_type in PACKAGE_CHECK_TYPES:
            package = self.adapter.package_identity(view)
            package_missing = package is None
        else:
            if is_snippet_gate(self.check_type):
                snippet_hash = snippet_sha256(as_dict(view.region.get("snippet")).get("text"))
            value = self.adapter.resource_value(self.check_type, view)
            if value is not None:
                resource_key = bound_identity(value, RESOURCE_KEY_MAX)
                resource_value = resource_key
            elif self.adapter.uses_snippet_resource(self.check_type):
                resource_value = snippet_hash
        return _Evaluated(
            view=view,
            location_uri=location_uri,
            start_line=start_line,
            secret=secret,
            commit=commit,
            result_kind=kind,
            baseline_state=(
                state if isinstance(state, str) and state in BASELINE_STATE_VALUES else None
            ),
            suppressed=_is_suppressed(result),
            rule_id=view.identity.bounded,
            package=package,
            package_missing=package_missing,
            resource_key=resource_key,
            snippet_hash=snippet_hash,
            resource_value=resource_value,
        )

    def fingerprint(self, item: _Evaluated, repeated: set[bytes]) -> tuple[str, str]:
        """``(fingerprint, basis)``."""
        if item.package is not None:
            digest = package_fingerprint(
                self.check_type,
                item.package.kind,
                bound_identity(item.package.value, PACKAGE_VALUE_MAX),
                bound_identity(item.package.vulnerability_ref, VULNERABILITY_REF_MAX),
            )
            return digest, BASIS_PACKAGE
        if item.secret:
            basis, value = BASIS_LINE, secret_line_value(item.commit, item.start_line)
        elif item.resource_value is not None and _repeat_key(item) not in repeated:
            basis, value = BASIS_RESOURCE, item.resource_value
        else:
            basis, value = BASIS_LINE, line_value(item.start_line)
        digest = tool_fingerprint(
            self.check_type, self.tool_family, item.rule_id, item.location_uri, basis, value
        )
        return digest, basis

    def severity(self, item: _Evaluated) -> tuple[str, str, str, Decimal | None]:
        """``(severity, source, sarif_level, security_severity)``."""
        view = item.view
        level, level_source = resolve_level(view.result.get("level"), view.rule.default_level)
        score = parse_security_severity(
            as_dict(view.result.get("properties")).get("security-severity")
        )
        if score is None:
            score = parse_security_severity(view.rule.security_severity)
        severity = severity_from_score(score)
        if severity is not None:
            return severity, SOURCE_SECURITY_SEVERITY, level, score
        severity = self.adapter.tool_severity(view.rule)
        if severity is not None:
            return severity, SOURCE_TOOL, level, score
        return LEVEL_SEVERITY[level], level_source, level, score

    def _message(self, item: _Evaluated, rule: RuleText | None) -> tuple[str, RuleText | None]:
        """``(message, the rule row it is the description of)``."""
        view = item.view
        from_string = ""
        if item.secret:
            # Never ``message`` or ``fullDescription``: both can quote the
            # matched line (Trivy puts the variable name in the latter).
            text = view.rule.short_description or SECRET_MESSAGE_FALLBACK
        else:
            override = self.adapter.message_override(view)
            if override is not None:
                text = override
            else:
                message = as_dict(view.result.get("message"))
                text = clean_display(message.get("text"), MESSAGE_MAX, keep_newlines=True)
                if not text:
                    from_string = view.rule.message_string(message.get("id"))
                    text = from_string or view.rule.short_description
        if rule is not None and text and text == rule.description:
            return text, rule
        if from_string:
            return text, view.rule.message_text(from_string)
        return text, None

    def _raw_inputs(self, item: _Evaluated) -> dict[str, Any] | None:
        values = self.adapter.raw_inputs(item.view)
        if item.secret:
            # Trivy puts the file path there. Anything else could quote the
            # matched text, so only an exact copy of the path is kept.
            view = item.view
            # A path with an ``@`` could hold ``user:password@host`` in a
            # form the URL scrubber does not see.
            message = view.location_message
            keep = message == view.artifact_uri and "@" not in message
            # A URI like any other stored one: the same rule applies.
            values = {
                k: scrub_uri(str(v))
                for k, v in values.items()
                if k == "location_message" and keep
            }
        return _fit_raw_inputs(values)

    def build(
        self, item: _Evaluated, aggregate: _Aggregate, fingerprint: str, basis: str
    ) -> NormalizedResult:
        severity, source, level, score = self.severity(item)
        tags = list(item.view.rule.tags)
        if not item.secret:
            result_tags = clean_tags(
                as_list(as_dict(item.view.result.get("properties")).get("tags"))
            )
            tags = list(dict.fromkeys(tags + result_tags))
        rule = item.view.rule.secret_stored if item.secret else item.view.rule.stored
        message, message_info = self._message(item, rule)
        package = item.package
        vulnerability_ref = None
        purl = None
        package_ref = None
        if package is not None:
            vulnerability_ref = bound_identity(package.vulnerability_ref, VULNERABILITY_REF_MAX)
            value = bound_identity(package.value, PACKAGE_VALUE_MAX)
            if package.kind == PACKAGE_KIND_PURL:
                purl = value
            elif package.kind == PACKAGE_KIND_REF:
                package_ref = value
        end_line = _line_number(item.view.region.get("endLine"))
        return NormalizedResult(
            rule_id=item.rule_id,
            severity=severity,
            sarif_level=level,
            security_severity=score,
            fingerprint=fingerprint,
            fingerprint_version=FINGERPRINT_VERSION,
            fingerprint_basis=basis,
            # The version 1 allow-list of tool fingerprint keys is empty.
            tool_fingerprints=None,
            rule_tool_family=self.tool_family,
            location_uri=item.location_uri or None,
            start_line=item.start_line,
            end_line=end_line,
            resource_key=item.resource_key,
            snippet_sha256=item.snippet_hash,
            package_purl=purl,
            package_ref=package_ref,
            raw_inputs=self._raw_inputs(item),
            vulnerability_ref=vulnerability_ref,
            message=message[:MESSAGE_MAX],
            help_uri=rule.help_uri if rule else None,
            tags=tags[:TAGS_MAX_ITEMS],
            result_kind=item.result_kind,
            baseline_state=item.baseline_state,
            tool_suppressed=aggregate.all_suppressed,
            secret_category=item.secret,
            occurrence_count=aggregate.count,
            severity_source=source,
            rule_info=rule,
            message_info=message_info,
        )


def _fit_raw_inputs(values: dict[str, object]) -> dict[str, Any] | None:
    """Keep whole values within the column cap.

    A cut raw value would be re-processed into something else later, so a value
    that does not fit is left out instead.
    """
    kept: dict[str, Any] = {}
    for key, value in values.items():
        candidate = {**kept, key: value}
        # Default separators match how PostgreSQL renders ``jsonb::text``.
        if len(json.dumps(candidate, ensure_ascii=False).encode("utf-8")) <= RAW_INPUTS_MAX_BYTES:
            kept = candidate
    return kept or None


# ---------------------------------------------------------------------------
# Run-level values
# ---------------------------------------------------------------------------


def _invocations(runs: list[_Run]) -> Iterator[tuple[_Run, dict[str, object]]]:
    for run in runs:
        for invocation in as_list(run.members.get("invocations")):
            yield run, as_dict(invocation)


def _invocation_summary(runs: list[_Run]) -> tuple[bool, int | None, int, list[str] | None]:
    """``(execution failed, exit code, notification count, notification uris)``."""
    failed = False
    exit_codes: set[int | None] = set()
    count = 0
    uris: dict[str, None] = {}
    for run, invocation in _invocations(runs):
        failed = failed or invocation.get("executionSuccessful") is False
        code = invocation.get("exitCode")
        exit_codes.add(
            code if type(code) is int and -_INT32_MAX - 1 <= code <= _INT32_MAX else None
        )
        # Notification messages are never read: Semgrep quotes source lines.
        for notification in as_list(invocation.get("toolExecutionNotifications")):
            count += 1
            for location in as_list(as_dict(notification).get("locations")):
                if len(uris) >= NOTIFICATION_URIS_MAX:
                    break
                physical = as_dict(as_dict(location).get("physicalLocation"))
                uri = run.uris.resolve(physical.get("artifactLocation"))
                if uri:
                    uris[uri] = None
    exit_code = next(iter(exit_codes)) if len(exit_codes) == 1 else None
    return failed, exit_code, min(count, _INT32_MAX), list(uris) or None


def _tool_version(runs: list[_Run], tool_family: str) -> str | None:
    versions = set()
    for run in runs:
        driver = _tool_driver(run.members)
        versions.add(
            effective_tool_version(
                tool_family, driver.get("version"), driver.get("semanticVersion")
            )
        )
    return next(iter(versions)) if len(versions) == 1 else None


def _rule_list(
    runs: list[_Run], tool_family: str, check_type: str, limits: NormalizerLimits
) -> tuple[str, list[str] | None]:
    has_rule_list = any(run.rules.has_rule_list for run in runs)
    listing = rules_listing_for(tool_family, check_type, has_rule_list=has_rule_list)
    ids: set[str] = set()
    for run in runs:
        ids.update(run.rules.iter_rule_ids())
    if listing == RULES_FULL and len(ids) > limits.max_rule_ids:
        listing = RULES_FIRED_ONLY
    if check_type in PACKAGE_CHECK_TYPES or not has_rule_list:
        return listing, None
    return listing, sorted(ids)[: limits.max_rule_ids]


# ---------------------------------------------------------------------------
# Passes over the results
# ---------------------------------------------------------------------------


def _iter_results(text: str, run: _Run) -> Iterator[tuple[int, dict[str, object]]]:
    if run.results_at is None:
        return
    for position, value in enumerate(json_reader.iter_array(text, run.results_at)):
        yield position, as_dict(value)


def _repeat_key(item: _Evaluated) -> bytes:
    """A fixed-size key for ``(rule, file, resource value)``.

    A document decides how many distinct triples there are and each can run to
    1.7 KB, so the strings themselves are not retained. None of them can hold
    NUL: control characters are removed first.
    """
    joined = f"{item.rule_id}\x00{item.location_uri}\x00{item.resource_value}"
    return hashlib.sha256(joined.encode("utf-8")).digest()


def _find_repeated(text: str, runs: list[_Run], context: _Context) -> set[bytes]:
    """Spec 6.5, over the whole document.

    A ``(rule, file, resource value)`` seen on two different start lines.
    """
    first_line: dict[bytes, int | None] = {}
    repeated: set[bytes] = set()
    for run in runs:
        for _, result in _iter_results(text, run):
            item = context.evaluate(result, run)
            if item is None or item.resource_value is None:
                continue
            key = _repeat_key(item)
            if key not in first_line:
                first_line[key] = item.start_line
            elif first_line[key] != item.start_line:
                repeated.add(key)
    return repeated


@dataclass
class _Totals:
    severity: dict[str, int]
    result_count: int = 0
    non_failing: int = 0
    baseline_absent: int = 0
    suppressed: int = 0
    line_fallback: int = 0
    truncated: bool = False


def _aggregate(
    text: str,
    runs: list[_Run],
    context: _Context,
    repeated: set[bytes],
    limits: NormalizerLimits,
    warnings: dict[str, int],
) -> tuple[dict[str, _Aggregate], _Totals]:
    totals = _Totals(severity=dict.fromkeys(SEVERITY_RANK, 0))
    local_by_run: list[dict[str, _Aggregate]] = []
    selected: set[str] = set()
    for run_index, run in enumerate(runs):
        local: dict[str, _Aggregate] = {}
        for position, result in _iter_results(text, run):
            totals.result_count += 1
            item = context.evaluate(result, run)
            if item is None:
                if _result_kind(result) is None:
                    totals.non_failing += 1
                else:
                    totals.baseline_absent += 1
                continue
            fingerprint, basis = context.fingerprint(item, repeated)
            downgraded = item.resource_value is not None and basis == BASIS_LINE
            totals.line_fallback += downgraded
            if item.package_missing:
                warnings[WARNING_PACKAGE_IDENTITY_MISSING] = (
                    warnings.get(WARNING_PACKAGE_IDENTITY_MISSING, 0) + 1
                )
            if item.package is not None and item.package.ambiguous:
                warnings[WARNING_AMBIGUOUS_PURL] = warnings.get(WARNING_AMBIGUOUS_PURL, 0) + 1
            severity = context.severity(item)[0]
            if item.suppressed:
                totals.suppressed += 1
            else:
                totals.severity[severity] += 1
            seen = _Aggregate(
                rank=SEVERITY_RANK[severity],
                suppressed=item.suppressed,
                run_index=run_index,
                position=position,
                count=1,
                all_suppressed=item.suppressed,
                downgraded=downgraded,
            )
            existing = local.get(fingerprint)
            if existing is None:
                local[fingerprint] = seen
            else:
                existing.merge(seen)
        if len(local) > limits.max_stored_results_per_run:
            totals.truncated = True
            kept = _most_severe(local, limits.max_stored_results_per_run)
            selected.update(kept)
            # Drop what no cap has selected now, not after the last run, so
            # twenty large runs are never all held at once. A fingerprint that
            # only a later run selects loses this run's occurrences, which can
            # happen only in a document already marked truncated.
            local = {key: value for key, value in local.items() if key in selected}
        else:
            selected.update(local)
        local_by_run.append(local)

    merged: dict[str, _Aggregate] = {}
    for local in local_by_run:
        for fingerprint, aggregate in local.items():
            if fingerprint not in selected:
                continue
            existing = merged.get(fingerprint)
            if existing is None:
                merged[fingerprint] = aggregate
            else:
                existing.merge(aggregate)
    if len(merged) > limits.max_stored_results_per_document:
        totals.truncated = True
        kept = _most_severe(merged, limits.max_stored_results_per_document)
        merged = {key: merged[key] for key in kept}
    return merged, totals


def _most_severe(aggregates: dict[str, _Aggregate], count: int) -> list[str]:
    """Most severe first, open before suppressed, then document order."""

    def order(key: str) -> tuple[int, bool, int, int]:
        item = aggregates[key]
        return (item.rank, item.suppressed, item.run_index, item.position)

    return sorted(aggregates, key=order)[:count]


def _materialize(
    text: str,
    runs: list[_Run],
    context: _Context,
    repeated: set[bytes],
    aggregates: dict[str, _Aggregate],
) -> tuple[NormalizedResult, ...]:
    wanted: dict[tuple[int, int], str] = {
        (item.run_index, item.position): fingerprint for fingerprint, item in aggregates.items()
    }
    rows: list[NormalizedResult] = []
    for run_index, run in enumerate(runs):
        for position, result in _iter_results(text, run):
            fingerprint = wanted.get((run_index, position))
            if fingerprint is None:
                continue
            item = context.evaluate(result, run)
            assert item is not None
            _, basis = context.fingerprint(item, repeated)
            rows.append(context.build(item, aggregates[fingerprint], fingerprint, basis))
    return tuple(rows)


def _open_document(
    data: bytes, check_type: str, limits: NormalizerLimits
) -> tuple[str, str, str, list[_Run], _Context]:
    """``(text, tool_name, tool_family, runs, context)``, validated.

    Shared with :mod:`.cleaned`, so the cleaned copy classifies secrets with
    the same code as the stored rows.
    """
    text = _decode_text(data, limits)
    json_reader.check_structure_budget(
        text, max_depth=limits.max_nesting_depth, max_nodes=limits.max_json_values
    )
    parsed = _read_document(text, limits)
    tool_name, tool_family = _identify_tool(parsed)
    dast = check_type == "dast"
    runs = [
        _Run(
            members=members,
            results_at=results_at,
            rules=RuleIndex(as_dict(members.get("tool"))),
            uris=UriResolver(
                members.get("originalUriBaseIds"), members.get("artifacts"), dast=dast
            ),
        )
        for members, results_at in parsed
    ]
    context = _Context(check_type, tool_family, adapter_for(tool_family))
    return text, tool_name, tool_family, runs, context


def _normalize(data: bytes, check_type: str, limits: NormalizerLimits) -> NormalizedDocument:
    text, tool_name, tool_family, runs, context = _open_document(data, check_type, limits)
    warnings: dict[str, int] = {}
    repeated = _find_repeated(text, runs, context)
    aggregates, totals = _aggregate(text, runs, context, repeated, limits, warnings)
    rows = _materialize(text, runs, context, repeated, aggregates)

    failed, exit_code, notification_count, notification_uris = _invocation_summary(runs)
    rules_listing, rule_ids = _rule_list(runs, tool_family, check_type, limits)
    results_missing = any(run.results_at is None for run in runs)

    applies = {
        REASON_TOOL_EXECUTION_FAILED: failed,
        REASON_TRUNCATED: totals.truncated,
        REASON_RESULTS_MISSING: results_missing,
    }
    reasons = tuple(
        code for code in BASELINE_INELIGIBLE_NORMALIZER_REASONS if applies.get(code, False)
    )
    summary = RunSummary(
        tool_name=tool_name,
        tool_version=_tool_version(runs, tool_family),
        tool_family=tool_family,
        rules_listing=rules_listing,
        evaluated_rule_ids=rule_ids,
        tool_exit_code=exit_code,
        tool_execution_failed=failed,
        tool_notification_count=notification_count,
        tool_notification_uris=notification_uris,
        fingerprint_line_fallback_count=totals.line_fallback,
        critical_count=totals.severity["critical"],
        high_count=totals.severity["high"],
        medium_count=totals.severity["medium"],
        low_count=totals.severity["low"],
        info_count=totals.severity["info"],
        unknown_count=totals.severity["unknown"],
        result_count=totals.result_count,
        results_stored=len(rows),
        baseline_absent_count=totals.baseline_absent,
        tool_suppressed_count=totals.suppressed,
        non_failing_count=totals.non_failing,
        truncated=totals.truncated,
        normalizer_version=NORMALIZER_VERSION,
    )
    return NormalizedDocument(
        run=summary, results=rows, ineligible_reasons=reasons, warnings=warnings
    )


def normalize_sarif(
    data: bytes, *, check_type: str, limits: NormalizerLimits | None = None
) -> NormalizedDocument:
    """Normalize one decompressed SARIF document.

    ``data`` is untrusted. The only exception raised is :class:`SarifError`;
    Celery time limit exceptions pass through unchanged. The caller records a
    :class:`SarifError` as ``processing_status='failed'`` with
    ``REASON_PROCESSING_FAILED``.
    """
    if check_type not in CHECK_TYPE_VALUES:
        raise SarifError("invalid_argument", "Unknown check_type.")
    try:
        return _normalize(data, check_type, limits or NormalizerLimits())
    except SarifError:
        raise
    except MemoryError:
        raise SarifError("resource_limit", "The document needs too much memory.") from None
    except Exception as exc:
        # The task's time limit must reach the task, not become a bad document.
        if any(base.__name__ in _PASSTHROUGH_EXCEPTIONS for base in type(exc).__mro__):
            raise
        # The original exception is not chained: its message can quote document
        # content, which would then reach a traceback in the logs.
        raise SarifError(
            "internal_error", f"The document could not be processed ({type(exc).__name__})."
        ) from None


__all__ = [
    "LOCATION_URI_MAX",
    "MESSAGE_MAX",
    "NON_FAILING_KINDS",
    "NORMALIZER_VERSION",
    "NOTIFICATION_URIS_MAX",
    "REASON_PROCESSING_FAILED",
    "REASON_RESULTS_MISSING",
    "REASON_TOOL_EXECUTION_FAILED",
    "REASON_TRUNCATED",
    "RESOURCE_KEY_MAX",
    "SARIF_VERSION",
    "SECRET_MESSAGE_FALLBACK",
    "NormalizerLimits",
    "normalize_sarif",
]
