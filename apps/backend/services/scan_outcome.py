# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Whether a scan that succeeded actually found anything.

A scan whose SBOM came back with zero components exits 0 and is recorded as
``succeeded``, because nothing on the path counts components: cdxgen's exit
code is the only signal read, and the load loop simply iterates an empty list
zero times. The project then shows no components, no licences and no CVEs, the
build gate passes because every count it reads is 0, and the Components tab
renders "No components yet / A scan is what fills this table", which reads as
"you have not scanned" to somebody who just did.

Making an empty result a failure would be wrong. cdxgen does not recognise
every build system, and for a tree it cannot read, zero components is the
correct and expected answer; failing there would break builds that are working
as intended. So the scan still succeeds and what changes is that it says which
kind of empty it was.

Three outcomes, and the distinction between the last two is the point:

``components_found``
    The ordinary case.

``empty_no_manifests``
    Zero components, and the tree declared no dependency manifest either.
    Nothing was there to find. Expected for an unsupported build system, and
    the honest thing to tell the user is that BomLens Portal could not read their
    ecosystem, not that they have no dependencies.

``empty_with_manifests``
    Zero components even though the tree carried manifests. Something did go
    wrong: build-prep is best-effort and a prep failure leaves the lockfile
    cdxgen needed missing, which empties that ecosystem silently.

What this deliberately does NOT cover is under-reporting. A tree with a
``package.json`` and no ``package-lock.json`` yields the direct dependencies
and drops the transitive ones: measured, not assumed. That is a populated SBOM
that is quietly incomplete, and it has a different cause and a different thing
for the user to do about it, so folding it into the same warning would tell
half of them to take an action that does not apply.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Final

#: Ordinary result: the SBOM carries components.
COMPONENTS_FOUND: Final = "components_found"

#: Zero components and no manifests either. Nothing was there to find.
EMPTY_NO_MANIFESTS: Final = "empty_no_manifests"

#: Zero components despite the tree declaring manifests. Something failed.
EMPTY_WITH_MANIFESTS: Final = "empty_with_manifests"

#: The key this verdict is stored under in ``scans.scan_metadata``.
METADATA_KEY: Final = "component_outcome"

#: Where a scan records licence lookups it did not make (time budget spent or
#: circuit breaker open). Absent when every lookup was made. Kept beside the
#: component outcome because it answers the same question, "is this result
#: complete", for a different part of the result.
LICENSE_ENRICHMENT_KEY: Final = "license_enrichment"

#: Where a scan records that first-party licence detection (scancode) did not
#: run for a reason the operator did not choose. Absent when the stage ran, and
#: also absent when it was turned off on purpose (``SCANCODE_ENABLED=false``).
SCANCODE_SKIP_KEY: Final = "scancode_skipped"

SCANCODE_SKIP_REASONS: Final = ("not_installed", "failed", "timeout", "too_large")

LICENSE_LOOKUP_REASONS: Final = ("budget_exhausted", "breaker_open", "both")

COMPONENT_OUTCOME_VALUES: Final = (
    COMPONENTS_FOUND,
    EMPTY_NO_MANIFESTS,
    EMPTY_WITH_MANIFESTS,
)


def manifest_count(inventory: dict[str, Any] | None) -> int:
    """How many dependency manifests the fetched tree carried.

    ``collect_manifest_inventory`` returns ``None`` both when it found nothing
    and when it could not look, and those are different: "no manifests" is a
    finding, "could not look" is not. Callers that need to tell them apart
    check the inventory for ``None`` themselves; this only counts.
    """
    if not inventory:
        return 0
    count = inventory.get("count")
    return int(count) if isinstance(count, int) else 0


def classify_component_outcome(
    *,
    component_count: int,
    manifest_inventory: dict[str, Any] | None,
) -> str:
    """Classify a finished source scan by what its SBOM ended up containing.

    ``manifest_inventory`` is the value ``collect_manifest_inventory`` returned
    for the same scan, taken BEFORE build-prep ran, so it describes what the
    source declared rather than what we generated from it.
    """
    if component_count > 0:
        return COMPONENTS_FOUND
    if manifest_count(manifest_inventory) > 0:
        return EMPTY_WITH_MANIFESTS
    return EMPTY_NO_MANIFESTS


def scancode_skip_reason(metadata: dict[str, Any] | None) -> str | None:
    """The recorded reason scancode was skipped, or ``None`` when it was not.

    An unrecognised stored value reads as ``None``: the notice is only drawn
    for a reason we can describe.
    """
    reason = (metadata or {}).get(SCANCODE_SKIP_KEY)
    return reason if reason in SCANCODE_SKIP_REASONS else None


def license_lookup_gap(metadata: dict[str, Any] | None) -> tuple[int, str] | None:
    """``(not_looked_up, reason)`` from the licence enrichment record, or ``None``.

    ``None`` when the record is absent (every lookup was made) or malformed.
    A zero count is also ``None``: nothing was skipped, so nothing to show.
    """
    record = (metadata or {}).get(LICENSE_ENRICHMENT_KEY)
    if not isinstance(record, dict):
        return None
    skipped = record.get("not_looked_up")
    reason = record.get("not_looked_up_reason")
    if (
        not isinstance(skipped, int)
        or isinstance(skipped, bool)
        or skipped <= 0
        or reason not in LICENSE_LOOKUP_REASONS
    ):
        return None
    return skipped, str(reason)


def is_empty(outcome: str | None) -> bool:
    """True when the outcome says the scan produced no components."""
    return outcome in (EMPTY_NO_MANIFESTS, EMPTY_WITH_MANIFESTS)


__all__ = [
    "COMPONENTS_FOUND",
    "COMPONENT_OUTCOME_VALUES",
    "EMPTY_NO_MANIFESTS",
    "EMPTY_WITH_MANIFESTS",
    "LICENSE_ENRICHMENT_KEY",
    "LICENSE_LOOKUP_REASONS",
    "METADATA_KEY",
    "SCANCODE_SKIP_KEY",
    "SCANCODE_SKIP_REASONS",
    "classify_component_outcome",
    "is_empty",
    "license_lookup_gap",
    "manifest_count",
    "scancode_skip_reason",
]


# ---------------------------------------------------------------------------
# Stage timings and degraded stages (U3-B, NF-1)
# ---------------------------------------------------------------------------

#: Per-stage wall-clock window, ``{stage: {"started_at", "ended_at"}}``. JSONB does
#: not keep key order, so order stages by ``started_at``. Only a
#: stage that actually ran is present: the fingerprint-reuse path walks through
#: "prep" and "cdxgen" without doing either, and a zero-second entry there
#: would pull every average toward zero.
STAGE_TIMINGS_KEY: Final = "stage_timings"

#: Stages that finished worse than a normal run, ``{stage: {"reason": ...}}``.
#: A stage that succeeded leaves nothing here, so an empty or absent value means
#: "nothing degraded", not "not recorded". A stage the operator turned off is
#: not a degradation and is not recorded either.
STAGE_OUTCOMES_KEY: Final = "stage_outcomes"

#: Stages allowed to appear in ``stage_outcomes``. The mirror on the frontend
#: (locale keys) and the API schema are checked against this tuple.
#:
#: ``normalize`` and ``enrich`` are recorded only by the BomLens scan engine
#: adapter (``integrations.bomlens``): the in-process pipeline has no step that
#: normalises the document or adds identifiers, so it never writes them.
#: ``generate`` is written by BomLens for any degraded generation and by the
#: in-process pipeline for one case only, ``no_components``, so an empty result
#: despite manifests reads the same whichever engine ran.
DEGRADABLE_STAGES: Final = (
    "generate",
    "prep",
    "cocoapods",
    "scope_filter",
    "normalize",
    "enrich",
    "document_metadata",
    "sign",
    "attest",
    "scancode",
    "detected_licenses",
    "approvals",
    "scanoss",
    "preserve",
    "reachability",
)

#: Why a stage degraded. ``failed`` is the catch-all. ``timeout``,
#: ``not_installed`` and ``too_large`` are the reasons scancode already reported
#: through ``scancode_skipped``. ``fallback`` (a simpler method was used, as when
#: the SBOM came from a manifest-only reader), ``unavailable`` (the data the step
#: reads was missing) and ``budget_exhausted`` (the step stopped at its work
#: limit) and ``no_components`` (the source declares dependencies but the SBOM
#: has none, recorded on ``generate``) come from the BomLens engine contract,
#: whose reason vocabulary this tuple covers except ``no_input``: a step with
#: nothing to read did not degrade.
#: The ``generate`` reason both scan engines record for a source that declares
#: dependencies but yielded no component (``component_outcome`` is then
#: ``empty_with_manifests``).
NO_COMPONENTS_REASON: Final = "no_components"

STAGE_REASONS: Final = (
    "failed",
    "timeout",
    "not_installed",
    "too_large",
    "fallback",
    "unavailable",
    "budget_exhausted",
    "no_components",
)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def advance_stage_timings(
    metadata: dict[str, Any] | None,
    *,
    stage: str,
    now: datetime,
    timed: bool = True,
) -> dict[str, Any]:
    """Close the stage that is open and, when ``timed``, open ``stage``.

    Returns a new ``scan_metadata`` dict (the JSONB column only flushes on
    reassignment). ``timed=False`` is for a transition that is announced to
    watchers but does no work.
    """
    merged = dict(metadata or {})
    raw = merged.get(STAGE_TIMINGS_KEY)
    timings: dict[str, Any] = {k: dict(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
    for entry in timings.values():
        if isinstance(entry, dict) and "ended_at" not in entry:
            entry["ended_at"] = _iso(now)
    if timed and stage not in timings:
        timings[stage] = {"started_at": _iso(now)}
    merged[STAGE_TIMINGS_KEY] = timings
    return merged


def add_stage_windows(
    metadata: dict[str, Any] | None,
    windows: dict[str, tuple[datetime, datetime]],
) -> dict[str, Any]:
    """Record finished ``{stage: (started, ended)}`` windows a caller measured elsewhere.

    For a scan engine that reports its own step times after the fact. A stage
    already present keeps the window it has: the live record written while the
    scan ran is the one watchers saw, and an engine's report must not rewrite it.
    """
    merged = dict(metadata or {})
    raw = merged.get(STAGE_TIMINGS_KEY)
    timings: dict[str, Any] = {k: dict(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
    for stage, (started, ended) in windows.items():
        if stage and stage not in timings:
            timings[stage] = {"started_at": _iso(started), "ended_at": _iso(ended)}
    merged[STAGE_TIMINGS_KEY] = timings
    return merged


def close_stage_timings(metadata: dict[str, Any] | None, *, now: datetime) -> dict[str, Any]:
    """Close the open stage at a terminal transition (succeeded or failed)."""
    return advance_stage_timings(metadata, stage="", now=now, timed=False)


def reset_stage_records(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Drop timings and outcomes so a re-run does not inherit the last run's."""
    merged = dict(metadata or {})
    merged.pop(STAGE_TIMINGS_KEY, None)
    merged.pop(STAGE_OUTCOMES_KEY, None)
    return merged


#: Bound on an engine's own reason word kept beside the BomLens Portal reason.
_ENGINE_REASON_MAX: Final = 64

#: Bound on an engine's own account of why the stage degraded.
_ENGINE_DETAIL_MAX: Final = 300


def add_stage_outcome(
    metadata: dict[str, Any] | None,
    *,
    stage: str,
    reason: str,
    engine_reason: str | None = None,
    engine_detail: str | None = None,
) -> dict[str, Any]:
    """Record that ``stage`` degraded. Unknown stages and reasons are refused.

    Refusing rather than storing keeps the vocabulary closed: a value outside
    the tuples above would have no label on the screen and no meaning to a
    consumer.

    ``engine_reason`` is for a scan engine that reported a reason this release
    does not know (a newer BomLens contract minor). ``reason`` is then the
    catch-all ``failed``, so the stage is labelled and counted, and the
    engine's word is kept verbatim beside it so nothing it said is lost.

    ``engine_detail`` is the engine's sentence on why (BomLens' step
    ``detail``: the manifests it found, the resolver steps that failed). The
    caller has already made it safe to store
    (``integrations.bomlens.stages.step_detail``); it is only bounded here.
    Neither engine field reaches :func:`degraded_stages`, so the screen and
    the metrics keep reading the closed vocabulary.
    """
    if stage not in DEGRADABLE_STAGES or reason not in STAGE_REASONS:
        raise ValueError(f"unknown stage outcome: {stage!r} / {reason!r}")
    merged = dict(metadata or {})
    raw = merged.get(STAGE_OUTCOMES_KEY)
    outcomes = dict(raw) if isinstance(raw, dict) else {}
    entry: dict[str, str] = {"reason": reason}
    if engine_reason:
        entry["engine_reason"] = engine_reason[:_ENGINE_REASON_MAX]
    if engine_detail:
        entry["engine_detail"] = engine_detail[:_ENGINE_DETAIL_MAX]
    outcomes[stage] = entry
    merged[STAGE_OUTCOMES_KEY] = outcomes
    return merged


def degraded_stages(metadata: dict[str, Any] | None) -> list[dict[str, str]]:
    """The recorded degradations in a stable order, unrecognised entries dropped."""
    raw = (metadata or {}).get(STAGE_OUTCOMES_KEY)
    if not isinstance(raw, dict):
        return []
    found: list[dict[str, str]] = []
    for stage in DEGRADABLE_STAGES:
        entry = raw.get(stage)
        reason = entry.get("reason") if isinstance(entry, dict) else None
        if reason in STAGE_REASONS:
            found.append({"stage": stage, "reason": reason})
    return found


def degraded_stage_details(metadata: dict[str, Any] | None) -> list[dict[str, str | None]]:
    """:func:`degraded_stages` with each stage's ``engine_detail`` beside it, for the screen.

    The detail is the engine's sentence on why the stage degraded (for
    ``no_components``, the manifests it found). ``None`` when none was recorded
    or the stored value is not a non-empty string. Kept apart from
    :func:`degraded_stages` so the metrics and the completeness verdict go on
    reading only the closed vocabulary.
    """
    # The writers already made the detail safe; stripping again on the way out
    # keeps a row written by an older release, or by hand, from reaching the
    # screen with control or format characters in it.
    from integrations.bomlens.contract import storable_text

    raw = (metadata or {}).get(STAGE_OUTCOMES_KEY)
    found: list[dict[str, str | None]] = []
    for entry in degraded_stages(metadata):
        stored = raw.get(entry["stage"]) if isinstance(raw, dict) else None
        detail = stored.get("engine_detail") if isinstance(stored, dict) else None
        text = storable_text(detail)[:_ENGINE_DETAIL_MAX] if isinstance(detail, str) else ""
        found.append({**entry, "engine_detail": text or None})
    return found
