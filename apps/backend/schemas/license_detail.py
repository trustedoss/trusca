# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
License detail schemas — Phase 3 PR #12 (Licenses tab + drawer).

These schemas back two new read-only endpoints:

- GET /v1/projects/{id}/licenses             → LicenseListResponse
- GET /v1/license_findings/{id}              → LicenseDetailResponse

Why "read-only"
---------------
Unlike vulnerability findings, license findings carry no analyst workflow
(no status transitions, no audit log). The ORT ruleset declares the
authoritative `category` (allowed / conditional / forbidden / unknown) and the
`kind` (declared / concluded / detected) — both are produced by the scan
pipeline and are immutable once persisted. This module therefore exposes only
GET shapes; there is no PATCH counterpart.

Closed enum mirrors
-------------------
We mirror the closed Postgres ENUMs as Pydantic Literals so OpenAPI advertises
a precise enum (rather than a free string). The values are sourced from
``models.scan.LICENSE_CATEGORY_VALUES`` / ``LICENSE_FINDING_KIND_VALUES`` —
keep in lock-step with the DB layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

LicenseCategory = Literal["allowed", "conditional", "forbidden", "unknown"]
LicenseFindingKind = Literal["declared", "concluded", "detected"]

# AI-relevant restriction class a human must review (Phase D). Mirrors
# ``services.license_flags.REVIEW_FLAG_VALUES`` — the two are reconciled in
# ``tests/unit/test_catalog_contracts.py`` (testing standard §2: same vocabulary
# in ≥2 places ⇒ contract test). ``None`` on the wire means "not in scope".
ReviewFlag = Literal["behavioral_use", "non_commercial"]

# How a license sits against the project's declared outbound license (gap #27).
# Mirrors ``services.license_conflict.CONFLICT_VERDICT_VALUES``, reconciled in
# ``tests/unit/test_catalog_contracts.py``. Absent from a row means the project
# declares no outbound license, so nothing was assessed — never "clean".
ConflictVerdict = Literal["compatible", "conditional", "incompatible", "unknown"]

# Copyleft strength of one license, mirroring
# ``services.license_class.LICENSE_CLASS_VALUES``. Carried alongside a verdict
# so a reader can see which matrix row and column produced it.
LicenseClass = Literal[
    "permissive", "weak-copyleft", "strong-copyleft", "network-copyleft", "uncategorized"
]


class OutboundConflict(BaseModel):
    """A license's standing against the project's declared outbound license.

    Advisory. ``why`` is the sentence from the rule data that justifies the
    verdict, and it is what the UI shows — a bare verdict without its reason
    invites the reader to treat it as a determination, which it is not.
    """

    model_config = ConfigDict(from_attributes=True)

    verdict: ConflictVerdict
    why: str = Field(
        description="The reason this verdict applies, in plain language.",
    )
    dependency_class: LicenseClass = Field(
        description="Copyleft strength this license was classified as.",
    )


# ---------------------------------------------------------------------------
# List endpoint
# ---------------------------------------------------------------------------


class OsoriReference(BaseModel):
    """What OSORI says about a license — reference material, not our verdict.

    Deliberately a nested object rather than fields alongside ``summary`` and
    ``category``. Those are this product's own classification, pinned by
    contract tests and consumed by the build gate; OSORI is an outside opinion
    that reaches ~670 licenses instead of our 52. Its own envelope means a
    reader — and the UI — can never mistake one for the other.

    Useful mainly for licenses outside our catalog, where ``summary`` is null
    and there would otherwise be nothing to say at all.
    """

    model_config = ConfigDict(from_attributes=True)

    name: str | None = None
    #: Whether distribution requires a notification, in OSORI's terms.
    notification_required: bool | None = None
    #: How far source disclosure reaches: NONE / LIBRARY / EXECUTABLE / NETWORK.
    source_disclosure: str | None = None
    #: OSORI's caution items, each carrying a 1-5 level.
    restrictions: list[str] = Field(default_factory=list)
    #: Attribution the data's ODC-By 1.0 license requires wherever it appears.
    source: str = "OSORI (olis.or.kr), ODC-By 1.0"


class LicenseListItem(BaseModel):
    """One row in the Licenses tab table.

    A row represents a single license observed in the project's latest scan,
    aggregated across all component_versions that carry it. ``id`` carries the
    license_findings row id of a representative finding (usually the
    lexicographically first by source_path) so the drawer endpoint has a
    stable handle to dereference.
    """

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID = Field(
        description=(
            "license_findings.id of a representative finding for this license "
            "in the latest scan. Used as the drawer's primary key."
        ),
    )
    license_id: uuid.UUID = Field(description="licenses.id (catalog row).")
    spdx_id: str | None = Field(
        default=None,
        description=(
            "SPDX short identifier (MIT, Apache-2.0, GPL-3.0-only, ...). "
            "Null for ORT custom licenses (LicenseRef-*)."
        ),
    )
    name: str
    summary: str | None = Field(
        default=None,
        description=(
            "Plain-language summary of what the license asks of you (English). "
            "Null for licenses outside the classification catalog "
            "(LicenseRef-*, compound expressions)."
        ),
    )
    summary_ko: str | None = Field(
        default=None,
        description=(
            "Advisory Korean rendering of ``summary``. Null when ``summary`` "
            "is null. English remains authoritative — the canonical license "
            "text is never translated."
        ),
    )
    category: LicenseCategory
    kind: LicenseFindingKind = Field(
        description=(
            "ORT classification kind on the representative finding "
            "(declared / concluded / detected)."
        ),
    )
    affected_count: int = Field(
        ge=1,
        description="Distinct component_versions in the latest scan that carry this license.",
    )
    is_osi_approved: bool = False
    is_fsf_libre: bool = False
    review_flag: ReviewFlag | None = Field(
        default=None,
        description=(
            "AI-relevant restriction class requiring human review "
            "(behavioral_use = RAIL/Llama/Gemma/Falcon community licenses; "
            "non_commercial = CC-BY-NC…). Null for ordinary OSS licenses. The "
            "portal only surfaces the class; applicability is a human/legal "
            "judgement."
        ),
    )
    conflict: OutboundConflict | None = Field(
        default=None,
        description=(
            "How this license sits against the project's declared outbound "
            "license (gap #27). Null when the project declares none — nothing "
            "was assessed, which is NOT the same as no conflict. Advisory: a "
            "documentation aid, never a legal determination."
        ),
    )
    sample_finding_id: uuid.UUID = Field(
        description=(
            "Finding row to pass to GET /v1/license_findings/{id} when the "
            "user opens the drawer. Echoes ``id`` today; a separate field is "
            "kept so frontends can stay forward-compatible if the list shape "
            "ever needs to advertise multiple sample findings."
        ),
    )


class LicenseDistribution(BaseModel):
    """Counts of distinct component_versions per category in the latest scan.

    Always returns all four buckets (zero if absent) so the bar chart renders
    a stable axis. This is the single source of truth shared with the Overview
    tab's ``license_distribution`` — no duplicate aggregator endpoint.
    """

    forbidden: int = Field(ge=0, default=0)
    conditional: int = Field(ge=0, default=0)
    allowed: int = Field(ge=0, default=0)
    unknown: int = Field(ge=0, default=0)


class ConflictSummary(BaseModel):
    """Counts of distinct licenses per outbound-conflict verdict (gap #27).

    Computed over the whole scan, not the active page — the point of the
    summary is to say "three of the licenses here cannot be shipped under what
    you declared" before the user has paged to them.
    """

    incompatible: int = Field(ge=0, default=0)
    conditional: int = Field(ge=0, default=0)
    unknown: int = Field(ge=0, default=0)
    compatible: int = Field(ge=0, default=0)


class LicenseListResponse(BaseModel):
    """Page of licenses for the project's latest scan."""

    items: list[LicenseListItem]
    distribution: LicenseDistribution
    total: int = Field(ge=0)
    declared_license: str | None = Field(
        default=None,
        description=(
            "The outbound license the project declares, echoed so the tab can "
            "say what the verdicts were measured against. Null when none is "
            "declared, in which case every row's `conflict` is null too."
        ),
    )
    conflict_summary: ConflictSummary | None = Field(
        default=None,
        description=(
            "Verdict counts across every license in the scan, unfiltered. Null "
            "when the project declares no outbound license."
        ),
    )


# ---------------------------------------------------------------------------
# Detail / drawer endpoint
# ---------------------------------------------------------------------------


class AffectedComponentByLicense(BaseModel):
    """A component_version that carries the license shown in the drawer."""

    model_config = ConfigDict(from_attributes=True)

    component_version_id: uuid.UUID
    component_name: str
    version: str
    kind: LicenseFindingKind
    source_path: str | None = Field(
        default=None,
        description=(
            "Repo-relative path of the file that produced the finding "
            "(e.g. LICENSE, package.json). Null when ORT did not record one."
        ),
    )


class LicenseDetailResponse(BaseModel):
    """Full drawer payload for a single license_findings row."""

    id: uuid.UUID = Field(description="license_findings.id (the row the URL points at).")
    license_id: uuid.UUID
    spdx_id: str | None = None
    name: str
    summary: str | None = Field(
        default=None,
        description=(
            "Plain-language summary of what the license asks of you (English). "
            "Null for licenses outside the classification catalog."
        ),
    )
    summary_ko: str | None = Field(
        default=None,
        description=(
            "Advisory Korean rendering of ``summary``. English remains "
            "authoritative — the canonical license text is never translated."
        ),
    )
    category: LicenseCategory
    is_osi_approved: bool = False
    is_fsf_libre: bool = False
    is_deprecated_license_id: bool = False
    osori: OsoriReference | None = Field(
        default=None,
        description=(
            "Reference metadata from the OSORI license database. Null when "
            "OSORI has no record for this SPDX id, or when the data is "
            "disabled. Never merged into `category` / `summary`, which stay "
            "this deployment's own classification."
        ),
    )
    review_flag: ReviewFlag | None = Field(
        default=None,
        description=(
            "AI-relevant restriction class requiring human review "
            "(behavioral_use = RAIL/Llama/Gemma/Falcon community licenses; "
            "non_commercial = CC-BY-NC…). Null for ordinary OSS licenses. "
            "Exposed on the detail payload too so the drawer renders the flag "
            "on a direct load / deep link without depending on the list page."
        ),
    )
    reference_url: str | None = None
    finding_kind: LicenseFindingKind = Field(
        description="ORT classification kind on this specific finding row.",
    )
    ort_match: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Best-effort pass-through of license_findings.raw_data. The shape "
            "is not contractual: ORT may include matched-text excerpts, "
            "license-detector confidence, copyright statements, and similar. "
            "Frontends should render this defensively. ``null`` when the "
            "scan pipeline did not emit any raw data for the finding."
        ),
    )
    affected_components: list[AffectedComponentByLicense] = Field(
        default_factory=list,
        description=(
            "All component_versions in the same scan that carry this license, "
            "across every kind (declared / concluded / detected). "
            "Capped at 500 rows — see ``affected_components_truncated``."
        ),
    )
    affected_components_truncated: bool = Field(
        default=False,
        description=(
            "True when the server truncated ``affected_components`` to its "
            "500-row cap. Clients should display a notice and optionally "
            "fall back to the components tab for the full list."
        ),
    )
    affected_components_total: int = Field(
        default=0,
        ge=0,
        description=(
            "Total number of distinct component_versions associated with "
            "this license in the scan, before the response cap is applied."
        ),
    )
    created_at: datetime
    updated_at: datetime


__all__ = [
    "AffectedComponentByLicense",
    "OsoriReference",
    "LicenseCategory",
    "LicenseDetailResponse",
    "LicenseDistribution",
    "LicenseFindingKind",
    "LicenseListItem",
    "LicenseListResponse",
]
