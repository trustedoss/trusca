# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response shapes of the ISO/IEC 18974 evidence API.

``GET /v1/projects/{project_id}/evidence/iso-18974`` and
``GET /v1/dashboard/evidence/iso-18974``. Items come from the catalog
``services/iso18974_evidence.json``; the state of each is computed from
records the portal already keeps. Every response carries a notice that this
is not a certification.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

#: Mirrors the catalog's ``evidence_states``; a unit test holds the two.
EvidenceState = Literal["recorded", "partial", "none", "out_of_scope"]
#: Mirrors the catalog's item rules; a unit test holds the two.
EvidenceRule = Literal[
    "organization_document",
    "not_yet_measured",
    "regular_vulnerability_scans",
    "sbom_continuity",
    "release_sbom",
    "vulnerability_detection_history",
    "vulnerability_action_records",
]
EvidenceLinkKind = Literal[
    "security_check_runs",
    "scan_schedule",
    "release_snapshots",
    "sbom_export",
    "vulnerabilities",
    "vex_export",
]
OtherCheckCategory = Literal["beyond_standard", "no_linked_item"]


class EvidenceNotice(BaseModel):
    code: Literal["not_a_certification"]
    en: str
    ko: str


class OrganizationDocument(BaseModel):
    """A document prepared outside the portal, and the Trusted OSS agent that drafts it."""

    agent: str
    path: str


class EvidenceLink(BaseModel):
    kind: EvidenceLinkKind
    href: str = Field(description="API path of the records, relative to the server root.")
    check_type: str | None = Field(default=None, description="Set for `security_check_runs` links.")


class ProjectEvidenceRecords(BaseModel):
    """The records every item state of a project is computed from."""

    sca_state: str = Field(description="Applicability state of the `sca` check.")
    container_state: str = Field(description="Applicability state of the `container` check.")
    schedule_active: bool = Field(description="Whether a scan schedule fires for the project.")
    release_snapshot_count: int = Field(
        ge=0, description="Distinct release labels on succeeded scans."
    )
    latest_scan_at: datetime | None = Field(
        description="Start of the newest succeeded scan that is not superseded."
    )
    last_rematched_at: datetime | None = Field(
        description="Last time a succeeded scan was matched again against new vulnerability data."
    )
    last_analyzed_at: datetime | None = Field(
        description="Last time a vulnerability finding of the project was given a status."
    )


class ProjectEvidenceItem(BaseModel):
    id: str = Field(description="Item number in ISO/IEC 18974, such as `4.3.2.1`.")
    summary: str
    rule: EvidenceRule
    state: EvidenceState
    links: list[EvidenceLink]
    organization_documents: list[OrganizationDocument]


class OtherCheck(BaseModel):
    """A security check with no ISO/IEC 18974 item in the Trusted OSS mapping."""

    check_type: str
    category: OtherCheckCategory = Field(
        description=(
            "`beyond_standard`: the mapping treats it as hardening beyond the "
            "standard. `no_linked_item`: the mapping links it to no item."
        )
    )
    state: str = Field(description="Applicability state of the check.")


class ProjectEvidence(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "project_id": "6f1c2b9e-0d4a-4c1f-9a2e-3b7d5e8f1a20",
                    "standard": "ISO/IEC 18974",
                    "catalog_version": 1,
                    "generated_at": "2026-12-12T03:00:00Z",
                    "notice": {
                        "code": "not_a_certification",
                        "en": "This view lists records the portal keeps ...",
                        "ko": "이 화면은 ISO/IEC 18974 항목마다 ...",
                    },
                    "records": {
                        "sca_state": "covered",
                        "container_state": "never",
                        "schedule_active": True,
                        "release_snapshot_count": 1,
                        "latest_scan_at": "2026-12-11T22:00:00Z",
                        "last_rematched_at": "2026-12-12T01:00:00Z",
                        "last_analyzed_at": None,
                    },
                    "items": [
                        {
                            "id": "4.3.2.1",
                            "summary": (
                                "A procedure for detecting and resolving known vulnerabilities"
                            ),
                            "rule": "vulnerability_detection_history",
                            "state": "recorded",
                            "links": [
                                {
                                    "kind": "security_check_runs",
                                    "href": "/v1/projects/6f1c2b9e-0d4a-4c1f-9a2e-3b7d5e8f1a20"
                                    "/security-checks/runs?check_type=sca",
                                    "check_type": "sca",
                                }
                            ],
                            "organization_documents": [],
                        }
                    ],
                    "other_checks": [
                        {
                            "check_type": "secret_detection",
                            "category": "no_linked_item",
                            "state": "covered",
                        }
                    ],
                }
            ]
        }
    )

    project_id: uuid.UUID
    standard: Literal["ISO/IEC 18974"]
    catalog_version: int
    generated_at: datetime
    notice: EvidenceNotice
    records: ProjectEvidenceRecords
    items: list[ProjectEvidenceItem]
    other_checks: list[OtherCheck]


class EvidenceStateTotals(BaseModel):
    """How many items are in each state."""

    recorded: int = 0
    partial: int = 0
    none: int = 0
    out_of_scope: int = 0


class OrganizationEvidenceItem(BaseModel):
    id: str
    summary: str
    rule: EvidenceRule
    state: EvidenceState = Field(
        description=(
            "`recorded` when every project has the record, `none` when no "
            "project has any of it, `partial` otherwise. `out_of_scope` items "
            "carry no project counts."
        )
    )
    recorded_project_count: int | None = Field(
        description="Projects whose own state is `recorded`. Null for `out_of_scope` items."
    )
    partial_project_count: int | None = Field(
        description="Projects whose own state is `partial`. Null for `out_of_scope` items."
    )
    target_project_count: int | None = Field(
        description="Projects the item was judged on. Null for `out_of_scope` items."
    )
    organization_documents: list[OrganizationDocument]


class OrganizationOtherCheck(BaseModel):
    check_type: str
    category: OtherCheckCategory
    applied_project_count: int = Field(
        ge=0, description="Projects where the check is `covered` or `stale`."
    )
    project_count: int = Field(ge=0)


class OrganizationEvidence(BaseModel):
    """Every project the caller can see that is not archived, counted together."""

    standard: Literal["ISO/IEC 18974"]
    catalog_version: int
    generated_at: datetime
    notice: EvidenceNotice
    project_count: int = Field(ge=0, description="Projects counted. Never capped.")
    state_totals: EvidenceStateTotals
    items: list[OrganizationEvidenceItem]
    other_checks: list[OrganizationOtherCheck]


__all__ = [
    "EvidenceLink",
    "EvidenceLinkKind",
    "EvidenceNotice",
    "EvidenceRule",
    "EvidenceState",
    "EvidenceStateTotals",
    "OrganizationDocument",
    "OrganizationEvidence",
    "OrganizationEvidenceItem",
    "OrganizationOtherCheck",
    "OtherCheck",
    "OtherCheckCategory",
    "ProjectEvidence",
    "ProjectEvidenceItem",
    "ProjectEvidenceRecords",
]
