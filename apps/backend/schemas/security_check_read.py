# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response and request shapes of the project-side security check API.

The summary, the run history, rule counts, the upload keys of a project, the
baseline key designations and the per-key upload rejections. The upload and
its status query have their own shapes in :mod:`schemas.security_check`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

#: The six check types, as a path and query parameter type. Mirrors
#: ``models.security_check_vocab.CHECK_TYPE_VALUES``; a unit test holds the two.
CheckType = Literal["secret_detection", "sast", "sca", "container", "iac", "dast"]
Trigger = Literal["pull_request", "push", "schedule", "manual", "other"]


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    unknown: int = 0


class SecurityCheckRunItem(BaseModel):
    """One run, as the history and the summary list it."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "run_id": "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
                    "check_type": "sast",
                    "source": "sarif_upload",
                    "tool_name": "Semgrep OSS",
                    "tool_version": "1.187.0",
                    "tool_family": "semgrep",
                    "scan_target": "",
                    "trigger": "push",
                    "ref": "main",
                    "commit_sha": "3f2a9c1d5b7e4a6c8d0e1f2a3b4c5d6e7f8a9b0c",
                    "ci_run_url": "https://ci.example.com/runs/42",
                    "reported_outcome": "passed",
                    "executed_at": "2026-12-08T01:00:00Z",
                    "received_at": "2026-12-08T01:02:11Z",
                    "processing_status": "completed",
                    "processing_error": None,
                    "baseline_eligible": True,
                    "baseline_ineligible_reasons": [],
                    "tool_execution_failed": False,
                    "truncated": False,
                    "rules_listing": "full",
                    "result_count": 8,
                    "counts": {
                        "critical": 0,
                        "high": 2,
                        "medium": 5,
                        "low": 1,
                        "info": 0,
                        "unknown": 0,
                    },
                    "tool_notification_count": 0,
                    "has_document": True,
                }
            ]
        }
    )

    run_id: uuid.UUID
    check_type: str
    source: str = Field(description="`sarif_upload`, or `self_scan` for the portal's own scans.")
    tool_name: str | None
    tool_version: str | None
    tool_family: str | None
    scan_target: str
    trigger: str
    ref: str | None
    commit_sha: str | None
    ci_run_url: str | None
    reported_outcome: str = Field(description="What the CI job reported. Display only.")
    executed_at: datetime | None
    received_at: datetime = Field(description="Server time. The run order is judged by this.")
    processing_status: str
    processing_error: str | None
    baseline_eligible: bool | None = Field(description="Null until processing ends.")
    baseline_ineligible_reasons: list[str]
    tool_execution_failed: bool
    truncated: bool
    rules_listing: str | None = Field(
        description="`full`, `fired_only`, `absent` or `not_applicable`. Null until processed."
    )
    result_count: int
    counts: SeverityCounts
    tool_notification_count: int
    has_document: bool = Field(
        description="Whether a cleaned copy is kept and can be downloaded (developer role)."
    )


class RunPage(BaseModel):
    """Keyset page of the run history."""

    items: list[SecurityCheckRunItem]
    next_cursor: str | None = Field(
        description="Pass as `cursor` for the next page. Null on the last page."
    )


class NotApplicableDeclaration(BaseModel):
    reason: str
    declared_by_display_name: str | None
    declared_at: datetime


class BaselineUnit(BaseModel):
    """The current baseline run of one verdict unit (tool family and target)."""

    tool_family: str | None
    scan_target: str
    run_id: uuid.UUID
    ref: str | None
    commit_sha: str | None
    received_at: datetime


class GateSummary(BaseModel):
    check_type: str
    state: str = Field(
        description="`covered`, `stale`, `failed`, `never` or `not_applicable`.",
    )
    last_success_at: datetime | None
    last_success_source: str | None = Field(description="`sarif_upload` or `self_scan`.")
    last_failure_at: datetime | None
    not_applicable: NotApplicableDeclaration | None
    tool_name: str | None = Field(description="Of the newest upload that names a tool.")
    tool_version: str | None
    last_run: SecurityCheckRunItem | None
    runs_30d_by_trigger: dict[str, int] = Field(
        description="Runs received in the last 30 days, by trigger. Every trigger is present."
    )
    counts: SeverityCounts
    counts_basis: Literal["baseline_runs", "last_run", "none"] = Field(
        description=(
            "`baseline_runs`: the sum over the current baseline run of each verdict unit. "
            "`last_run`: no baseline run exists, so the newest run's counts. `none`: no run."
        )
    )
    baseline_unit_count: int = Field(
        description="Verdict units (tool family and scan target) with a baseline run."
    )
    baseline_units: list[BaselineUnit] = Field(
        description="The current baseline run of each verdict unit, at most 50 per check."
    )
    baseline_unit_warnings: list[str] = Field(
        description=(
            "`too_many_targets` (more active verdict units than the limit) and "
            "`many_new_targets` (three or more new ones in seven days). Either "
            "usually means `scan_target` changes from run to run."
        )
    )
    baseline_key_count: int = Field(
        description="Active baseline upload keys designated for this check."
    )


class MaturityRead(BaseModel):
    level: int = Field(ge=1, le=3)
    missing_for_next_level: list[str]
    not_applicable_in_level: list[str]
    next_level_decided: bool = Field(description="False at level 3: level 4 has no rule yet.")


class ProjectSecuritySummary(BaseModel):
    project_id: uuid.UUID
    generated_at: datetime
    applied_window_days: int
    maturity: MaturityRead
    gates: list[GateSummary] = Field(description="Always the six checks, in a fixed order.")


class SecurityCheckSettingUpdate(BaseModel):
    """Declare a check not applicable, or withdraw the declaration. Both need a
    reason, in the body so it stays out of access logs."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [{"not_applicable": True, "reason": "no infrastructure code"}]
        },
    )

    not_applicable: bool
    # No NUL: the database cannot store it.
    reason: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]*$"
        ),
    ]


class SecurityCheckSettingRead(BaseModel):
    check_type: str
    not_applicable: bool
    reason: str | None = Field(description="Of the standing declaration. Null without one.")
    declared_by_display_name: str | None
    declared_at: datetime | None


class RuleCount(BaseModel):
    """What one rule reported in one run."""

    rule_id: str
    result_count: int = Field(description="Distinct results (fingerprints) of the rule.")
    occurrence_total: int = Field(description="Results counted with their repeats.")
    counts: SeverityCounts = Field(
        description="By severity, without the results the tool itself suppressed."
    )
    suppressed_count: int
    description: str | None
    help_uri: str | None
    tags: list[str]


class RejectionCount(BaseModel):
    status_code: int
    problem_type: str
    count: int
    last_rejected_at: datetime


class UploadKeyItem(BaseModel):
    id: uuid.UUID
    key_prefix: str
    name: str
    scope: str
    permission_breadth: str
    team_id: uuid.UUID | None
    project_id: uuid.UUID | None
    expires_at: datetime | None
    created_at: datetime
    issuer_is_service_account: bool
    can_upload: bool = Field(
        description="Whether an upload with this key would pass authorization now."
    )
    baseline_check_types: list[str] = Field(
        description="Checks of this project the key is an active baseline upload key of."
    )
    rejections_24h: list[RejectionCount] = Field(
        description="Refusals of this project's uploads with this key, last 24 hours."
    )


class UploadKeyList(BaseModel):
    items: list[UploadKeyItem]
    limit: int
    truncated: bool = Field(description="More keys exist than the limit shows.")


class BaselineKeyCreate(BaseModel):
    """Designate a key as the baseline upload key of one check (contract 4.1)."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "api_key_id": "5d6e7f80-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
                    "declared_default_branch": True,
                    "declared_full_scope": True,
                    "declared_unfiltered": True,
                    "declaration_note": "main branch job, protected variable",
                    "replaces": None,
                }
            ]
        },
    )

    api_key_id: uuid.UUID
    declared_default_branch: bool = Field(
        description="The jobs that use this key run on the default branch only."
    )
    declared_full_scope: bool = Field(
        description="They scan the whole repository (or the scan target), not a diff."
    )
    declared_unfiltered: bool = Field(
        description="They build the SARIF without a severity filter or ignore settings."
    )
    # No NUL: the database cannot store it.
    declaration_note: str | None = Field(default=None, max_length=500, pattern=r"^[^\x00]*$")
    replaces: uuid.UUID | None = Field(
        default=None,
        description="Active designation this one replaces. It is revoked in the same transaction.",
    )


class BaselineKeyRevoke(BaseModel):
    """Why a designation is revoked. In the body, so it stays out of access logs."""

    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"examples": [{"reason": "the CI job was removed"}]}
    )

    reason: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True, min_length=1, max_length=500, pattern=r"^[^\x00]*$"
        ),
    ]


class BaselineKeyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    check_type: str
    api_key_id: uuid.UUID
    key_prefix: str | None
    key_name: str | None
    declared_default_branch: bool
    declared_full_scope: bool
    declared_unfiltered: bool
    declaration_note: str | None
    key_kind: str = Field(description="`service_account` or `group_admin_issued`.")
    key_minted_by_user_id: uuid.UUID | None
    designated_by_user_id: uuid.UUID | None
    designated_at: datetime
    revoked_at: datetime | None
    revoked_by_user_id: uuid.UUID | None
    revoke_reason: str | None = Field(
        description="`manual`, `replaced` or `key_narrowed_read_only`."
    )
    revoke_note: str | None
    active: bool
    valid: bool | None = Field(
        description=(
            "Whether the designation still meets the conditions of contract 4.1 now. "
            "Null for a revoked designation."
        )
    )


class KeyUploadRejections(BaseModel):
    api_key_id: uuid.UUID
    window_hours: int
    total: int
    items: list[RejectionCount]


__all__ = [
    "BaselineKeyCreate",
    "BaselineKeyRead",
    "BaselineKeyRevoke",
    "BaselineUnit",
    "CheckType",
    "GateSummary",
    "KeyUploadRejections",
    "MaturityRead",
    "NotApplicableDeclaration",
    "ProjectSecuritySummary",
    "RejectionCount",
    "RuleCount",
    "RunPage",
    "SecurityCheckRunItem",
    "SecurityCheckSettingRead",
    "SecurityCheckSettingUpdate",
    "SeverityCounts",
    "Trigger",
    "UploadKeyItem",
    "UploadKeyList",
]
