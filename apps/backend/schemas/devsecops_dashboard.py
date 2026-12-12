# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response shape of ``GET /v1/dashboard/devsecops``.

The company-wide DevSecOps view: every project the caller can see, grouped by
team, with the applicability state of each of the six checks, the maturity
distribution, recent failures and the ISO/IEC 18974 evidence summary.

Totals, the distribution, the failure count and the evidence summary are over
every visible project. Only the matrix is capped, and the response says how
much it cut, as ``GET /v1/dashboard/portfolio`` does.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from schemas.iso18974_evidence import OrganizationEvidence
from schemas.security_check_read import MaturityRead, SeverityCounts

#: Mirrors ``services.coverage_service.APPLICABILITY_STATES``; a unit test holds the two.
ApplicabilityState = Literal["covered", "stale", "failed", "never", "not_applicable"]
FailureReason = Literal["processing_failed", "tool_execution_failed", "reported_failed"]


class StateCounts(BaseModel):
    """Cells per applicability state."""

    covered: int = 0
    stale: int = 0
    failed: int = 0
    never: int = 0
    not_applicable: int = 0


class DashboardTotals(BaseModel):
    project_count: int = Field(ge=0, description="Visible projects that are not archived.")
    cell_count: int = Field(ge=0, description="Projects times the six checks.")
    not_applicable_cell_count: int = Field(ge=0)
    applicable_cell_count: int = Field(
        ge=0, description="Cells not declared not applicable. The denominator of the applied rate."
    )
    applied_cell_count: int = Field(ge=0, description="Cells that are `covered` or `stale`.")
    state_counts: StateCounts
    level_three_or_above_count: int = Field(ge=0)


class MaturityBucket(BaseModel):
    level: int = Field(ge=1, le=3)
    includes_not_applicable: bool = Field(
        description=(
            "True for projects that reached the level with a required check "
            "declared not applicable. Level 3 is split this way so a project "
            "that declared SAST, container and IaC not applicable does not "
            "read the same as one that runs them."
        )
    )
    project_count: int = Field(ge=0)


class DashboardCell(BaseModel):
    check_type: str
    state: ApplicabilityState
    last_success_at: datetime | None


class DashboardProject(BaseModel):
    project_id: uuid.UUID
    project_name: str
    maturity: MaturityRead
    cells: list[DashboardCell] = Field(description="Always the six checks, in a fixed order.")


class DashboardTeam(BaseModel):
    team_id: uuid.UUID
    team_name: str
    project_count: int = Field(ge=0, description="Visible projects of this team, before any cap.")
    projects: list[DashboardProject] = Field(
        description=(
            "Lowest maturity first, then most checks `failed` or `never`, then "
            "name. Compare the length against `project_count` to know whether "
            "the row is complete."
        )
    )


class RecentFailure(BaseModel):
    run_id: uuid.UUID
    project_id: uuid.UUID
    project_name: str
    team_id: uuid.UUID
    check_type: str
    reason: FailureReason = Field(
        description=(
            "`processing_failed`: the portal could not process the upload. "
            "`tool_execution_failed`: the tool reported that it did not run "
            "to the end. `reported_failed`: CI reported the job as failed, "
            "usually because the tool found something."
        )
    )
    processing_status: str
    tool_name: str | None
    tool_version: str | None
    trigger: str
    ref: str | None
    received_at: datetime
    counts: SeverityCounts
    processing_error: str | None


class DevSecOpsDashboard(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "generated_at": "2026-12-12T03:00:00Z",
                    "applied_window_days": 30,
                    "failure_window_days": 7,
                    "totals": {
                        "project_count": 2,
                        "cell_count": 12,
                        "not_applicable_cell_count": 1,
                        "applicable_cell_count": 11,
                        "applied_cell_count": 4,
                        "state_counts": {
                            "covered": 3,
                            "stale": 1,
                            "failed": 1,
                            "never": 6,
                            "not_applicable": 1,
                        },
                        "level_three_or_above_count": 0,
                    },
                    "maturity_distribution": [
                        {"level": 1, "includes_not_applicable": False, "project_count": 1},
                        {"level": 2, "includes_not_applicable": False, "project_count": 1},
                        {"level": 3, "includes_not_applicable": False, "project_count": 0},
                        {"level": 3, "includes_not_applicable": True, "project_count": 0},
                    ],
                    "level_four_decided": False,
                    "teams": [],
                    "team_count": 1,
                    "shown_team_count": 1,
                    "project_count": 2,
                    "shown_project_count": 2,
                    "truncated": False,
                    "recent_failures": [],
                    "recent_failure_count": 0,
                }
            ]
        }
    )

    generated_at: datetime
    applied_window_days: int
    failure_window_days: int
    totals: DashboardTotals = Field(description="Over every visible project, never capped.")
    maturity_distribution: list[MaturityBucket] = Field(
        description="Every bucket, also when empty, lowest level first."
    )
    level_four_decided: bool = Field(description="False: level 4 has no rule yet.")
    teams: list[DashboardTeam]
    team_count: int = Field(ge=0, description="Teams with a visible project, before any cap.")
    shown_team_count: int = Field(ge=0)
    project_count: int = Field(ge=0, description="Visible projects, before any cap.")
    shown_project_count: int = Field(ge=0)
    truncated: bool = Field(
        description="True when the matrix leaves out a team or a project. Say so on screen."
    )
    recent_failures: list[RecentFailure] = Field(description="Newest first, capped.")
    recent_failure_count: int = Field(
        ge=0, description="Failures within the window, before the cap."
    )
    evidence: OrganizationEvidence


__all__ = [
    "ApplicabilityState",
    "DashboardCell",
    "DashboardProject",
    "DashboardTeam",
    "DashboardTotals",
    "DevSecOpsDashboard",
    "FailureReason",
    "MaturityBucket",
    "RecentFailure",
    "StateCounts",
]
