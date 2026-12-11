# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Response shapes of the security_check upload (upload contract 3.1)."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field

#: The upload contract version this server follows (contract section 9).
UPLOAD_CONTRACT_VERSION = 1


class SecurityCheckUploadAccepted(BaseModel):
    """Body of both 202 (new run) and 200 (same ``run_key``, same document)."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "contract_version": 1,
                    "run_id": "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
                    "replayed": False,
                    "processing_status": "queued",
                    "baseline_designated": True,
                    "baseline_ineligible_reasons": [],
                    "ignored_fields": [],
                    "status_url": "/v1/security-check-runs/0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
                }
            ]
        }
    )

    contract_version: int = Field(default=UPLOAD_CONTRACT_VERSION)
    run_id: uuid.UUID
    replayed: bool
    processing_status: str
    baseline_designated: bool = Field(
        description=(
            "The uploading key was a valid baseline upload key for this project "
            "and check type when the upload arrived."
        )
    )
    baseline_ineligible_reasons: list[str] = Field(
        description=(
            "Reason codes decided on arrival. Processing can add more; an empty "
            "list does not yet mean the run is baseline evidence."
        )
    )
    ignored_fields: list[str] = Field(
        description="Field names this server does not know and did not use."
    )
    status_url: str


class SecurityCheckRunRead(SecurityCheckUploadAccepted):
    """``GET /v1/security-check-runs/{run_id}`` (upload contract 3.1).

    The fields of the upload answer, with ``replayed`` false and
    ``ignored_fields`` empty (neither belongs to a stored run), plus the
    outcome of processing.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "contract_version": 1,
                    "run_id": "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
                    "replayed": False,
                    "processing_status": "completed",
                    "baseline_designated": True,
                    "baseline_ineligible_reasons": [],
                    "ignored_fields": [],
                    "status_url": "/v1/security-check-runs/0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
                    "processing_error": None,
                    "baseline_eligible": True,
                    "critical_count": 0,
                    "high_count": 2,
                    "medium_count": 5,
                    "low_count": 1,
                    "info_count": 0,
                    "unknown_count": 0,
                    "result_count": 8,
                    "tool_notification_count": 0,
                }
            ]
        }
    )

    baseline_ineligible_reasons: list[str] = Field(
        description="Reason codes decided on arrival and, once processed, by processing."
    )
    processing_error: str | None = Field(description="Why a failed run failed, for people.")
    baseline_eligible: bool | None = Field(
        description="Null until processing ends, then decided once."
    )
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    unknown_count: int
    result_count: int
    tool_notification_count: int


__all__ = [
    "UPLOAD_CONTRACT_VERSION",
    "SecurityCheckRunRead",
    "SecurityCheckUploadAccepted",
]
