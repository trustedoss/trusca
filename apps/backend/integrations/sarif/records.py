# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Plain dataclasses handed to the ingest task (P1-3b).

Field names are the column names of :mod:`models.security_check`. A contract
test keeps the two sets in step.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from decimal import Decimal
from typing import Any

from sqlalchemy import Table, null
from sqlalchemy.dialects.postgresql import JSONB

from models.security_check import SecurityCheckResult, SecurityCheckRun, SecurityFinding

from .fingerprint import BASIS_PACKAGE
from .rules import RuleText

#: Result fields that are not columns of ``security_check_results``.
_NON_COLUMN_RESULT_FIELDS = frozenset(
    {"severity_source", "help_uri", "rule_info", "message_info"}
)

#: Result fields the finding layer stores too (values of the latest
#: observation). ``tool_family`` is derived, see ``finding_tool_family``.
_FINDING_FIELDS: tuple[str, ...] = (
    "fingerprint",
    "fingerprint_version",
    "rule_id",
    "location_uri",
    "start_line",
    "resource_key",
    "snippet_sha256",
    "tool_fingerprints",
    "package_purl",
    "package_ref",
    "vulnerability_ref",
    "raw_inputs",
    "fingerprint_basis",
    "secret_category",
    "severity",
)


def _nullable_json_columns(model: type) -> frozenset[str]:
    table: Table = model.__table__  # type: ignore[attr-defined]
    return frozenset(
        column.name
        for column in table.columns
        if isinstance(column.type, JSONB) and column.nullable
    )


def _sql_nulls(values: dict[str, Any], model: type) -> dict[str, Any]:
    """Make ``None`` mean SQL NULL in nullable ``JSONB`` columns.

    SQLAlchemy binds a Python ``None`` there as the JSON value ``null``, which
    the array CHECKs of migration 0095 reject on the run row and which the
    other columns would store silently. ``null()`` is accepted both in
    ``values()`` and in a list of parameter dictionaries, so every row keeps
    the same keys.
    """
    for name in _nullable_json_columns(model) & values.keys():
        if values[name] is None:
            values[name] = null()
    return values


@dataclass(frozen=True)
class NormalizedResult:
    """One ``(run, fingerprint)`` occurrence row."""

    rule_id: str
    severity: str
    sarif_level: str
    security_severity: Decimal | None
    fingerprint: str
    fingerprint_version: int
    fingerprint_basis: str
    tool_fingerprints: dict[str, Any] | None
    rule_tool_family: str
    location_uri: str | None
    start_line: int | None
    end_line: int | None
    resource_key: str | None
    snippet_sha256: str | None
    package_purl: str | None
    package_ref: str | None
    raw_inputs: dict[str, Any] | None
    vulnerability_ref: str | None
    message: str
    help_uri: str | None
    tags: list[str]
    result_kind: str
    baseline_state: str | None
    tool_suppressed: bool
    secret_category: bool
    occurrence_count: int
    #: Evidence for the severity (no column in stage 1).
    severity_source: str
    #: The rule row holding ``help_uri`` and the rule's share of ``tags``.
    rule_info: RuleText | None
    #: Set when ``message`` is the description of a rule row.
    message_info: RuleText | None

    @property
    def rule_texts(self) -> tuple[RuleText, ...]:
        """The ``security_check_rules`` rows this occurrence points at."""
        return tuple(item for item in (self.rule_info, self.message_info) if item)

    @property
    def finding_tool_family(self) -> str | None:
        """``security_findings.tool_family``: NULL when the tool is not hashed."""
        return None if self.fingerprint_basis == BASIS_PACKAGE else self.rule_tool_family

    def result_columns(self) -> dict[str, Any]:
        """Insert values for ``security_check_results``.

        The caller adds ``run_id``, ``project_id``, ``check_type``,
        ``finding_id``, ``rule_info_id`` and ``message_rule_id``. What the rule
        row holds is left out here.
        """
        values = {
            item.name: getattr(self, item.name)
            for item in fields(self)
            if item.name not in _NON_COLUMN_RESULT_FIELDS
        }
        if self.message_info is not None:
            values["message"] = None
        if self.rule_info is not None:
            # The rule's tags come first in ``tags``.
            values["tags"] = self.tags[len(self.rule_info.tags) :]
        return _sql_nulls(values, SecurityCheckResult)

    def finding_columns(self) -> dict[str, Any]:
        """Identity and latest-observation values for ``security_findings``.

        The caller adds ``project_id``, ``check_type`` and the observation
        columns (``first_seen_*``, ``last_seen_*``, ``seen_run_count``).
        """
        values = {name: getattr(self, name) for name in _FINDING_FIELDS}
        values["tool_family"] = self.finding_tool_family
        return _sql_nulls(values, SecurityFinding)


@dataclass(frozen=True)
class RunSummary:
    """Values the normalizer writes to the ``security_check_runs`` row."""

    tool_name: str
    tool_version: str | None
    tool_family: str
    rules_listing: str
    evaluated_rule_ids: list[str] | None
    tool_exit_code: int | None
    tool_execution_failed: bool
    tool_notification_count: int
    tool_notification_uris: list[str] | None
    fingerprint_line_fallback_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    unknown_count: int
    result_count: int
    results_stored: int
    baseline_absent_count: int
    tool_suppressed_count: int
    non_failing_count: int
    truncated: bool
    normalizer_version: int

    def run_columns(self) -> dict[str, Any]:
        """Update values for the ``security_check_runs`` row."""
        values = {item.name: getattr(self, item.name) for item in fields(self)}
        return _sql_nulls(values, SecurityCheckRun)


@dataclass(frozen=True)
class NormalizedDocument:
    run: RunSummary
    results: tuple[NormalizedResult, ...]
    #: Normalizer-stage reason codes (spec 4.4) that apply to this document.
    #: The caller merges them with the API-stage codes on the run row.
    ineligible_reasons: tuple[str, ...]
    #: Warning code to number of affected results. Carries no document content.
    warnings: Mapping[str, int] = field(default_factory=dict)


__all__ = ["NormalizedDocument", "NormalizedResult", "RunSummary"]
