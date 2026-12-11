# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security check stage 1 schema: runs, occurrences, findings, declarations.

Six tables, created by migration 0095 (plan step P1-1). The six gates
(secret detection, SAST, SCA, container, IaC, DAST) are called
``security_check`` in code because ``gate`` already names the build-blocking
verdict (``gate_policies``), decision D1-1. The UI and docs say "gate".

Two layers hold results:

* ``security_check_results`` is the occurrence layer: what one run saw. No
  state column. Pruned by the retention task with its run.
* ``security_findings`` is the finding layer: one row per
  ``(project_id, check_type, fingerprint)``. It keeps first and last
  observation (including the baseline-run observations the stage 2
  resolution model needs) so pruning occurrences does not lose them. Stage 2
  adds state columns to it by expand.

The upload contract (spec version 1) and the plan's stage 1 table section
define the columns. Closed vocabularies live in
:mod:`models.security_check_vocab`.

Columns a SARIF document fills (tool name, rule listing, counts) are unknown
when the API inserts the run row as ``queued``: the API never parses the
document. They are therefore nullable or defaulted, and filled by the
normalizer.

Tenancy. ``security_check_results`` copies ``project_id`` and ``check_type``
from its run and its finding. A composite foreign key to each parent's
``(id, project_id, check_type)`` makes a mismatched copy impossible, so a
query filtered on the copied ``project_id`` can never return another
project's occurrence.

Bulk writes. Every PK has a client-side ``uuid.uuid4`` default as well as
``gen_random_uuid()``. ``security_check_results`` also has a server-defaulted
``created_at``, so the ORM ``session.add()`` path still emits one INSERT per
row; the normalizer writes occurrences through Core ``insert()``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Numeric,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ENUM as PG_ENUM
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .scan import VULN_SEVERITY_VALUES
from .security_check_vocab import (
    BASELINE_INELIGIBLE_REASON_VALUES,
    BASELINE_KEY_KIND_VALUES,
    BASELINE_KEY_REVOKE_REASON_VALUES,
    BASELINE_STATE_VALUES,
    CHECK_TYPE_VALUES,
    FINGERPRINT_BASIS_VALUES,
    NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES,
    PROCESSING_FAILURE_CODE_VALUES,
    PROCESSING_STATUS_VALUES,
    REPORTED_OUTCOME_VALUES,
    RESULT_KIND_VALUES,
    RULES_LISTING_VALUES,
    RUN_SOURCE_VALUES,
    SARIF_LEVEL_VALUES,
    TRIGGER_VALUES,
    sql_in_list,
    sql_jsonb_array,
)

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")
FALSE = text("false")
ZERO = text("0")
EMPTY_JSONB_ARR = text("'[]'::jsonb")

#: SHA-256 as stored everywhere in these tables: 64 lowercase hex digits.
SHA256_HEX_PATTERN = "^[0-9a-f]{64}$"

#: Upper bound on ``raw_inputs`` (plan: "4 KiB 상한"), in bytes of its JSON text.
RAW_INPUTS_MAX_BYTES = 4096

#: Upper bound on ``tags`` entries per result (plan: 20).
TAGS_MAX_ITEMS = 20

#: Per-severity count columns on a run, one per ``vuln_severity`` value.
SEVERITY_COUNT_COLUMNS: tuple[str, ...] = tuple(f"{s}_count" for s in VULN_SEVERITY_VALUES)


def _vuln_severity_enum() -> PG_ENUM:
    # The type is created by 0003; bind by name and never (re)create it.
    return PG_ENUM(*VULN_SEVERITY_VALUES, name="vuln_severity", create_type=False)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {column} IN {sql_in_list(values)}"


def _sha256(column: str) -> str:
    return f"{column} IS NULL OR {column} ~ '{SHA256_HEX_PATTERN}'"


def _raw_inputs_cap(column: str) -> str:
    return f"{column} IS NULL OR octet_length({column}::text) <= {RAW_INPUTS_MAX_BYTES}"


def _json_array(column: str) -> str:
    return f"{column} IS NULL OR jsonb_typeof({column}) = 'array'"


# ---------------------------------------------------------------------------
# security_check_runs
# ---------------------------------------------------------------------------


class SecurityCheckRun(Base):
    """One execution of one gate: a SARIF upload or a scan of the portal's own."""

    __tablename__ = "security_check_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    #: The scan behind a ``self_scan`` run. Always NULL for uploads.
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )

    # Filled by the normalizer from the document; unknown while queued.
    tool_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: ``version`` or else ``semanticVersion``. NULL is "unknown" (spec 6.9).
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool_family: Mapped[str | None] = mapped_column(String(128), nullable=True)

    trigger: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'other'"))
    #: Normalized target key (spec 6.3). Fourth column of the verdict unit.
    scan_target: Mapped[str] = mapped_column(String(255), nullable=False, server_default=text("''"))
    #: As received, so a corrected normalization can be re-applied.
    scan_target_raw: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ci_run_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    run_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: Whose ``run_key`` it is: the API key id, or the user id for a JWT upload.
    #: No foreign key on purpose, so deleting either cannot change it, and the
    #: database refuses an UPDATE (0096). NULL for ``self_scan`` rows.
    run_key_principal: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    reported_outcome: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'unknown'")
    )
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    baseline_designation_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK,
        ForeignKey("project_security_check_baseline_keys.id", ondelete="SET NULL"),
        nullable=True,
    )
    #: NULL until processing ends (spec 3.1), then decided once.
    baseline_eligible: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    baseline_ineligible_reasons: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=EMPTY_JSONB_ARR
    )
    evaluated_rule_ids: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    rules_listing: Mapped[str | None] = mapped_column(String(16), nullable=True)

    tool_exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: True when any invocation reported ``executionSuccessful=false``. False
    #: means "no failure reported", not "success confirmed".
    tool_execution_failed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=FALSE
    )
    tool_notification_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=ZERO
    )
    tool_notification_uris: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    fingerprint_line_fallback_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=ZERO
    )

    processing_status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'queued'")
    )
    processing_attempts: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=ZERO
    )
    processing_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    ingest_task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    processing_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Machine-readable cause of ``failed`` (0097). Set exactly when failed.
    processing_failure_code: Mapped[str | None] = mapped_column(String(32), nullable=True)

    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    info_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    unknown_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    results_stored: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    baseline_absent_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    tool_suppressed_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    non_failing_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)

    #: Of the decompressed bytes (spec 2.3). Required for uploads; a
    #: ``self_scan`` run has no document.
    document_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    document_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    document_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: SHA-256 of the file ``document_path`` names. ``document_sha256`` is that
    #: of the uploaded document.
    cleaned_document_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    normalizer_version: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)

    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_check_runs_check_type"
        ),
        CheckConstraint(_in("source", RUN_SOURCE_VALUES), name="ck_security_check_runs_source"),
        CheckConstraint(_in("trigger", TRIGGER_VALUES), name="ck_security_check_runs_trigger"),
        CheckConstraint(
            _in("reported_outcome", REPORTED_OUTCOME_VALUES),
            name="ck_security_check_runs_reported_outcome",
        ),
        CheckConstraint(
            _nullable_in("rules_listing", RULES_LISTING_VALUES),
            name="ck_security_check_runs_rules_listing",
        ),
        CheckConstraint(
            _in("processing_status", PROCESSING_STATUS_VALUES),
            name="ck_security_check_runs_processing_status",
        ),
        CheckConstraint(
            _nullable_in("processing_failure_code", PROCESSING_FAILURE_CODE_VALUES),
            name="ck_security_check_runs_processing_failure_code",
        ),
        CheckConstraint(
            "(processing_status = 'failed') = (processing_failure_code IS NOT NULL)",
            name="ck_security_check_runs_failure_code_iff_failed",
        ),
        CheckConstraint(
            "jsonb_typeof(baseline_ineligible_reasons) = 'array' AND "
            f"baseline_ineligible_reasons <@ {sql_jsonb_array(BASELINE_INELIGIBLE_REASON_VALUES)}",
            name="ck_security_check_runs_ineligible_reasons",
        ),
        CheckConstraint(
            "baseline_eligible IS NOT TRUE OR (processing_status = 'completed' "
            "AND baseline_ineligible_reasons = '[]'::jsonb)",
            name="ck_security_check_runs_eligible_is_clean",
        ),
        CheckConstraint(
            "baseline_eligible IS NOT FALSE OR baseline_ineligible_reasons <> '[]'::jsonb",
            name="ck_security_check_runs_ineligible_has_reason",
        ),
        CheckConstraint(
            "processing_status NOT IN ('completed', 'failed') OR baseline_eligible IS NOT NULL",
            name="ck_security_check_runs_eligible_decided",
        ),
        CheckConstraint(
            "scan_id IS NULL OR source = 'self_scan'",
            name="ck_security_check_runs_scan_only_for_self_scan",
        ),
        CheckConstraint(
            "source <> 'sarif_upload' OR "
            "(document_sha256 IS NOT NULL AND document_bytes IS NOT NULL)",
            name="ck_security_check_runs_upload_has_document",
        ),
        CheckConstraint(
            "commit_sha IS NULL OR commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'",
            name="ck_security_check_runs_commit_sha",
        ),
        CheckConstraint(_sha256("document_sha256"), name="ck_security_check_runs_document_sha256"),
        CheckConstraint(
            _sha256("cleaned_document_sha256"),
            name="ck_security_check_runs_cleaned_document_sha256",
        ),
        CheckConstraint(
            "(document_path IS NULL) = (cleaned_document_sha256 IS NULL)",
            name="ck_security_check_runs_cleaned_copy_has_sha256",
        ),
        CheckConstraint(
            "document_bytes IS NULL OR document_bytes >= 0",
            name="ck_security_check_runs_document_bytes",
        ),
        CheckConstraint(
            _json_array("evaluated_rule_ids"), name="ck_security_check_runs_evaluated_rule_ids"
        ),
        CheckConstraint(
            _json_array("tool_notification_uris"),
            name="ck_security_check_runs_tool_notification_uris",
        ),
        CheckConstraint(
            " AND ".join(
                f"{c} >= 0"
                for c in (
                    *SEVERITY_COUNT_COLUMNS,
                    "result_count",
                    "results_stored",
                    "baseline_absent_count",
                    "tool_suppressed_count",
                    "non_failing_count",
                    "tool_notification_count",
                    "fingerprint_line_fallback_count",
                    "processing_attempts",
                )
            ),
            name="ck_security_check_runs_counts_non_negative",
        ),
        CheckConstraint(
            "results_stored <= result_count",
            name="ck_security_check_runs_stored_within_total",
        ),
        # The composite FKs from security_check_results point here.
        UniqueConstraint(
            "id", "project_id", "check_type", name="uq_security_check_runs_id_project_check_type"
        ),
        # Verdict unit (project, gate, tool family, target), newest first.
        # Leads with project_id, so it also serves the projects FK.
        Index(
            "ix_security_check_runs_unit",
            "project_id",
            "check_type",
            "tool_family",
            "scan_target",
            text("received_at DESC"),
        ),
        # Current baseline run per verdict unit.
        Index(
            "ix_security_check_runs_unit_baseline",
            "project_id",
            "check_type",
            "tool_family",
            "scan_target",
            text("received_at DESC"),
            postgresql_where=text("baseline_eligible"),
        ),
        Index("ix_security_check_runs_project_ref", "project_id", "ref"),
        # The run history of a project, newest first, with the id as tie
        # breaker so a keyset page never skips or repeats a row (0101).
        Index(
            "ix_security_check_runs_project_received",
            "project_id",
            text("received_at DESC"),
            text("id DESC"),
        ),
        # Stale-run reclaim and the queue view. Small by construction.
        Index(
            "ix_security_check_runs_pending",
            "processing_status",
            "received_at",
            postgresql_where=text("processing_status IN ('queued', 'processing')"),
        ),
        CheckConstraint(
            "run_key IS NULL OR run_key_principal IS NOT NULL",
            name="ck_security_check_runs_run_key_has_principal",
        ),
        # Replay detection (spec 3.3), per uploader.
        Index(
            "uq_security_check_runs_run_key_principal",
            "project_id",
            "check_type",
            "run_key_principal",
            "run_key",
            unique=True,
            postgresql_where=text("run_key IS NOT NULL"),
        ),
        Index(
            "uq_security_check_runs_scan_id",
            "scan_id",
            unique=True,
            postgresql_where=text("scan_id IS NOT NULL"),
        ),
        Index("ix_security_check_runs_baseline_designation_id", "baseline_designation_id"),
        Index("ix_security_check_runs_uploaded_by_user_id", "uploaded_by_user_id"),
        Index("ix_security_check_runs_api_key_id", "api_key_id"),
    )


# ---------------------------------------------------------------------------
# security_findings
# ---------------------------------------------------------------------------


class SecurityFinding(Base):
    """Finding layer: one row per ``(project_id, check_type, fingerprint)``.

    Stage 1 has no state column. The fingerprint recalculation inputs are
    kept here too (values of the latest observation), so a fingerprint rule
    change can recompute rows whose occurrences were already pruned.
    """

    __tablename__ = "security_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    #: NULL for SCA and container package findings: their fingerprint has no tool.
    tool_family: Mapped[str | None] = mapped_column(String(128), nullable=True)

    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    location_uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resource_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    snippet_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool_fingerprints: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    package_purl: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    package_ref: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    vulnerability_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    raw_inputs: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    fingerprint_basis: Mapped[str] = mapped_column(String(16), nullable=False)
    secret_category: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    severity: Mapped[str] = mapped_column(_vuln_severity_enum(), nullable=False)

    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_seen_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("security_check_runs.id", ondelete="SET NULL"), nullable=True
    )
    #: NULL while no baseline run has seen it ("PR-only observation" in stage 2).
    first_seen_baseline_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_seen_baseline_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_seen_baseline_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("security_check_runs.id", ondelete="SET NULL"), nullable=True
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("security_check_runs.id", ondelete="SET NULL"), nullable=True
    )
    seen_run_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_findings_check_type"
        ),
        CheckConstraint(
            _in("fingerprint_basis", FINGERPRINT_BASIS_VALUES),
            name="ck_security_findings_fingerprint_basis",
        ),
        CheckConstraint(_sha256("fingerprint"), name="ck_security_findings_fingerprint"),
        CheckConstraint(_sha256("snippet_sha256"), name="ck_security_findings_snippet_sha256"),
        CheckConstraint(
            "fingerprint_version >= 1", name="ck_security_findings_fingerprint_version"
        ),
        CheckConstraint(
            "num_nonnulls(package_purl, package_ref) <= 1",
            name="ck_security_findings_one_package_form",
        ),
        CheckConstraint(_raw_inputs_cap("raw_inputs"), name="ck_security_findings_raw_inputs_size"),
        CheckConstraint(
            "NOT secret_category OR snippet_sha256 IS NULL",
            name="ck_security_findings_secret_has_no_snippet",
        ),
        # Only package fingerprints omit the tool (spec 6.1). A secret found
        # by a container scan still uses the tool formula, so this does not
        # require NULL for SCA and container.
        CheckConstraint(
            "tool_family IS NOT NULL OR check_type IN ('sca', 'container')",
            name="ck_security_findings_tool_family_required",
        ),
        CheckConstraint(
            "(first_seen_baseline_at IS NULL) = (last_seen_baseline_at IS NULL)",
            name="ck_security_findings_baseline_seen_pair",
        ),
        CheckConstraint("seen_run_count >= 1", name="ck_security_findings_seen_run_count"),
        UniqueConstraint(
            "project_id", "check_type", "fingerprint", name="uq_security_findings_identity"
        ),
        # The composite FK from security_check_results points here.
        UniqueConstraint(
            "id", "project_id", "check_type", name="uq_security_findings_id_project_check_type"
        ),
        Index("ix_security_findings_first_seen_run_id", "first_seen_run_id"),
        Index("ix_security_findings_last_seen_baseline_run_id", "last_seen_baseline_run_id"),
        Index("ix_security_findings_last_seen_run_id", "last_seen_run_id"),
    )


# ---------------------------------------------------------------------------
# security_check_rules
# ---------------------------------------------------------------------------


class SecurityCheckRule(Base):
    """What a tool's rule says about itself, stored once per project and gate.

    Content-addressed and never updated: a rule whose text changes with a tool
    version gets a new row, so older occurrences keep what they were reported
    with. Rows no occurrence points at are left for the retention task, which
    must take the same ``(project_id, check_type)`` lock as ingestion.
    """

    __tablename__ = "security_check_rules"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    help_uri: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=EMPTY_JSONB_ARR)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_check_rules_check_type"
        ),
        CheckConstraint(_sha256("content_sha256"), name="ck_security_check_rules_content_sha256"),
        CheckConstraint(
            "CASE WHEN jsonb_typeof(tags) = 'array' "
            f"THEN jsonb_array_length(tags) <= {TAGS_MAX_ITEMS} ELSE false END",
            name="ck_security_check_rules_tags",
        ),
        # Leads with project_id, so it also serves the projects FK.
        UniqueConstraint(
            "project_id", "check_type", "content_sha256", name="uq_security_check_rules_content"
        ),
        # The composite FKs from security_check_results point here.
        UniqueConstraint(
            "id", "project_id", "check_type", name="uq_security_check_rules_id_project_check_type"
        ),
    )


# ---------------------------------------------------------------------------
# security_check_results
# ---------------------------------------------------------------------------


class SecurityCheckResult(Base):
    """Occurrence layer: one result seen in one run. No state column."""

    __tablename__ = "security_check_results"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    run_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    #: Copied from the run; the composite FKs keep the copies honest.
    project_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)

    rule_id: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(_vuln_severity_enum(), nullable=False)
    sarif_level: Mapped[str] = mapped_column(String(8), nullable=False)
    security_severity: Mapped[Decimal | None] = mapped_column(Numeric(3, 1), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    fingerprint_basis: Mapped[str] = mapped_column(String(16), nullable=False)
    #: Allow-listed tool fingerprint keys only. Always NULL in version 1.
    tool_fingerprints: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    rule_tool_family: Mapped[str] = mapped_column(String(128), nullable=False)
    location_uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resource_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    snippet_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_purl: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    package_ref: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    raw_inputs: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    vulnerability_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    #: Plain text only. NULL when the text comes from the rule; then
    #: ``message_rule_id`` names the row whose ``description`` it is.
    #: Secret-category results carry the rule description.
    message: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    message_rule_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    #: The rule's description, tags and help URI, stored once.
    rule_info_id: Mapped[uuid.UUID | None] = mapped_column(UUID_PK, nullable=True)
    #: Only the tags the result adds to those of its rule.
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=EMPTY_JSONB_ARR)
    result_kind: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'fail'")
    )
    baseline_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    tool_suppressed: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    secret_category: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["run_id", "project_id", "check_type"],
            [
                "security_check_runs.id",
                "security_check_runs.project_id",
                "security_check_runs.check_type",
            ],
            ondelete="CASCADE",
            name="fk_security_check_results_run",
        ),
        ForeignKeyConstraint(
            ["finding_id", "project_id", "check_type"],
            [
                "security_findings.id",
                "security_findings.project_id",
                "security_findings.check_type",
            ],
            ondelete="CASCADE",
            name="fk_security_check_results_finding",
        ),
        ForeignKeyConstraint(
            ["rule_info_id", "project_id", "check_type"],
            [
                "security_check_rules.id",
                "security_check_rules.project_id",
                "security_check_rules.check_type",
            ],
            name="fk_security_check_results_rule_info",
            deferrable=True,
            initially="DEFERRED",
        ),
        ForeignKeyConstraint(
            ["message_rule_id", "project_id", "check_type"],
            [
                "security_check_rules.id",
                "security_check_rules.project_id",
                "security_check_rules.check_type",
            ],
            name="fk_security_check_results_message_rule",
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint(
            "num_nonnulls(message, message_rule_id) = 1",
            name="ck_security_check_results_one_message",
        ),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES), name="ck_security_check_results_check_type"
        ),
        CheckConstraint(
            _in("sarif_level", SARIF_LEVEL_VALUES), name="ck_security_check_results_sarif_level"
        ),
        CheckConstraint(
            _in("fingerprint_basis", FINGERPRINT_BASIS_VALUES),
            name="ck_security_check_results_fingerprint_basis",
        ),
        CheckConstraint(
            _in("result_kind", RESULT_KIND_VALUES), name="ck_security_check_results_result_kind"
        ),
        CheckConstraint(
            _nullable_in("baseline_state", BASELINE_STATE_VALUES),
            name="ck_security_check_results_baseline_state",
        ),
        CheckConstraint(_sha256("fingerprint"), name="ck_security_check_results_fingerprint"),
        CheckConstraint(_sha256("snippet_sha256"), name="ck_security_check_results_snippet_sha256"),
        CheckConstraint(
            "fingerprint_version >= 1", name="ck_security_check_results_fingerprint_version"
        ),
        CheckConstraint(
            "security_severity IS NULL OR security_severity BETWEEN 0 AND 10",
            name="ck_security_check_results_security_severity",
        ),
        CheckConstraint(
            "num_nonnulls(package_purl, package_ref) <= 1",
            name="ck_security_check_results_one_package_form",
        ),
        CheckConstraint(
            _raw_inputs_cap("raw_inputs"), name="ck_security_check_results_raw_inputs_size"
        ),
        CheckConstraint(
            "NOT secret_category OR snippet_sha256 IS NULL",
            name="ck_security_check_results_secret_has_no_snippet",
        ),
        CheckConstraint(
            "CASE WHEN jsonb_typeof(tags) = 'array' "
            f"THEN jsonb_array_length(tags) <= {TAGS_MAX_ITEMS} ELSE false END",
            name="ck_security_check_results_tags",
        ),
        CheckConstraint("occurrence_count >= 1", name="ck_security_check_results_occurrence_count"),
        # Leads with run_id, so it also serves the run FK.
        UniqueConstraint("run_id", "fingerprint", name="uq_security_check_results_run_fingerprint"),
        # Recurrence lookups and the link to the finding layer.
        Index(
            "ix_security_check_results_project_fingerprint",
            "project_id",
            "check_type",
            "fingerprint",
        ),
        Index("ix_security_check_results_finding_id", "finding_id"),
        Index(
            "ix_security_check_results_rule_info_id",
            "rule_info_id",
            postgresql_where=text("rule_info_id IS NOT NULL"),
        ),
        Index(
            "ix_security_check_results_message_rule_id",
            "message_rule_id",
            postgresql_where=text("message_rule_id IS NOT NULL"),
        ),
    )


# ---------------------------------------------------------------------------
# security_check_upload_rejections
# ---------------------------------------------------------------------------


class SecurityCheckUploadRejection(Base):
    """Uploads refused before a run row existed, counted per hour bucket.

    Upserted on ``uq_security_check_upload_rejections_bucket``. Bodies and
    headers are never stored.
    """

    __tablename__ = "security_check_upload_rejections"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("api_keys.id", ondelete="CASCADE"), nullable=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="CASCADE"), nullable=True
    )
    #: Only for a principal that can see the project (spec 3.4). NULL for the
    #: issuer-invalid 401, the read-only 403 and the hiding 404.
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=True
    )
    status_code: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    problem_type: Mapped[str] = mapped_column(String(255), nullable=False)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    rejected_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    last_rejected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(api_key_id, user_id) = 1",
            name="ck_security_check_upload_rejections_one_principal",
        ),
        CheckConstraint(
            "status_code BETWEEN 400 AND 499",
            name="ck_security_check_upload_rejections_status_code",
        ),
        # Existence hiding: a 404 must not record which project was asked for.
        CheckConstraint(
            "status_code NOT IN (401, 404) OR project_id IS NULL",
            name="ck_security_check_upload_rejections_hidden_project",
        ),
        CheckConstraint(
            "date_trunc('hour', bucket_start AT TIME ZONE 'UTC') = bucket_start AT TIME ZONE 'UTC'",
            name="ck_security_check_upload_rejections_bucket_hour",
        ),
        CheckConstraint(
            "rejected_count >= 1", name="ck_security_check_upload_rejections_rejected_count"
        ),
        # NULLS NOT DISTINCT: api_key_id or user_id is always NULL, and
        # project_id often is. Without it the upsert would never collide.
        # Leads with api_key_id, so it also serves the api_keys FK.
        UniqueConstraint(
            "api_key_id",
            "user_id",
            "project_id",
            "status_code",
            "problem_type",
            "bucket_start",
            name="uq_security_check_upload_rejections_bucket",
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_security_check_upload_rejections_user_id", "user_id"),
        Index("ix_security_check_upload_rejections_project_bucket", "project_id", "bucket_start"),
    )


# ---------------------------------------------------------------------------
# project_security_check_settings
# ---------------------------------------------------------------------------


class ProjectSecurityCheckSetting(Base):
    """Per-project "this gate does not apply here" declaration.

    The only source of truth for gate applicability. Secret detection and SCA
    cannot be declared not applicable (D1-15), enforced by
    ``ck_project_security_check_settings_na_allowed``.
    """

    __tablename__ = "project_security_check_settings"

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    not_applicable: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )

    __table_args__ = (
        # Leads with project_id, so it also serves the projects FK.
        PrimaryKeyConstraint("project_id", "check_type", name="pk_project_security_check_settings"),
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES),
            name="ck_project_security_check_settings_check_type",
        ),
        CheckConstraint(
            "NOT (not_applicable AND check_type IN "
            f"{sql_in_list(NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES)})",
            name="ck_project_security_check_settings_na_allowed",
        ),
        CheckConstraint("btrim(reason) <> ''", name="ck_project_security_check_settings_reason"),
        Index("ix_project_security_check_settings_updated_by", "updated_by_user_id"),
    )


# ---------------------------------------------------------------------------
# project_security_check_baseline_keys
# ---------------------------------------------------------------------------


class ProjectSecurityCheckBaselineKey(Base):
    """Designation of an API key as a gate's baseline upload key.

    Rows are revoked, never deleted by the application (runs point at them;
    the app role has no DELETE). Project or key deletion still cascades.
    """

    __tablename__ = "project_security_check_baseline_keys"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    api_key_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, ForeignKey("api_keys.id", ondelete="CASCADE"), nullable=False
    )
    declared_default_branch: Mapped[bool] = mapped_column(Boolean, nullable=False)
    declared_full_scope: Mapped[bool] = mapped_column(Boolean, nullable=False)
    declared_unfiltered: Mapped[bool] = mapped_column(Boolean, nullable=False)
    declaration_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    key_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    key_minted_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    designated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    designated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW, onupdate=NOW
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID_PK, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    revoke_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: Why a person revoked it (0101). Required by the API for ``manual``.
    revoke_note: Mapped[str | None] = mapped_column(String(500), nullable=True)

    __table_args__ = (
        CheckConstraint(
            _in("check_type", CHECK_TYPE_VALUES),
            name="ck_project_security_check_baseline_keys_check_type",
        ),
        CheckConstraint(
            _in("key_kind", BASELINE_KEY_KIND_VALUES),
            name="ck_project_security_check_baseline_keys_key_kind",
        ),
        CheckConstraint(
            _nullable_in("revoke_reason", BASELINE_KEY_REVOKE_REASON_VALUES),
            name="ck_project_security_check_baseline_keys_revoke_reason",
        ),
        CheckConstraint(
            "declared_default_branch AND declared_full_scope AND declared_unfiltered",
            name="ck_project_security_check_baseline_keys_declared",
        ),
        CheckConstraint(
            "(revoked_at IS NULL) = (revoke_reason IS NULL)",
            name="ck_project_security_check_baseline_keys_revoked_pair",
        ),
        CheckConstraint(
            "revoke_note IS NULL OR (revoked_at IS NOT NULL AND btrim(revoke_note) <> '')",
            name="ck_project_security_check_baseline_keys_revoke_note",
        ),
        Index(
            "uq_project_security_check_baseline_keys_active",
            "project_id",
            "check_type",
            "api_key_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
        # The partial index above skips revoked rows, so the projects FK and
        # the per-gate history need a full one.
        Index("ix_project_security_check_baseline_keys_project", "project_id", "check_type"),
        Index("ix_project_security_check_baseline_keys_api_key_id", "api_key_id"),
        Index("ix_project_security_check_baseline_keys_minted_by", "key_minted_by_user_id"),
        Index("ix_project_security_check_baseline_keys_designated_by", "designated_by_user_id"),
        Index("ix_project_security_check_baseline_keys_revoked_by", "revoked_by_user_id"),
    )


__all__ = [
    "RAW_INPUTS_MAX_BYTES",
    "SEVERITY_COUNT_COLUMNS",
    "TAGS_MAX_ITEMS",
    "ProjectSecurityCheckBaselineKey",
    "ProjectSecurityCheckSetting",
    "SecurityCheckResult",
    "SecurityCheckRule",
    "SecurityCheckRun",
    "SecurityCheckUploadRejection",
    "SecurityFinding",
]
