"""security_check stage 1 schema: six tables for SARIF gate results

Revision ID: 0095
Revises: 0094
Create Date: 2026-11-29

Phase: DevSecOps stage 1a, step P1-1
Kind: schema (six new empty tables; no data migration)
Forward-only: yes

What:
  - ``project_security_check_baseline_keys``: which API keys are a gate's
    baseline upload keys for a project. Revoked, never deleted.
  - ``project_security_check_settings``: per-project "gate not applicable"
    declaration, PK ``(project_id, check_type)``.
  - ``security_check_runs``: one execution of one gate (SARIF upload or
    TRUSCA scan), with baseline eligibility decided once.
  - ``security_findings``: finding layer, unique on
    ``(project_id, check_type, fingerprint)``, first/last observation.
  - ``security_check_results``: occurrence layer, one result in one run.
  - ``security_check_upload_rejections``: refused uploads counted per hour
    bucket, unique with NULLS NOT DISTINCT for the upsert.
  - CHECK vocabularies for every enum-like column, written out literally
    below. ``models.security_check_vocab`` holds the same tuples and two
    contract tests hold them together.
  - GRANTs to ``trustedoss_app``.

Why:
  - DevSecOps posture plan, "1단계 테이블", and upload contract spec
    version 1 (2026-11-28). Where they differ on vocabulary the spec wins.
  - D1-1: the name is ``security_check``; ``gate`` already means the
    build-blocking verdict (``gate_policies``).
  - D1-2: findings are stored as rows from stage 1.
  - D1-15: secret detection and SCA cannot be declared not applicable,
    enforced by ``ck_project_security_check_settings_na_allowed``.
  - ``security_check_results`` copies ``project_id`` and ``check_type`` from
    its run and its finding. Composite FKs to ``(id, project_id,
    check_type)`` on both parents make a mismatched copy impossible, so a
    tenant filter on the copy cannot return another project's row.
  - GRANTs. ALTER DEFAULT PRIVILEGES (0014) gives a new table SELECT and
    INSERT only, and only for tables created by the role that ran it, so all
    privileges are stated here. Every table gets UPDATE (normalizer
    progress, finding observation, fingerprint recalculation, rejection
    upsert, declaration change, revocation). DELETE goes to the four the
    retention task prunes; ``project_security_check_settings`` and
    ``project_security_check_baseline_keys`` get none, because a
    declaration is changed and a designation is revoked, not removed.
    FK cascades run as the table owner and are unaffected.

Notes:
  - No backfill: P1-4 creates ``trusca_scan`` runs for existing scans with
    its own idempotent one-off task.
  - Not added to ``core.audit._NON_AUDITED_TABLES`` here (the plan proposes
    results, findings and rejections, D1-5). Nothing writes these tables
    yet; the writing steps (P1-3a, P1-3b) add that with their review.
  - The FK index on a table's leading composite column is shared with the
    composite index or unique constraint that starts with it; each case is
    commented where the index is declared in ``models.security_check``.
"""

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0095"
down_revision: str | None = "0094"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOW = sa.text("now()")
GEN_UUID = sa.text("gen_random_uuid()")
FALSE = sa.text("false")
ZERO = sa.text("0")
ONE = sa.text("1")
EMPTY_JSONB_ARR = sa.text("'[]'::jsonb")

# Vocabularies as of this revision. Frozen here on purpose: changing a set
# later is a new revision that replaces the CHECK, never an edit to this file.
_CHECK_TYPES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
_NOT_APPLICABLE_FORBIDDEN = ("secret_detection", "sca")
_RUN_SOURCES = ("sarif_upload", "trusca_scan")
_TRIGGERS = ("pull_request", "push", "schedule", "manual", "other")
_REPORTED_OUTCOMES = ("passed", "failed", "unknown")
_RULES_LISTINGS = ("full", "fired_only", "absent", "not_applicable")
_PROCESSING_STATUSES = ("queued", "processing", "completed", "failed")
_INELIGIBLE_REASONS = (
    "jwt_upload",
    "not_designated_key",
    "designation_invalid",
    "pull_request_trigger",
    "trusca_scan",
    "processing_failed",
    "tool_execution_failed",
    "truncated",
    "results_missing",
)
_SARIF_LEVELS = ("error", "warning", "note", "none")
_FINGERPRINT_BASES = ("tool", "resource", "line", "package")
_RESULT_KINDS = ("fail", "review", "open")
_BASELINE_STATES = ("new", "unchanged", "updated")
_BASELINE_KEY_KINDS = ("service_account", "group_admin_issued")
_BASELINE_KEY_REVOKE_REASONS = ("manual", "replaced", "key_narrowed_read_only")
_SEVERITY_COUNT_COLUMNS = (
    "critical_count",
    "high_count",
    "medium_count",
    "low_count",
    "info_count",
    "unknown_count",
)

#: Which column each vocabulary constrains, by CHECK name. The contract tests
#: read this to compare the frozen sets against ``models.security_check_vocab``.
_VOCAB_CHECKS: dict[str, tuple[str, ...]] = {
    "ck_security_check_runs_check_type": _CHECK_TYPES,
    "ck_security_check_runs_source": _RUN_SOURCES,
    "ck_security_check_runs_trigger": _TRIGGERS,
    "ck_security_check_runs_reported_outcome": _REPORTED_OUTCOMES,
    "ck_security_check_runs_rules_listing": _RULES_LISTINGS,
    "ck_security_check_runs_processing_status": _PROCESSING_STATUSES,
    "ck_security_findings_check_type": _CHECK_TYPES,
    "ck_security_findings_fingerprint_basis": _FINGERPRINT_BASES,
    "ck_security_check_results_check_type": _CHECK_TYPES,
    "ck_security_check_results_sarif_level": _SARIF_LEVELS,
    "ck_security_check_results_fingerprint_basis": _FINGERPRINT_BASES,
    "ck_security_check_results_result_kind": _RESULT_KINDS,
    "ck_security_check_results_baseline_state": _BASELINE_STATES,
    "ck_project_security_check_settings_check_type": _CHECK_TYPES,
    "ck_project_security_check_baseline_keys_check_type": _CHECK_TYPES,
    "ck_project_security_check_baseline_keys_key_kind": _BASELINE_KEY_KINDS,
    "ck_project_security_check_baseline_keys_revoke_reason": _BASELINE_KEY_REVOKE_REASONS,
}

_SHA256 = "^[0-9a-f]{64}$"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def _nullable_in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IS NULL OR {_in(column, values)}"


def _sha256(column: str) -> str:
    return f"{column} IS NULL OR {column} ~ '{_SHA256}'"


def _raw_inputs_cap(column: str) -> str:
    return f"{column} IS NULL OR octet_length({column}::text) <= 4096"


def _json_array(column: str) -> str:
    return f"{column} IS NULL OR jsonb_typeof({column}) = 'array'"


def _uuid_pk() -> sa.Column[Any]:
    return sa.Column("id", sa.UUID(as_uuid=True), primary_key=True, server_default=GEN_UUID)


def _fk(name: str, target: str, ondelete: str, *, nullable: bool) -> sa.Column[Any]:
    return sa.Column(
        name,
        sa.UUID(as_uuid=True),
        sa.ForeignKey(target, ondelete=ondelete),
        nullable=nullable,
    )


def _ts(name: str, *, nullable: bool = False, default: bool = True) -> sa.Column[Any]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        nullable=nullable,
        server_default=NOW if default else None,
    )


def _severity() -> postgresql.ENUM:
    return postgresql.ENUM(name="vuln_severity", create_type=False)


def _create_baseline_keys() -> None:
    t = "project_security_check_baseline_keys"
    op.create_table(
        t,
        _uuid_pk(),
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        _fk("api_key_id", "api_keys.id", "CASCADE", nullable=False),
        sa.Column("declared_default_branch", sa.Boolean(), nullable=False),
        sa.Column("declared_full_scope", sa.Boolean(), nullable=False),
        sa.Column("declared_unfiltered", sa.Boolean(), nullable=False),
        sa.Column("declaration_note", sa.String(500), nullable=True),
        sa.Column("key_kind", sa.String(24), nullable=False),
        _fk("key_minted_by_user_id", "users.id", "SET NULL", nullable=True),
        _fk("designated_by_user_id", "users.id", "SET NULL", nullable=True),
        _ts("designated_at"),
        _ts("updated_at"),
        _ts("revoked_at", nullable=True, default=False),
        _fk("revoked_by_user_id", "users.id", "SET NULL", nullable=True),
        sa.Column("revoke_reason", sa.String(32), nullable=True),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(_in("key_kind", _BASELINE_KEY_KINDS), name=f"ck_{t}_key_kind"),
        sa.CheckConstraint(
            _nullable_in("revoke_reason", _BASELINE_KEY_REVOKE_REASONS),
            name=f"ck_{t}_revoke_reason",
        ),
        sa.CheckConstraint(
            "declared_default_branch AND declared_full_scope AND declared_unfiltered",
            name=f"ck_{t}_declared",
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL) = (revoke_reason IS NULL)", name=f"ck_{t}_revoked_pair"
        ),
    )
    op.create_index(
        f"uq_{t}_active",
        t,
        ["project_id", "check_type", "api_key_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(f"ix_{t}_project", t, ["project_id", "check_type"])
    op.create_index(f"ix_{t}_api_key_id", t, ["api_key_id"])
    op.create_index(f"ix_{t}_minted_by", t, ["key_minted_by_user_id"])
    op.create_index(f"ix_{t}_designated_by", t, ["designated_by_user_id"])
    op.create_index(f"ix_{t}_revoked_by", t, ["revoked_by_user_id"])


def _create_settings() -> None:
    t = "project_security_check_settings"
    op.create_table(
        t,
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("not_applicable", sa.Boolean(), nullable=False, server_default=FALSE),
        sa.Column("reason", sa.String(500), nullable=False),
        _fk("updated_by_user_id", "users.id", "SET NULL", nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        sa.PrimaryKeyConstraint("project_id", "check_type", name=f"pk_{t}"),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        # D1-15.
        sa.CheckConstraint(
            "NOT (not_applicable AND " + _in("check_type", _NOT_APPLICABLE_FORBIDDEN) + ")",
            name=f"ck_{t}_na_allowed",
        ),
        sa.CheckConstraint("btrim(reason) <> ''", name=f"ck_{t}_reason"),
    )
    op.create_index(f"ix_{t}_updated_by", t, ["updated_by_user_id"])


def _create_runs() -> None:
    t = "security_check_runs"
    counts = (
        *_SEVERITY_COUNT_COLUMNS,
        "result_count",
        "results_stored",
        "baseline_absent_count",
        "tool_suppressed_count",
        "non_failing_count",
    )
    reasons = "'[" + ",".join(f'"{r}"' for r in _INELIGIBLE_REASONS) + "]'::jsonb"
    op.create_table(
        t,
        _uuid_pk(),
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        _fk("scan_id", "scans.id", "SET NULL", nullable=True),
        sa.Column("tool_name", sa.String(128), nullable=True),
        sa.Column("tool_version", sa.String(64), nullable=True),
        sa.Column("tool_family", sa.String(128), nullable=True),
        sa.Column("trigger", sa.String(16), nullable=False, server_default=sa.text("'other'")),
        sa.Column("scan_target", sa.String(255), nullable=False, server_default=sa.text("''")),
        sa.Column("scan_target_raw", sa.String(4096), nullable=True),
        sa.Column("ref", sa.String(255), nullable=True),
        sa.Column("commit_sha", sa.String(64), nullable=True),
        sa.Column("ci_run_url", sa.String(2048), nullable=True),
        sa.Column("run_key", sa.String(255), nullable=True),
        sa.Column(
            "reported_outcome", sa.String(16), nullable=False, server_default=sa.text("'unknown'")
        ),
        _ts("executed_at", nullable=True, default=False),
        _ts("received_at"),
        _fk(
            "baseline_designation_id",
            "project_security_check_baseline_keys.id",
            "SET NULL",
            nullable=True,
        ),
        sa.Column("baseline_eligible", sa.Boolean(), nullable=True),
        sa.Column(
            "baseline_ineligible_reasons",
            postgresql.JSONB(),
            nullable=False,
            server_default=EMPTY_JSONB_ARR,
        ),
        sa.Column("evaluated_rule_ids", postgresql.JSONB(), nullable=True),
        sa.Column("rules_listing", sa.String(16), nullable=True),
        sa.Column("tool_exit_code", sa.Integer(), nullable=True),
        sa.Column("tool_execution_failed", sa.Boolean(), nullable=False, server_default=FALSE),
        sa.Column("tool_notification_count", sa.Integer(), nullable=False, server_default=ZERO),
        sa.Column("tool_notification_uris", postgresql.JSONB(), nullable=True),
        sa.Column(
            "fingerprint_line_fallback_count", sa.Integer(), nullable=False, server_default=ZERO
        ),
        sa.Column(
            "processing_status", sa.String(16), nullable=False, server_default=sa.text("'queued'")
        ),
        sa.Column("processing_attempts", sa.SmallInteger(), nullable=False, server_default=ZERO),
        _ts("processing_started_at", nullable=True, default=False),
        sa.Column("ingest_task_id", sa.String(64), nullable=True),
        sa.Column("processing_error", sa.Text(), nullable=True),
        *(sa.Column(c, sa.Integer(), nullable=False, server_default=ZERO) for c in counts),
        sa.Column("truncated", sa.Boolean(), nullable=False, server_default=FALSE),
        sa.Column("document_sha256", sa.String(64), nullable=True),
        sa.Column("document_bytes", sa.BigInteger(), nullable=True),
        sa.Column("document_path", sa.Text(), nullable=True),
        sa.Column("normalizer_version", sa.SmallInteger(), nullable=True),
        _fk("uploaded_by_user_id", "users.id", "SET NULL", nullable=True),
        _fk("api_key_id", "api_keys.id", "SET NULL", nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(_in("source", _RUN_SOURCES), name=f"ck_{t}_source"),
        sa.CheckConstraint(_in("trigger", _TRIGGERS), name=f"ck_{t}_trigger"),
        sa.CheckConstraint(
            _in("reported_outcome", _REPORTED_OUTCOMES), name=f"ck_{t}_reported_outcome"
        ),
        sa.CheckConstraint(
            _nullable_in("rules_listing", _RULES_LISTINGS), name=f"ck_{t}_rules_listing"
        ),
        sa.CheckConstraint(
            _in("processing_status", _PROCESSING_STATUSES), name=f"ck_{t}_processing_status"
        ),
        sa.CheckConstraint(
            "jsonb_typeof(baseline_ineligible_reasons) = 'array' AND "
            f"baseline_ineligible_reasons <@ {reasons}",
            name=f"ck_{t}_ineligible_reasons",
        ),
        # Spec 4.3/4.4: an eligible run completed and has no reason; an
        # ineligible run has at least one; both are decided once processing ends.
        sa.CheckConstraint(
            "baseline_eligible IS NOT TRUE OR (processing_status = 'completed' "
            "AND baseline_ineligible_reasons = '[]'::jsonb)",
            name=f"ck_{t}_eligible_is_clean",
        ),
        sa.CheckConstraint(
            "baseline_eligible IS NOT FALSE OR baseline_ineligible_reasons <> '[]'::jsonb",
            name=f"ck_{t}_ineligible_has_reason",
        ),
        sa.CheckConstraint(
            "processing_status NOT IN ('completed', 'failed') OR baseline_eligible IS NOT NULL",
            name=f"ck_{t}_eligible_decided",
        ),
        sa.CheckConstraint(
            "scan_id IS NULL OR source = 'trusca_scan'", name=f"ck_{t}_scan_only_for_trusca_scan"
        ),
        sa.CheckConstraint(
            "source <> 'sarif_upload' OR "
            "(document_sha256 IS NOT NULL AND document_bytes IS NOT NULL)",
            name=f"ck_{t}_upload_has_document",
        ),
        sa.CheckConstraint(
            "commit_sha IS NULL OR commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'",
            name=f"ck_{t}_commit_sha",
        ),
        sa.CheckConstraint(_sha256("document_sha256"), name=f"ck_{t}_document_sha256"),
        sa.CheckConstraint(
            "document_bytes IS NULL OR document_bytes >= 0", name=f"ck_{t}_document_bytes"
        ),
        sa.CheckConstraint(_json_array("evaluated_rule_ids"), name=f"ck_{t}_evaluated_rule_ids"),
        sa.CheckConstraint(
            _json_array("tool_notification_uris"), name=f"ck_{t}_tool_notification_uris"
        ),
        sa.CheckConstraint(
            " AND ".join(
                f"{c} >= 0"
                for c in (
                    *counts,
                    "tool_notification_count",
                    "fingerprint_line_fallback_count",
                    "processing_attempts",
                )
            ),
            name=f"ck_{t}_counts_non_negative",
        ),
        sa.CheckConstraint("results_stored <= result_count", name=f"ck_{t}_stored_within_total"),
        sa.UniqueConstraint("id", "project_id", "check_type", name=f"uq_{t}_id_project_check_type"),
    )
    unit = ["project_id", "check_type", "tool_family", "scan_target", sa.text("received_at DESC")]
    op.create_index(f"ix_{t}_unit", t, unit)
    op.create_index(f"ix_{t}_unit_baseline", t, unit, postgresql_where=sa.text("baseline_eligible"))
    op.create_index(f"ix_{t}_project_ref", t, ["project_id", "ref"])
    op.create_index(
        f"ix_{t}_pending",
        t,
        ["processing_status", "received_at"],
        postgresql_where=sa.text("processing_status IN ('queued', 'processing')"),
    )
    op.create_index(
        f"uq_{t}_run_key",
        t,
        ["project_id", "check_type", "run_key"],
        unique=True,
        postgresql_where=sa.text("run_key IS NOT NULL"),
    )
    op.create_index(f"ix_{t}_scan_id", t, ["scan_id"])
    op.create_index(f"ix_{t}_baseline_designation_id", t, ["baseline_designation_id"])
    op.create_index(f"ix_{t}_uploaded_by_user_id", t, ["uploaded_by_user_id"])
    op.create_index(f"ix_{t}_api_key_id", t, ["api_key_id"])


def _fingerprint_input_columns() -> list[sa.Column[Any]]:
    """Recalculation inputs shared by the finding and occurrence layers."""
    return [
        sa.Column("rule_id", sa.String(255), nullable=False),
        sa.Column("location_uri", sa.String(1024), nullable=True),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("resource_key", sa.String(512), nullable=True),
        sa.Column("snippet_sha256", sa.String(64), nullable=True),
        sa.Column("tool_fingerprints", postgresql.JSONB(), nullable=True),
        sa.Column("package_purl", sa.String(1024), nullable=True),
        sa.Column("package_ref", sa.String(1024), nullable=True),
        sa.Column("vulnerability_ref", sa.String(128), nullable=True),
        sa.Column("raw_inputs", postgresql.JSONB(), nullable=True),
        sa.Column("fingerprint_basis", sa.String(16), nullable=False),
        sa.Column("secret_category", sa.Boolean(), nullable=False, server_default=FALSE),
    ]


def _fingerprint_input_checks(t: str) -> list[sa.CheckConstraint]:
    return [
        sa.CheckConstraint(
            _in("fingerprint_basis", _FINGERPRINT_BASES), name=f"ck_{t}_fingerprint_basis"
        ),
        sa.CheckConstraint(_sha256("fingerprint"), name=f"ck_{t}_fingerprint"),
        sa.CheckConstraint(_sha256("snippet_sha256"), name=f"ck_{t}_snippet_sha256"),
        sa.CheckConstraint("fingerprint_version >= 1", name=f"ck_{t}_fingerprint_version"),
        sa.CheckConstraint(
            "num_nonnulls(package_purl, package_ref) <= 1", name=f"ck_{t}_one_package_form"
        ),
        sa.CheckConstraint(_raw_inputs_cap("raw_inputs"), name=f"ck_{t}_raw_inputs_size"),
        sa.CheckConstraint(
            "NOT secret_category OR snippet_sha256 IS NULL", name=f"ck_{t}_secret_has_no_snippet"
        ),
    ]


def _create_findings() -> None:
    t = "security_findings"
    op.create_table(
        t,
        _uuid_pk(),
        _fk("project_id", "projects.id", "CASCADE", nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("fingerprint_version", sa.SmallInteger(), nullable=False),
        sa.Column("tool_family", sa.String(128), nullable=True),
        *_fingerprint_input_columns(),
        sa.Column("severity", _severity(), nullable=False),
        _ts("first_seen_at", default=False),
        _fk("first_seen_run_id", "security_check_runs.id", "SET NULL", nullable=True),
        _ts("first_seen_baseline_at", nullable=True, default=False),
        _ts("last_seen_baseline_at", nullable=True, default=False),
        _fk("last_seen_baseline_run_id", "security_check_runs.id", "SET NULL", nullable=True),
        _ts("last_seen_at", default=False),
        _fk("last_seen_run_id", "security_check_runs.id", "SET NULL", nullable=True),
        sa.Column("seen_run_count", sa.Integer(), nullable=False, server_default=ONE),
        _ts("created_at"),
        _ts("updated_at"),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        *_fingerprint_input_checks(t),
        sa.CheckConstraint(
            "tool_family IS NOT NULL OR check_type IN ('sca', 'container')",
            name=f"ck_{t}_tool_family_required",
        ),
        sa.CheckConstraint(
            "(first_seen_baseline_at IS NULL) = (last_seen_baseline_at IS NULL)",
            name=f"ck_{t}_baseline_seen_pair",
        ),
        sa.CheckConstraint("seen_run_count >= 1", name=f"ck_{t}_seen_run_count"),
        sa.UniqueConstraint("project_id", "check_type", "fingerprint", name=f"uq_{t}_identity"),
        sa.UniqueConstraint("id", "project_id", "check_type", name=f"uq_{t}_id_project_check_type"),
    )
    op.create_index(f"ix_{t}_first_seen_run_id", t, ["first_seen_run_id"])
    op.create_index(f"ix_{t}_last_seen_baseline_run_id", t, ["last_seen_baseline_run_id"])
    op.create_index(f"ix_{t}_last_seen_run_id", t, ["last_seen_run_id"])


def _create_results() -> None:
    t = "security_check_results"
    inputs = _fingerprint_input_columns()
    # end_line sits beside start_line in the occurrence layer only.
    start = next(i for i, c in enumerate(inputs) if c.name == "start_line")
    inputs.insert(start + 1, sa.Column("end_line", sa.Integer(), nullable=True))
    op.create_table(
        t,
        _uuid_pk(),
        sa.Column("run_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("finding_id", sa.UUID(as_uuid=True), nullable=False),
        sa.Column("severity", _severity(), nullable=False),
        sa.Column("sarif_level", sa.String(8), nullable=False),
        sa.Column("security_severity", sa.Numeric(3, 1), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("fingerprint_version", sa.SmallInteger(), nullable=False),
        sa.Column("rule_tool_family", sa.String(128), nullable=False),
        *inputs,
        sa.Column("message", sa.String(2000), nullable=False),
        sa.Column("help_uri", sa.String(2048), nullable=True),
        sa.Column("tags", postgresql.JSONB(), nullable=False, server_default=EMPTY_JSONB_ARR),
        sa.Column("result_kind", sa.String(16), nullable=False, server_default=sa.text("'fail'")),
        sa.Column("baseline_state", sa.String(16), nullable=True),
        sa.Column("tool_suppressed", sa.Boolean(), nullable=False, server_default=FALSE),
        sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default=ONE),
        _ts("created_at"),
        sa.ForeignKeyConstraint(
            ["run_id", "project_id", "check_type"],
            [
                "security_check_runs.id",
                "security_check_runs.project_id",
                "security_check_runs.check_type",
            ],
            ondelete="CASCADE",
            name=f"fk_{t}_run",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id", "project_id", "check_type"],
            [
                "security_findings.id",
                "security_findings.project_id",
                "security_findings.check_type",
            ],
            ondelete="CASCADE",
            name=f"fk_{t}_finding",
        ),
        sa.CheckConstraint(_in("check_type", _CHECK_TYPES), name=f"ck_{t}_check_type"),
        sa.CheckConstraint(_in("sarif_level", _SARIF_LEVELS), name=f"ck_{t}_sarif_level"),
        sa.CheckConstraint(_in("result_kind", _RESULT_KINDS), name=f"ck_{t}_result_kind"),
        sa.CheckConstraint(
            _nullable_in("baseline_state", _BASELINE_STATES), name=f"ck_{t}_baseline_state"
        ),
        *_fingerprint_input_checks(t),
        sa.CheckConstraint(
            "security_severity IS NULL OR security_severity BETWEEN 0 AND 10",
            name=f"ck_{t}_security_severity",
        ),
        sa.CheckConstraint(
            "CASE WHEN jsonb_typeof(tags) = 'array' "
            "THEN jsonb_array_length(tags) <= 20 ELSE false END",
            name=f"ck_{t}_tags",
        ),
        sa.CheckConstraint("occurrence_count >= 1", name=f"ck_{t}_occurrence_count"),
        sa.UniqueConstraint("run_id", "fingerprint", name=f"uq_{t}_run_fingerprint"),
    )
    op.create_index(f"ix_{t}_project_fingerprint", t, ["project_id", "check_type", "fingerprint"])
    op.create_index(f"ix_{t}_finding_id", t, ["finding_id"])


def _create_rejections() -> None:
    t = "security_check_upload_rejections"
    op.create_table(
        t,
        _uuid_pk(),
        _fk("api_key_id", "api_keys.id", "CASCADE", nullable=True),
        _fk("user_id", "users.id", "CASCADE", nullable=True),
        _fk("project_id", "projects.id", "CASCADE", nullable=True),
        sa.Column("status_code", sa.SmallInteger(), nullable=False),
        sa.Column("problem_type", sa.String(255), nullable=False),
        _ts("bucket_start", default=False),
        sa.Column("rejected_count", sa.Integer(), nullable=False, server_default=ONE),
        _ts("last_rejected_at", default=False),
        sa.CheckConstraint("num_nonnulls(api_key_id, user_id) = 1", name=f"ck_{t}_one_principal"),
        sa.CheckConstraint("status_code BETWEEN 400 AND 499", name=f"ck_{t}_status_code"),
        sa.CheckConstraint(
            "status_code NOT IN (401, 404) OR project_id IS NULL",
            name=f"ck_{t}_hidden_project",
        ),
        sa.CheckConstraint(
            "date_trunc('hour', bucket_start AT TIME ZONE 'UTC') = "
            "bucket_start AT TIME ZONE 'UTC'",
            name=f"ck_{t}_bucket_hour",
        ),
        sa.CheckConstraint("rejected_count >= 1", name=f"ck_{t}_rejected_count"),
        sa.UniqueConstraint(
            "api_key_id",
            "user_id",
            "project_id",
            "status_code",
            "problem_type",
            "bucket_start",
            name=f"uq_{t}_bucket",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(f"ix_{t}_user_id", t, ["user_id"])
    op.create_index(f"ix_{t}_project_bucket", t, ["project_id", "bucket_start"])


def _grant() -> None:
    # Literal SQL, as in earlier migrations. SELECT and INSERT are also what
    # 0014's default privileges give a new table; they are granted again so
    # this revision does not depend on which role created the tables.
    # Settings and baseline keys get no DELETE: a declaration is changed and
    # a designation is revoked, never removed by the app (FK cascades still
    # remove them with the project).
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON security_check_runs TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON security_findings TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON security_check_results TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE, DELETE
                    ON security_check_upload_rejections TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE
                    ON project_security_check_settings TO trustedoss_app;
                GRANT SELECT, INSERT, UPDATE
                    ON project_security_check_baseline_keys TO trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    # Order follows the FKs: runs point at baseline keys, findings at runs,
    # results at both.
    _create_baseline_keys()
    _create_settings()
    _create_runs()
    _create_findings()
    _create_results()
    _create_rejections()
    _grant()


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
