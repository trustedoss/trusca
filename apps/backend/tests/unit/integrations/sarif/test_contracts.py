# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Hardening rule 2: every vocabulary and length held twice is compared."""

from __future__ import annotations

import pytest
from sqlalchemy import String, Table

from integrations.sarif import catalog, fingerprint, normalizer, rules, targets
from integrations.sarif.adapters import ADAPTERS
from integrations.sarif.severity import (
    DEFAULT_SARIF_LEVEL,
    LEVEL_SEVERITY,
    SECURITY_SEVERITY_BANDS,
    SEVERITY_RANK,
)
from models.scan import VULN_SEVERITY_VALUES
from models.security_check import (
    SEVERITY_COUNT_COLUMNS,
    TAGS_MAX_ITEMS,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityFinding,
)
from models.security_check_vocab import (
    BASELINE_INELIGIBLE_NORMALIZER_REASONS,
    CHECK_TYPE_VALUES,
    FINGERPRINT_BASIS_VALUES,
    RESULT_KIND_VALUES,
    RULES_LISTING_VALUES,
    SARIF_LEVEL_VALUES,
)

from . import _fixtures as fx


def _table(model: type) -> Table:
    table = model.__table__  # type: ignore[attr-defined]
    assert isinstance(table, Table)
    return table


def _columns(model: type) -> set[str]:
    return {column.name for column in _table(model).columns}


def test_rules_listing_values() -> None:
    produced = {
        catalog.RULES_FULL,
        catalog.RULES_FIRED_ONLY,
        catalog.RULES_ABSENT,
        catalog.RULES_NOT_APPLICABLE,
    }
    assert produced == set(RULES_LISTING_VALUES)
    assert set(catalog.RULES_LISTING_CATALOG.values()) <= produced


def test_catalog_keys_use_known_gates_and_tools() -> None:
    families = set(targets.TOOL_FAMILY_ALIASES.values())
    for family, check_type in catalog.RULES_LISTING_CATALOG:
        assert family in families
        assert check_type in CHECK_TYPE_VALUES
    assert set(catalog.PACKAGE_CHECK_TYPES) <= set(CHECK_TYPE_VALUES)
    assert {family for family, _ in catalog.UNTRUSTED_TOOL_VERSIONS} <= families


def test_tool_family_table_matches_the_contract_and_the_adapters() -> None:
    assert targets.TOOL_FAMILY_ALIASES == {
        "gitleaks": "gitleaks",
        "semgrep": "semgrep",
        "semgrep oss": "semgrep",
        "checkov": "checkov",
        "trivy": "trivy",
        "grype": "grype",
        "zap": "zap",
        "owasp zap": "zap",
    }
    assert set(ADAPTERS) == set(targets.TOOL_FAMILY_ALIASES.values())


def test_reason_codes() -> None:
    assert {
        normalizer.REASON_PROCESSING_FAILED,
        normalizer.REASON_TOOL_EXECUTION_FAILED,
        normalizer.REASON_TRUNCATED,
        normalizer.REASON_RESULTS_MISSING,
    } == set(BASELINE_INELIGIBLE_NORMALIZER_REASONS)


def test_fingerprint_bases() -> None:
    # ``tool`` is reserved: the version 1 allow-list of tool keys is empty.
    assert {
        fingerprint.BASIS_LINE,
        fingerprint.BASIS_RESOURCE,
        fingerprint.BASIS_PACKAGE,
        "tool",
    } == set(FINGERPRINT_BASIS_VALUES)


def test_severity_tables() -> None:
    assert set(LEVEL_SEVERITY) == set(SARIF_LEVEL_VALUES)
    assert DEFAULT_SARIF_LEVEL in SARIF_LEVEL_VALUES
    assert "critical" not in LEVEL_SEVERITY.values()
    assert set(LEVEL_SEVERITY.values()) <= set(VULN_SEVERITY_VALUES)
    assert set(SEVERITY_RANK) == set(VULN_SEVERITY_VALUES)
    assert sorted(SEVERITY_RANK, key=SEVERITY_RANK.__getitem__)[0] == "critical"
    assert {name for _, name in SECURITY_SEVERITY_BANDS} <= set(VULN_SEVERITY_VALUES)
    assert {f"{name}_count" for name in SEVERITY_RANK} == set(SEVERITY_COUNT_COLUMNS)


def test_result_kinds() -> None:
    assert not normalizer.NON_FAILING_KINDS & set(RESULT_KIND_VALUES)


def test_result_columns_cover_the_table() -> None:
    row = fx.normalize(fx.TRIVY_FS).results[0]
    supplied_by_caller = {
        "id",
        "run_id",
        "project_id",
        "check_type",
        "finding_id",
        "rule_info_id",
        "message_rule_id",
        "created_at",
    }
    assert set(row.result_columns()) == _columns(SecurityCheckResult) - supplied_by_caller


def test_finding_columns_cover_the_table() -> None:
    row = fx.normalize(fx.TRIVY_FS).results[0]
    supplied_by_caller = {
        "id",
        "project_id",
        "check_type",
        "first_seen_at",
        "first_seen_run_id",
        "first_seen_baseline_at",
        "last_seen_baseline_at",
        "last_seen_baseline_run_id",
        "last_seen_at",
        "last_seen_run_id",
        "seen_run_count",
        "created_at",
        "updated_at",
    }
    assert set(row.finding_columns()) == _columns(SecurityFinding) - supplied_by_caller


def test_run_columns_are_the_ones_the_normalizer_owns() -> None:
    produced = set(fx.normalize(fx.TRIVY_FS).run.run_columns())
    columns = _columns(SecurityCheckRun)
    assert produced <= columns
    # Everything else on the run row comes from the API or the ingest task.
    assert columns - produced == {
        "id",
        "project_id",
        "check_type",
        "source",
        "scan_id",
        "trigger",
        "scan_target",
        "scan_target_raw",
        "ref",
        "commit_sha",
        "ci_run_url",
        "run_key",
        "run_key_principal",
        "reported_outcome",
        "executed_at",
        "received_at",
        "baseline_designation_id",
        "baseline_eligible",
        "baseline_ineligible_reasons",
        "processing_status",
        "processing_attempts",
        "processing_started_at",
        "ingest_task_id",
        "processing_error",
        "processing_failure_code",
        "document_sha256",
        "document_bytes",
        "document_path",
        "cleaned_document_sha256",
        "uploaded_by_user_id",
        "api_key_id",
        "created_at",
        "updated_at",
    }


@pytest.mark.parametrize(
    ("model", "column", "limit"),
    [
        (SecurityCheckResult, "rule_id", rules.RULE_ID_MAX),
        (SecurityFinding, "rule_id", rules.RULE_ID_MAX),
        (SecurityCheckResult, "location_uri", normalizer.LOCATION_URI_MAX),
        (SecurityFinding, "location_uri", normalizer.LOCATION_URI_MAX),
        (SecurityCheckResult, "resource_key", normalizer.RESOURCE_KEY_MAX),
        (SecurityFinding, "resource_key", normalizer.RESOURCE_KEY_MAX),
        (SecurityCheckResult, "package_purl", fingerprint.PACKAGE_VALUE_MAX),
        (SecurityCheckResult, "package_ref", fingerprint.PACKAGE_VALUE_MAX),
        (SecurityFinding, "package_purl", fingerprint.PACKAGE_VALUE_MAX),
        (SecurityFinding, "package_ref", fingerprint.PACKAGE_VALUE_MAX),
        (SecurityCheckResult, "vulnerability_ref", fingerprint.VULNERABILITY_REF_MAX),
        (SecurityFinding, "vulnerability_ref", fingerprint.VULNERABILITY_REF_MAX),
        (SecurityCheckResult, "message", normalizer.MESSAGE_MAX),
        (SecurityCheckRule, "help_uri", rules.HELP_URI_MAX),
        (SecurityCheckRule, "description", rules.SHORT_DESCRIPTION_MAX),
        (SecurityCheckRule, "description", normalizer.MESSAGE_MAX),
        (SecurityCheckResult, "rule_tool_family", targets.TOOL_FAMILY_MAX),
        (SecurityFinding, "tool_family", targets.TOOL_FAMILY_MAX),
        (SecurityCheckRun, "tool_family", targets.TOOL_FAMILY_MAX),
        (SecurityCheckRun, "tool_name", targets.TOOL_NAME_MAX),
        (SecurityCheckRun, "tool_version", catalog.TOOL_VERSION_MAX),
        (SecurityCheckRun, "scan_target", targets.SCAN_TARGET_MAX),
        (SecurityCheckRun, "scan_target_raw", targets.SCAN_TARGET_RAW_MAX),
    ],
)
def test_length_limits_match_the_columns(model: type, column: str, limit: int) -> None:
    column_type = _table(model).columns[column].type
    assert isinstance(column_type, String)
    assert column_type.length == limit


def test_tag_cap() -> None:
    assert rules.MAX_TAGS_KEPT == TAGS_MAX_ITEMS


def test_unknown_check_type_is_rejected() -> None:
    from integrations.sarif import SarifError, normalize_sarif

    with pytest.raises(SarifError) as caught:
        normalize_sarif(b"{}", check_type="secrets")
    assert caught.value.code == "invalid_argument"
