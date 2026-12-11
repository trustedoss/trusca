# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0095's frozen CHECK vocabularies vs ``models.security_check_vocab``.

Hardening rule 2: a vocabulary in two places needs a test that imports both.
Here the two places are the literal tuples migration 0095 writes into its
CHECK constraints and the tuples the normalizer and upload parser import.
Neither side can be derived from the other: the migration must stay frozen,
and the module must be importable without Alembic.

The live-database half (``pg_constraint`` vs the module) is
``tests/integration/test_security_check_schema.py``. This half needs no
database, so a drift shows up in the unit job too.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from models import security_check_vocab as vocab
from models.scan import VULN_SEVERITY_VALUES
from models.security_check import SEVERITY_COUNT_COLUMNS

_MIGRATION_PATH = (
    Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0095_security_check_schema.py"
)

_FAILURE_CODE_MIGRATION = _MIGRATION_PATH.with_name(
    "0097_security_check_processing_failure_code.py"
)

#: Each vocabulary CHECK in 0095, by constraint name, and the module tuple it
#: must equal. A CHECK added to 0095 without a row here fails
#: ``test_every_vocab_check_is_paired``.
EXPECTED: dict[str, tuple[str, ...]] = {
    "ck_security_check_runs_check_type": vocab.CHECK_TYPE_VALUES,
    "ck_security_check_runs_source": vocab.RUN_SOURCE_VALUES,
    "ck_security_check_runs_trigger": vocab.TRIGGER_VALUES,
    "ck_security_check_runs_reported_outcome": vocab.REPORTED_OUTCOME_VALUES,
    "ck_security_check_runs_rules_listing": vocab.RULES_LISTING_VALUES,
    "ck_security_check_runs_processing_status": vocab.PROCESSING_STATUS_VALUES,
    "ck_security_findings_check_type": vocab.CHECK_TYPE_VALUES,
    "ck_security_findings_fingerprint_basis": vocab.FINGERPRINT_BASIS_VALUES,
    "ck_security_check_results_check_type": vocab.CHECK_TYPE_VALUES,
    "ck_security_check_results_sarif_level": vocab.SARIF_LEVEL_VALUES,
    "ck_security_check_results_fingerprint_basis": vocab.FINGERPRINT_BASIS_VALUES,
    "ck_security_check_results_result_kind": vocab.RESULT_KIND_VALUES,
    "ck_security_check_results_baseline_state": vocab.BASELINE_STATE_VALUES,
    "ck_project_security_check_settings_check_type": vocab.CHECK_TYPE_VALUES,
    "ck_project_security_check_baseline_keys_check_type": vocab.CHECK_TYPE_VALUES,
    "ck_project_security_check_baseline_keys_key_kind": vocab.BASELINE_KEY_KIND_VALUES,
    "ck_project_security_check_baseline_keys_revoke_reason": (
        vocab.BASELINE_KEY_REVOKE_REASON_VALUES
    ),
}


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    return _load("security_check_schema_0095", _MIGRATION_PATH)


#: CHECKs of 0095 that a later revision replaced.
_SELF_SCAN_MIGRATION = _MIGRATION_PATH.with_name("0100_security_check_self_scan_source.py")


def _later() -> ModuleType:
    return _load("security_check_self_scan_0100", _SELF_SCAN_MIGRATION)


def test_every_vocab_check_is_paired(migration: ModuleType) -> None:
    assert set(migration._VOCAB_CHECKS) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_migration_vocab_equals_module_vocab(migration: ModuleType, name: str) -> None:
    frozen = migration._VOCAB_CHECKS[name]
    if name == "ck_security_check_runs_source":
        frozen = _later()._RUN_SOURCES
    assert len(frozen) == len(set(frozen)), f"{name} lists a value twice"
    assert set(frozen) == set(EXPECTED[name]), (
        f"{name}: migration 0095 has {sorted(frozen)}, "
        f"models.security_check_vocab has {sorted(EXPECTED[name])}. A change to a "
        "vocabulary needs a new revision that replaces the CHECK; 0095 stays as shipped."
    )


def test_ineligible_reasons_match() -> None:
    assert set(_later()._INELIGIBLE_REASONS) == set(vocab.BASELINE_INELIGIBLE_REASON_VALUES)


def test_ineligible_reasons_split_into_api_and_normalizer_stages() -> None:
    """Spec 4.4 assigns each code to exactly one stage."""
    api = set(vocab.BASELINE_INELIGIBLE_API_REASONS)
    normalizer = set(vocab.BASELINE_INELIGIBLE_NORMALIZER_REASONS)
    assert not api & normalizer
    assert api | normalizer == set(vocab.BASELINE_INELIGIBLE_REASON_VALUES)


def test_not_applicable_forbidden_set_matches(migration: ModuleType) -> None:
    assert set(migration._NOT_APPLICABLE_FORBIDDEN) == set(
        vocab.NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES
    )
    # D1-15 as decided: secret detection and SCA, nothing else.
    assert set(vocab.NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES) == {"secret_detection", "sca"}
    assert set(vocab.NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES) <= set(vocab.CHECK_TYPE_VALUES)


def test_severity_count_columns_follow_the_severity_enum(migration: ModuleType) -> None:
    """One count column per ``vuln_severity`` value, in all three places."""
    expected = {f"{severity}_count" for severity in VULN_SEVERITY_VALUES}
    assert set(SEVERITY_COUNT_COLUMNS) == expected
    assert set(migration._SEVERITY_COUNT_COLUMNS) == expected


def test_failure_codes_of_migration_0097_match() -> None:
    frozen = _load("security_check_failure_code_0097", _FAILURE_CODE_MIGRATION)._FAILURE_CODES
    assert len(frozen) == len(set(frozen))
    assert set(frozen) == set(vocab.PROCESSING_FAILURE_CODE_VALUES)


def test_check_types_of_migration_0099_match() -> None:
    path = _MIGRATION_PATH.with_name("0099_security_check_rule_table.py")
    migration = _load("security_check_rules_0099", path)
    assert migration._CHECK_TYPES == vocab.CHECK_TYPE_VALUES


def test_failure_codes_are_either_the_servers_or_the_documents() -> None:
    """Every code decides what a resend does, so none may be in both or neither."""
    server = set(vocab.PROCESSING_FAILURE_SERVER_CODES)
    document = set(vocab.PROCESSING_FAILURE_DOCUMENT_CODES)
    assert not server & document
    assert server | document == set(vocab.PROCESSING_FAILURE_CODE_VALUES)
    assert document == {"document_invalid", "processing_time_limit"}


def test_every_server_failure_the_task_writes_has_a_message() -> None:
    """``document_invalid`` is the one code whose message is the normalizer's."""
    from services.security_check_ingest_service import FAILURE_MESSAGES

    assert set(FAILURE_MESSAGES) == set(vocab.PROCESSING_FAILURE_CODE_VALUES) - {
        "document_invalid"
    }


@pytest.mark.parametrize(
    "default, values",
    [
        (vocab.DEFAULT_TRIGGER, vocab.TRIGGER_VALUES),
        (vocab.DEFAULT_REPORTED_OUTCOME, vocab.REPORTED_OUTCOME_VALUES),
        (vocab.DEFAULT_PROCESSING_STATUS, vocab.PROCESSING_STATUS_VALUES),
        (vocab.DEFAULT_RESULT_KIND, vocab.RESULT_KIND_VALUES),
    ],
)
def test_defaults_are_members(default: str, values: tuple[str, ...]) -> None:
    assert default in values


def test_sql_renderers_refuse_quotes() -> None:
    assert vocab.sql_in_list(("a", "b")) == "('a', 'b')"
    assert vocab.sql_jsonb_array(("a", "b")) == '\'["a","b"]\'::jsonb'
    with pytest.raises(AssertionError):
        vocab.sql_in_list(("a'",))
    with pytest.raises(AssertionError):
        vocab.sql_jsonb_array(('a"',))
