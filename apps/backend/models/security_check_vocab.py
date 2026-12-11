# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Closed vocabularies for the ``security_check_*`` tables.

One module so the normalizer (P1-2), the upload parser (P1-3a) and the
schema all read the same tuples. Each tuple here also exists as a ``CHECK``
constraint written out literally in a migration (0095 unless a later one
replaced it), because a migration is
frozen at the moment it ships and must not change meaning when this module
does. The two copies are held together by
``tests/unit/test_security_check_vocab_contract.py`` (migration literals vs
these tuples) and ``tests/integration/test_security_check_schema.py`` (the
live ``pg_constraint`` definitions vs these tuples).

Adding a value is therefore two edits and a migration: the tuple here, and a
new revision that replaces the CHECK. Editing 0095 instead would leave every
database that already ran it on the old set.

The upload contract (spec version 1, 2026-11-28) is the source of truth for
the values that cross the API boundary: ``check_type`` and ``trigger`` and
``reported_outcome`` (section 2.2), the ineligibility reason codes (4.4),
``rules_listing`` (6.9) and ``fingerprint_basis`` (6.1). The rest come from
the plan's stage 1 table definitions.

Nothing here imports SQLAlchemy, so the tuples can be copied or re-exported
by a pure module later without dragging the ORM along.
"""

from __future__ import annotations

#: The six gates. Code calls them ``security_check``; ``gate`` already means
#: the build-blocking verdict (``gate_policies``), decision D1-1.
CHECK_TYPE_VALUES: tuple[str, ...] = (
    "secret_detection",
    "sast",
    "sca",
    "container",
    "iac",
    "dast",
)

#: Gates a project may not declare "not applicable" (decision D1-15). They are
#: the maturity level 2 requirement; allowing the declaration would let a
#: project reach level 3 without running either.
NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES: tuple[str, ...] = ("secret_detection", "sca")

#: Where a run row came from: a SARIF upload, or the portal's own scan (P1-4).
RUN_SOURCE_VALUES: tuple[str, ...] = ("sarif_upload", "self_scan")

#: CI-reported trigger (spec 2.2). Merge request and change request builds
#: are reported as ``pull_request``.
TRIGGER_VALUES: tuple[str, ...] = ("pull_request", "push", "schedule", "manual", "other")
DEFAULT_TRIGGER = "other"

#: CI-reported job result (spec 2.2). Display only.
REPORTED_OUTCOME_VALUES: tuple[str, ...] = ("passed", "failed", "unknown")
DEFAULT_REPORTED_OUTCOME = "unknown"

#: What the run's rule list means (spec 6.9).
RULES_LISTING_VALUES: tuple[str, ...] = ("full", "fired_only", "absent", "not_applicable")

#: Normalizer progress for one run.
PROCESSING_STATUS_VALUES: tuple[str, ...] = ("queued", "processing", "completed", "failed")
DEFAULT_PROCESSING_STATUS = "queued"

#: Reason codes decided by the API before the document is read (spec 4.4).
#: ``self_scan`` is set by the self-scan link, which runs on the API side of
#: the split in the spec's table.
BASELINE_INELIGIBLE_API_REASONS: tuple[str, ...] = (
    "jwt_upload",
    "not_designated_key",
    "designation_invalid",
    "pull_request_trigger",
    "self_scan",
)

#: Reason codes decided by the normalizer once the document is processed.
BASELINE_INELIGIBLE_NORMALIZER_REASONS: tuple[str, ...] = (
    "processing_failed",
    "tool_execution_failed",
    "truncated",
    "results_missing",
)

#: Every code a run's ``baseline_ineligible_reasons`` array may hold.
BASELINE_INELIGIBLE_REASON_VALUES: tuple[str, ...] = (
    BASELINE_INELIGIBLE_API_REASONS + BASELINE_INELIGIBLE_NORMALIZER_REASONS
)

#: Why a run ended ``failed`` (``processing_failure_code``, migration 0097),
#: when the cause is on the server. Resending the same ``run_key`` with the same
#: document queues such a run again (upload contract 3.3). Machine-readable so
#: nothing has to be inferred from ``processing_error``, which is for people.
PROCESSING_FAILURE_SERVER_CODES: tuple[str, ...] = (
    #: The unprocessed original is gone (for example after a restore: the
    #: backup leaves that directory out).
    "original_missing",
    #: The stored bytes no longer match the recorded size and SHA-256.
    "original_corrupt",
    #: Reading the original or writing the cleaned copy failed on every try.
    "storage_error",
    #: The database failed on every try.
    "database_error",
    #: Workers were lost (killed, out of memory, hard time limit) until the
    #: attempt limit was reached.
    "attempts_exhausted",
    #: Any other error of the server's own code on the last try.
    "internal_error",
)

#: Causes in the document itself: sending the same bytes again would fail the
#: same way, so a resend is answered with the failed run (200).
PROCESSING_FAILURE_DOCUMENT_CODES: tuple[str, ...] = (
    #: The normalizer refused the document.
    "document_invalid",
    #: The task's soft time limit passed while processing it.
    "processing_time_limit",
)

PROCESSING_FAILURE_CODE_VALUES: tuple[str, ...] = (
    PROCESSING_FAILURE_SERVER_CODES + PROCESSING_FAILURE_DOCUMENT_CODES
)

#: SARIF ``result.level``.
SARIF_LEVEL_VALUES: tuple[str, ...] = ("error", "warning", "note", "none")

#: What a fingerprint was built from (spec 6.1, 6.2). ``tool`` is reserved:
#: the version 1 allow-list of tool fingerprint keys is empty.
FINGERPRINT_BASIS_VALUES: tuple[str, ...] = ("tool", "resource", "line", "package")

#: SARIF ``result.kind`` values that are stored. ``pass``, ``notApplicable``
#: and ``informational`` are only counted (``non_failing_count``).
RESULT_KIND_VALUES: tuple[str, ...] = ("fail", "review", "open")
DEFAULT_RESULT_KIND = "fail"

#: SARIF ``result.baselineState`` values that are stored. ``absent`` results
#: create no row and are only counted (``baseline_absent_count``).
BASELINE_STATE_VALUES: tuple[str, ...] = ("new", "unchanged", "updated")

#: Kind of key at designation time (plan revision 3.2). A key issued by a
#: human below group_admin cannot be designated, so it has no value here.
BASELINE_KEY_KIND_VALUES: tuple[str, ...] = ("service_account", "group_admin_issued")

#: Why a baseline key designation was revoked. ``key_narrowed_read_only`` is
#: named by the spec (4.2). The plan and spec leave the other two cases
#: unnamed; ``replaced`` is the rotation path (``replaces`` in spec 4.2) and
#: ``manual`` is a group_admin revoking it directly.
BASELINE_KEY_REVOKE_REASON_VALUES: tuple[str, ...] = (
    "manual",
    "replaced",
    "key_narrowed_read_only",
)


def sql_in_list(values: tuple[str, ...]) -> str:
    """Render ``values`` as a SQL ``('a', 'b')`` list for a CHECK clause.

    Values are fixed identifiers from this module, never user input; the
    assertion keeps it that way if someone adds a value with a quote in it.
    """
    for value in values:
        assert "'" not in value, value
    return "(" + ", ".join(f"'{value}'" for value in values) + ")"


def sql_jsonb_array(values: tuple[str, ...]) -> str:
    """Render ``values`` as a ``'["a","b"]'::jsonb`` literal for ``<@`` checks."""
    for value in values:
        assert "'" not in value and '"' not in value, value
    return "'[" + ",".join(f'"{value}"' for value in values) + "]'::jsonb"


__all__ = [
    "BASELINE_INELIGIBLE_API_REASONS",
    "BASELINE_INELIGIBLE_NORMALIZER_REASONS",
    "BASELINE_INELIGIBLE_REASON_VALUES",
    "BASELINE_KEY_KIND_VALUES",
    "BASELINE_KEY_REVOKE_REASON_VALUES",
    "BASELINE_STATE_VALUES",
    "CHECK_TYPE_VALUES",
    "DEFAULT_PROCESSING_STATUS",
    "DEFAULT_REPORTED_OUTCOME",
    "DEFAULT_RESULT_KIND",
    "DEFAULT_TRIGGER",
    "FINGERPRINT_BASIS_VALUES",
    "NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES",
    "PROCESSING_FAILURE_CODE_VALUES",
    "PROCESSING_FAILURE_DOCUMENT_CODES",
    "PROCESSING_FAILURE_SERVER_CODES",
    "PROCESSING_STATUS_VALUES",
    "REPORTED_OUTCOME_VALUES",
    "RESULT_KIND_VALUES",
    "RULES_LISTING_VALUES",
    "RUN_SOURCE_VALUES",
    "SARIF_LEVEL_VALUES",
    "TRIGGER_VALUES",
    "sql_in_list",
    "sql_jsonb_array",
]
