# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Migrations 0095 and 0096 (security_check schema) against a real database.

What this pins:

* The live CHECK definitions carry exactly the values in
  ``models.security_check_vocab`` (hardening rule 2). Read from
  ``pg_get_constraintdef``, not from the migration source, so it tests what
  the database enforces.
* Every in-vocabulary value is accepted and an unknown one is rejected by the
  named constraint (rule 7: the test asserts which constraint fired, so a
  row that fails for some other reason does not count as a pass).
* D1-15: secret detection and SCA cannot be declared not applicable.
* FK behaviour: CASCADE and SET NULL as the plan specifies, and the
  composite FKs that stop an occurrence from carrying another project's id.
* Model and migration agree on columns and CHECK names. ``alembic check``
  does not compare CHECK constraints and is not run in CI.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from models import (
    APIKey,
    Base,
    Organization,
    Project,
    ProjectSecurityCheckBaselineKey,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityCheckUploadRejection,
    SecurityFinding,
    Team,
    User,
)
from models import security_check_vocab as vocab
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

TABLES = (
    "security_check_runs",
    "security_check_results",
    "security_check_rules",
    "security_findings",
    "security_check_upload_rejections",
    "project_security_check_settings",
    "project_security_check_baseline_keys",
)

HEX64 = "a" * 64


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# ---------------------------------------------------------------------------
# Fixtures and row builders
# ---------------------------------------------------------------------------


class World:
    """Committed parent rows plus builders for the six tables."""

    def __init__(self, session: Session) -> None:
        self.s = session
        suffix = uuid.uuid4().hex[:10]
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        session.add(org)
        session.flush()
        team = Team(organization_id=org.id, name=f"Team {suffix}", slug=f"team-{suffix}")
        session.add(team)
        session.flush()
        self.user = self.make_user()
        self.project = Project(
            team_id=team.id, name=f"Project {suffix}", slug=f"project-{suffix}", visibility="team"
        )
        session.add(self.project)
        session.flush()
        self.other_project = Project(
            team_id=team.id, name=f"Other {suffix}", slug=f"other-{suffix}", visibility="team"
        )
        session.add(self.other_project)
        session.flush()
        self.api_key = self.make_api_key()
        self.scan = Scan(
            project_id=self.project.id,
            kind="source",
            status="succeeded",
            progress_percent=100,
            scan_metadata={},
        )
        session.add(self.scan)
        session.commit()

    def make_user(self) -> User:
        suffix = uuid.uuid4().hex[:10]
        user = User(
            email=f"sc-{suffix}@example.com",
            hashed_password="x",  # noqa: S106 - never used to log in
            full_name=f"User {suffix}",
            is_active=True,
            is_superuser=False,
        )
        self.s.add(user)
        self.s.flush()
        return user

    def make_api_key(self) -> APIKey:
        key = APIKey(
            key_prefix=f"tos_{uuid.uuid4().hex[:12]}",
            key_hash="x",
            name="ci",
            scope="project",
            permission_breadth="read_write",
            project_id=self.project.id,
            created_by_user_id=self.user.id,
        )
        self.s.add(key)
        self.s.flush()
        return key

    def _insert(self, model: type[Base], row: dict[str, Any]) -> Any:
        table = model.__table__  # type: ignore[attr-defined]
        pk = list(table.primary_key)
        result = self.s.execute(sa.insert(table).values(**row).returning(*pk))
        return result.one()[0] if len(pk) == 1 else tuple(result.one())

    def run(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "source": "sarif_upload",
            "document_sha256": HEX64,
            "document_bytes": 10,
        }
        row.update(over)
        if row.get("run_key") is not None:
            row.setdefault("run_key_principal", self.api_key.id)
        return self._insert(SecurityCheckRun, row)  # type: ignore[no-any-return]

    def finding(self, **over: Any) -> uuid.UUID:
        now = datetime.now(tz=UTC)
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "fingerprint": uuid.uuid4().hex * 2,
            "fingerprint_version": 1,
            "tool_family": "semgrep",
            "rule_id": "rule.a",
            "fingerprint_basis": "line",
            "severity": "high",
            "first_seen_at": now,
            "last_seen_at": now,
        }
        row.update(over)
        return self._insert(SecurityFinding, row)  # type: ignore[no-any-return]

    def result(
        self, *, run_id: uuid.UUID | None = None, finding_id: uuid.UUID | None = None, **over: Any
    ) -> uuid.UUID:
        check_type = over.get("check_type", "sast")
        project_id = over.get("project_id", self.project.id)
        row: dict[str, Any] = {
            "run_id": run_id or self.run(check_type=check_type, project_id=project_id),
            "finding_id": finding_id or self.finding(check_type=check_type, project_id=project_id),
            "project_id": project_id,
            "check_type": check_type,
            "rule_id": "rule.a",
            "severity": "high",
            "sarif_level": "error",
            "fingerprint": uuid.uuid4().hex * 2,
            "fingerprint_version": 1,
            "fingerprint_basis": "line",
            "rule_tool_family": "semgrep",
            "message": "m",
        }
        row.update(over)
        return self._insert(SecurityCheckResult, row)  # type: ignore[no-any-return]

    def rule(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "content_sha256": uuid.uuid4().hex * 2,
            "description": "d",
        }
        row.update(over)
        return self._insert(SecurityCheckRule, row)  # type: ignore[no-any-return]

    def rejection(self, **over: Any) -> uuid.UUID:
        bucket = datetime.now(tz=UTC).replace(minute=0, second=0, microsecond=0)
        row: dict[str, Any] = {
            "api_key_id": self.api_key.id,
            "status_code": 422,
            "problem_type": "https://trustedoss.dev/problems/security-check-invalid-field",
            "bucket_start": bucket,
            "last_rejected_at": bucket + timedelta(minutes=5),
        }
        row.update(over)
        return self._insert(SecurityCheckUploadRejection, row)  # type: ignore[no-any-return]

    def setting(self, **over: Any) -> Any:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "dast",
            "not_applicable": True,
            "reason": "No deployed web surface",
            "updated_by_user_id": self.user.id,
        }
        row.update(over)
        return self._insert(ProjectSecurityCheckSetting, row)

    def baseline_key(self, **over: Any) -> uuid.UUID:
        row: dict[str, Any] = {
            "project_id": self.project.id,
            "check_type": "sast",
            "api_key_id": self.api_key.id,
            "declared_default_branch": True,
            "declared_full_scope": True,
            "declared_unfiltered": True,
            "key_kind": "service_account",
            "designated_by_user_id": self.user.id,
        }
        row.update(over)
        return self._insert(ProjectSecurityCheckBaselineKey, row)  # type: ignore[no-any-return]


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    yield w
    sync_session.rollback()
    # Deleting the projects cascades to every security_check row they own.
    sync_session.execute(
        sa.delete(Project).where(Project.id.in_([w.project.id, w.other_project.id]))
    )
    sync_session.commit()


def _violates(world: World, constraint: str, action: Callable[[], object]) -> None:
    """Run ``action`` and require that exactly ``constraint`` rejected it."""
    with pytest.raises(IntegrityError) as excinfo:
        action()
        world.s.flush()
    world.s.rollback()
    fired = getattr(getattr(excinfo.value.orig, "diag", None), "constraint_name", None)
    assert fired == constraint, f"expected {constraint}, got {fired}: {excinfo.value.orig}"


def _accepts(world: World, action: Callable[[], object]) -> None:
    action()
    world.s.flush()
    world.s.rollback()


# ---------------------------------------------------------------------------
# Live CHECK definitions vs the vocabulary module
# ---------------------------------------------------------------------------

#: constraint name -> (vocabulary, row builder for a given value)
VOCAB_CASES: dict[str, tuple[tuple[str, ...], Callable[[World, str | None], object]]] = {
    "ck_security_check_runs_check_type": (
        vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.run(check_type=v),
    ),
    "ck_security_check_runs_source": (
        vocab.RUN_SOURCE_VALUES,
        lambda w, v: w.run(source=v),
    ),
    "ck_security_check_runs_trigger": (
        vocab.TRIGGER_VALUES,
        lambda w, v: w.run(trigger=v),
    ),
    "ck_security_check_runs_reported_outcome": (
        vocab.REPORTED_OUTCOME_VALUES,
        lambda w, v: w.run(reported_outcome=v),
    ),
    "ck_security_check_runs_rules_listing": (
        vocab.RULES_LISTING_VALUES,
        lambda w, v: w.run(rules_listing=v),
    ),
    # A finished run must have decided eligibility, so every status gets an
    # ineligible run with a reason; that combination is valid for all four.
    "ck_security_check_runs_processing_status": (
        vocab.PROCESSING_STATUS_VALUES,
        lambda w, v: w.run(
            processing_status=v,
            # A failed run, and only a failed run, names its cause.
            processing_failure_code="document_invalid" if v == "failed" else None,
            baseline_eligible=False,
            baseline_ineligible_reasons=["truncated"],
        ),
    ),
    "ck_security_findings_check_type": (
        vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.finding(check_type=v),
    ),
    "ck_security_findings_fingerprint_basis": (
        vocab.FINGERPRINT_BASIS_VALUES,
        lambda w, v: w.finding(fingerprint_basis=v),
    ),
    # The composite FKs need a run and a finding of the same check_type, so
    # an unknown value is tested on a row whose parents are valid.
    "ck_security_check_results_check_type": (
        vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.result(check_type=v)
        if v in vocab.CHECK_TYPE_VALUES
        else w.result(run_id=w.run(), finding_id=w.finding(), check_type=v),
    ),
    "ck_security_check_results_sarif_level": (
        vocab.SARIF_LEVEL_VALUES,
        lambda w, v: w.result(sarif_level=v),
    ),
    "ck_security_check_results_fingerprint_basis": (
        vocab.FINGERPRINT_BASIS_VALUES,
        lambda w, v: w.result(fingerprint_basis=v),
    ),
    "ck_security_check_results_result_kind": (
        vocab.RESULT_KIND_VALUES,
        lambda w, v: w.result(result_kind=v),
    ),
    "ck_security_check_results_baseline_state": (
        vocab.BASELINE_STATE_VALUES,
        lambda w, v: w.result(baseline_state=v),
    ),
    # not_applicable=False so D1-15 does not interfere with the vocabulary.
    "ck_project_security_check_settings_check_type": (
        vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.setting(check_type=v, not_applicable=False),
    ),
    "ck_project_security_check_baseline_keys_check_type": (
        vocab.CHECK_TYPE_VALUES,
        lambda w, v: w.baseline_key(check_type=v),
    ),
    # A fresh key per row, so the one-active-designation index stays quiet.
    "ck_project_security_check_baseline_keys_key_kind": (
        vocab.BASELINE_KEY_KIND_VALUES,
        lambda w, v: w.baseline_key(key_kind=v, api_key_id=w.make_api_key().id),
    ),
    "ck_security_check_runs_processing_failure_code": (
        vocab.PROCESSING_FAILURE_CODE_VALUES,
        lambda w, v: w.run(
            processing_status="queued" if v is None else "failed",
            processing_failure_code=v,
            baseline_eligible=None if v is None else False,
            baseline_ineligible_reasons=[] if v is None else ["processing_failed"],
        ),
    ),
    # revoked_at and revoke_reason are set or cleared together.
    "ck_project_security_check_baseline_keys_revoke_reason": (
        vocab.BASELINE_KEY_REVOKE_REASON_VALUES,
        lambda w, v: w.baseline_key(
            revoke_reason=v, revoked_at=None if v is None else datetime.now(tz=UTC)
        ),
    ),
}

#: Constraints that admit NULL besides the listed values.
NULLABLE_VOCAB = {
    "ck_security_check_runs_processing_failure_code",
    "ck_security_check_runs_rules_listing",
    "ck_security_check_results_baseline_state",
    "ck_project_security_check_baseline_keys_revoke_reason",
}


def _constraint_defs(session: Session) -> dict[str, str]:
    rows = session.execute(
        sa.text(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE contype = 'c' AND conrelid::regclass::text = ANY(:tables)"
        ),
        {"tables": list(TABLES)},
    ).all()
    return {name: definition for name, definition in rows}


def _literals(definition: str) -> set[str]:
    return set(re.findall(r"'([^']*)'::(?:character varying|text)", definition))


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_live_check_lists_exactly_the_vocabulary(sync_session: Session, name: str) -> None:
    definition = _constraint_defs(sync_session)[name]
    assert _literals(definition) == set(VOCAB_CASES[name][0]), definition


def test_live_ineligible_reasons_list_exactly_the_vocabulary(sync_session: Session) -> None:
    definition = _constraint_defs(sync_session)["ck_security_check_runs_ineligible_reasons"]
    match = re.search(r"'(\[[^']*\])'::jsonb", definition)
    assert match is not None, definition
    assert set(json.loads(match.group(1))) == set(vocab.BASELINE_INELIGIBLE_REASON_VALUES)


def test_live_not_applicable_rule_names_exactly_the_forbidden_gates(
    sync_session: Session,
) -> None:
    definition = _constraint_defs(sync_session)["ck_project_security_check_settings_na_allowed"]
    assert _literals(definition) == set(vocab.NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES), definition


def test_check_constraint_names_match_the_models(sync_session: Session) -> None:
    """``alembic check`` ignores CHECKs, so model/migration drift shows here."""
    declared = {
        c.name
        for table in TABLES
        for c in Base.metadata.tables[table].constraints
        if isinstance(c, sa.CheckConstraint)
    }
    assert set(_constraint_defs(sync_session)) == declared


@pytest.mark.parametrize("table", TABLES)
def test_columns_match_the_models(sync_session: Session, table: str) -> None:
    rows = sync_session.execute(
        sa.text(
            "SELECT column_name, is_nullable FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = :t"
        ),
        {"t": table},
    ).all()
    live = {name: nullable == "YES" for name, nullable in rows}
    declared = {c.name: bool(c.nullable) for c in Base.metadata.tables[table].columns}
    assert live == declared


# ---------------------------------------------------------------------------
# Behaviour of the vocabularies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_every_vocabulary_value_is_accepted(world: World, name: str) -> None:
    values, build = VOCAB_CASES[name]
    for value in values:
        build(world, value)
    if name in NULLABLE_VOCAB:
        build(world, None)
    world.s.flush()
    world.s.rollback()


@pytest.mark.parametrize("name", sorted(VOCAB_CASES))
def test_unknown_value_is_rejected_by_its_check(world: World, name: str) -> None:
    _values, build = VOCAB_CASES[name]
    _violates(world, name, lambda: build(world, "bogus"))


@pytest.mark.parametrize("code", vocab.BASELINE_INELIGIBLE_REASON_VALUES)
def test_each_ineligible_reason_is_accepted(world: World, code: str) -> None:
    _accepts(world, lambda: world.run(baseline_eligible=False, baseline_ineligible_reasons=[code]))


@pytest.mark.parametrize("value", [["bogus"], ["truncated", "bogus"], {"truncated": True}, "x"])
def test_unknown_or_non_array_reasons_are_rejected(world: World, value: object) -> None:
    _violates(
        world,
        "ck_security_check_runs_ineligible_reasons",
        lambda: world.run(baseline_ineligible_reasons=value),
    )


# ---------------------------------------------------------------------------
# D1-15
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("check_type", vocab.CHECK_TYPE_VALUES)
def test_not_applicable_declaration(world: World, check_type: str) -> None:
    declare = lambda: world.setting(check_type=check_type, not_applicable=True)  # noqa: E731
    if check_type in {"secret_detection", "sca"}:
        _violates(world, "ck_project_security_check_settings_na_allowed", declare)
    else:
        _accepts(world, declare)


@pytest.mark.parametrize("check_type", ["secret_detection", "sca"])
def test_forbidden_gates_may_still_hold_an_applicable_row(world: World, check_type: str) -> None:
    _accepts(world, lambda: world.setting(check_type=check_type, not_applicable=False))


@pytest.mark.parametrize("reason", ["", "   "])
def test_declaration_needs_a_reason(world: World, reason: str) -> None:
    _violates(
        world, "ck_project_security_check_settings_reason", lambda: world.setting(reason=reason)
    )


# ---------------------------------------------------------------------------
# Other row invariants
# ---------------------------------------------------------------------------

NOW = datetime.now(tz=UTC)


@pytest.mark.parametrize("column", ["rule_info_id", "message_rule_id"])
@pytest.mark.parametrize("other", ["project", "check_type"])
def test_occurrence_cannot_use_another_scopes_rule(world: World, column: str, other: str) -> None:
    over: dict[str, Any] = (
        {"project_id": world.other_project.id} if other == "project" else {"check_type": "iac"}
    )
    foreign = world.rule(**over)
    values: dict[str, Any] = {column: foreign}
    if column == "message_rule_id":
        values["message"] = None
    constraint = "rule_info" if column == "rule_info_id" else "message_rule"
    with pytest.raises(IntegrityError, match=f"fk_security_check_results_{constraint}"):
        world.result(**values)
        world.s.execute(sa.text("SET CONSTRAINTS ALL IMMEDIATE"))


def test_a_rule_still_in_use_cannot_be_deleted(world: World) -> None:
    rule_id = world.rule()
    world.result(rule_info_id=rule_id)
    world.s.commit()
    with pytest.raises(IntegrityError, match="fk_security_check_results_rule_info"):
        world.s.execute(sa.delete(SecurityCheckRule).where(SecurityCheckRule.id == rule_id))
        world.s.commit()
    world.s.rollback()


def test_one_rule_row_per_content_in_a_scope(world: World) -> None:
    digest = "b" * 64
    world.rule(content_sha256=digest)
    world.rule(content_sha256=digest, check_type="iac")
    world.rule(content_sha256=digest, project_id=world.other_project.id)
    with pytest.raises(IntegrityError, match="uq_security_check_rules_content"):
        world.rule(content_sha256=digest)


INVARIANTS: list[tuple[str, Callable[[World], object]]] = [
    ("ck_security_check_runs_commit_sha", lambda w: w.run(commit_sha="ABC" + "0" * 37)),
    ("ck_security_check_runs_commit_sha", lambda w: w.run(commit_sha="a" * 39)),
    ("ck_security_check_runs_document_sha256", lambda w: w.run(document_sha256="A" * 64)),
    ("ck_security_check_runs_upload_has_document", lambda w: w.run(document_sha256=None)),
    ("ck_security_check_runs_scan_only_for_trusca_scan", lambda w: w.run(scan_id=w.scan.id)),
    (
        "ck_security_check_runs_eligible_is_clean",
        lambda w: w.run(baseline_eligible=True, processing_status="processing"),
    ),
    (
        "ck_security_check_runs_eligible_is_clean",
        lambda w: w.run(
            baseline_eligible=True,
            processing_status="completed",
            baseline_ineligible_reasons=["truncated"],
        ),
    ),
    ("ck_security_check_runs_ineligible_has_reason", lambda w: w.run(baseline_eligible=False)),
    ("ck_security_check_runs_eligible_decided", lambda w: w.run(processing_status="completed")),
    ("ck_security_check_runs_counts_non_negative", lambda w: w.run(high_count=-1)),
    # A failed run names its cause, and only a failed run does.
    (
        "ck_security_check_runs_failure_code_iff_failed",
        lambda w: w.run(
            processing_status="failed",
            baseline_eligible=False,
            baseline_ineligible_reasons=["processing_failed"],
        ),
    ),
    (
        "ck_security_check_runs_failure_code_iff_failed",
        lambda w: w.run(processing_failure_code="storage_error"),
    ),
    (
        "ck_security_check_runs_stored_within_total",
        lambda w: w.run(result_count=1, results_stored=2),
    ),
    ("ck_security_check_runs_evaluated_rule_ids", lambda w: w.run(evaluated_rule_ids={"a": 1})),
    ("ck_security_findings_fingerprint", lambda w: w.finding(fingerprint="z" * 64)),
    (
        "ck_security_findings_one_package_form",
        lambda w: w.finding(check_type="sca", package_purl="pkg:npm/a@1", package_ref="a@1"),
    ),
    (
        "ck_security_findings_tool_family_required",
        lambda w: w.finding(check_type="sast", tool_family=None),
    ),
    (
        "ck_security_findings_secret_has_no_snippet",
        lambda w: w.finding(secret_category=True, snippet_sha256=HEX64),
    ),
    (
        "ck_security_findings_baseline_seen_pair",
        lambda w: w.finding(first_seen_baseline_at=NOW),
    ),
    (
        "ck_security_findings_raw_inputs_size",
        lambda w: w.finding(raw_inputs={"purl": "x" * 4100}),
    ),
    ("ck_security_check_results_tags", lambda w: w.result(tags=[str(i) for i in range(21)])),
    ("ck_security_check_results_tags", lambda w: w.result(tags={"cwe": "79"})),
    (
        "ck_security_check_results_security_severity",
        lambda w: w.result(security_severity=10.5),
    ),
    (
        "ck_security_check_results_secret_has_no_snippet",
        lambda w: w.result(secret_category=True, snippet_sha256=HEX64),
    ),
    ("ck_security_check_results_occurrence_count", lambda w: w.result(occurrence_count=0)),
    ("ck_security_check_results_one_message", lambda w: w.result(message=None)),
    (
        "ck_security_check_results_one_message",
        lambda w: w.result(message_rule_id=w.rule()),
    ),
    ("ck_security_check_rules_check_type", lambda w: w.rule(check_type="fuzz")),
    ("ck_security_check_rules_content_sha256", lambda w: w.rule(content_sha256="x")),
    ("ck_security_check_rules_tags", lambda w: w.rule(tags=[str(i) for i in range(21)])),
    (
        "ck_security_check_upload_rejections_one_principal",
        lambda w: w.rejection(user_id=w.user.id),
    ),
    (
        "ck_security_check_upload_rejections_one_principal",
        lambda w: w.rejection(api_key_id=None),
    ),
    (
        "ck_security_check_upload_rejections_hidden_project",
        lambda w: w.rejection(status_code=404, project_id=w.project.id),
    ),
    (
        "ck_security_check_upload_rejections_hidden_project",
        lambda w: w.rejection(status_code=401, project_id=w.project.id),
    ),
    ("ck_security_check_upload_rejections_status_code", lambda w: w.rejection(status_code=500)),
    (
        "ck_security_check_upload_rejections_bucket_hour",
        lambda w: w.rejection(bucket_start=NOW.replace(minute=7)),
    ),
    (
        "ck_project_security_check_baseline_keys_declared",
        lambda w: w.baseline_key(declared_unfiltered=False),
    ),
    (
        "ck_project_security_check_baseline_keys_revoked_pair",
        lambda w: w.baseline_key(revoked_at=NOW),
    ),
    (
        "ck_project_security_check_baseline_keys_revoked_pair",
        lambda w: w.baseline_key(revoke_reason="manual"),
    ),
]


@pytest.mark.parametrize(
    "constraint, build", INVARIANTS, ids=[f"{n}-{i}" for i, (n, _) in enumerate(INVARIANTS)]
)
def test_invariant_rejects(world: World, constraint: str, build: Callable[[World], object]) -> None:
    _violates(world, constraint, lambda: build(world))


def test_valid_shapes_the_invariants_allow(world: World) -> None:
    """The positive side of the invariants above, so none of them is a blanket ban."""
    world.run(commit_sha="0123456789abcdef" * 4)
    world.run(commit_sha="a" * 40)
    world.run(
        source="trusca_scan", scan_id=world.scan.id, document_sha256=None, document_bytes=None
    )
    world.run(baseline_eligible=True, processing_status="completed")
    world.run(
        baseline_eligible=False,
        processing_status="failed",
        processing_failure_code="document_invalid",
        baseline_ineligible_reasons=["processing_failed"],
    )
    world.finding(check_type="sca", tool_family=None, package_purl="pkg:npm/a@1")
    world.finding(check_type="container", tool_family=None, package_ref="a@1")
    world.finding(first_seen_baseline_at=NOW, last_seen_baseline_at=NOW)
    world.result(tags=[str(i) for i in range(20)], security_severity=10)
    world.rejection(status_code=403, project_id=None)
    world.rejection(status_code=403, project_id=world.project.id)
    world.rejection(api_key_id=None, user_id=world.user.id)
    world.baseline_key(revoked_at=NOW, revoke_reason="manual")
    world.s.flush()
    world.s.rollback()


# ---------------------------------------------------------------------------
# Unique keys
# ---------------------------------------------------------------------------


def test_one_active_designation_per_key_and_gate(world: World) -> None:
    _violates(
        world,
        "uq_project_security_check_baseline_keys_active",
        lambda: [
            world.baseline_key(),
            world.baseline_key(),
        ],
    )

    first = world.baseline_key()
    world.s.execute(
        sa.update(ProjectSecurityCheckBaselineKey)
        .where(ProjectSecurityCheckBaselineKey.id == first)
        .values(revoked_at=NOW, revoke_reason="replaced")
    )
    world.baseline_key()  # designating it again after revocation is fine
    world.s.flush()
    world.s.rollback()


def test_run_key_is_unique_per_project_and_gate(world: World) -> None:
    world.run(run_key="1-1-all-sast")
    world.run(run_key=None)
    world.run(run_key=None)
    world.run(run_key="1-1-all-sast", check_type="iac")
    world.s.flush()
    _violates(
        world,
        "uq_security_check_runs_run_key_principal",
        lambda: [
            world.run(run_key="k"),
            world.run(run_key="k"),
        ],
    )


def test_two_uploaders_may_use_the_same_run_key(world: World) -> None:
    world.run(run_key="k", run_key_principal=uuid.uuid4())
    world.run(run_key="k", run_key_principal=uuid.uuid4())
    world.s.flush()
    world.s.rollback()


def test_a_run_key_needs_a_principal(world: World) -> None:
    _violates(
        world,
        "ck_security_check_runs_run_key_has_principal",
        lambda: world.run(run_key="k", run_key_principal=None),
    )


def test_a_row_without_a_run_key_may_have_no_principal(world: World) -> None:
    """``trusca_scan`` rows have neither."""
    _accepts(
        world,
        lambda: world.run(
            source="trusca_scan",
            document_sha256=None,
            document_bytes=None,
            scan_id=world.scan.id,
        ),
    )


def test_run_key_principal_has_no_foreign_key(sync_session: Session) -> None:
    columns = [
        column
        for fk in sa.inspect(sync_session.connection()).get_foreign_keys("security_check_runs")
        for column in fk["constrained_columns"]
    ]
    assert "api_key_id" in columns, "foreign keys were not read"
    assert "run_key_principal" not in columns


def test_run_key_index_is_partial_unique_and_the_old_one_is_gone(sync_session: Session) -> None:
    indexes = {
        index["name"]: index
        for index in sa.inspect(sync_session.connection()).get_indexes("security_check_runs")
    }
    assert "uq_security_check_runs_run_key" not in indexes
    index = indexes["uq_security_check_runs_run_key_principal"]
    assert index["unique"] is True
    assert index["column_names"] == [
        "project_id",
        "check_type",
        "run_key_principal",
        "run_key",
    ]
    assert "run_key IS NOT NULL" in index["dialect_options"]["postgresql_where"]


@pytest.mark.parametrize("new_value", ["another", "null"])
def test_run_key_principal_cannot_be_changed(world: World, new_value: str) -> None:
    run_id = world.run(source="sarif_upload", run_key_principal=uuid.uuid4())
    world.s.commit()
    value = uuid.uuid4() if new_value == "another" else None

    _violates(
        world,
        "tr_security_check_runs_run_key_principal_immutable",
        lambda: world.s.execute(
            sa.update(SecurityCheckRun)
            .where(SecurityCheckRun.id == run_id)
            .values(run_key_principal=value)
        ),
    )


def test_other_columns_of_the_run_can_still_be_updated(world: World) -> None:
    principal = uuid.uuid4()
    run_id = world.run(run_key="k", run_key_principal=principal)
    world.s.execute(
        sa.update(SecurityCheckRun)
        .where(SecurityCheckRun.id == run_id)
        .values(processing_status="processing", run_key_principal=principal)
    )
    world.s.flush()
    world.s.rollback()


def test_rejection_bucket_collides_with_nulls(world: World) -> None:
    """NULLS NOT DISTINCT: without it two rows with NULL user and project would coexist."""
    world.rejection()
    world.s.flush()
    _violates(
        world,
        "uq_security_check_upload_rejections_bucket",
        lambda: [
            world.rejection(),
            world.rejection(),
        ],
    )


def test_one_occurrence_per_fingerprint_per_run(world: World) -> None:
    run_id = world.run()
    finding_id = world.finding()
    _violates(
        world,
        "uq_security_check_results_run_fingerprint",
        lambda: [
            world.result(run_id=run_id, finding_id=finding_id, fingerprint=HEX64),
            world.result(run_id=run_id, finding_id=finding_id, fingerprint=HEX64),
        ],
    )


def test_one_finding_per_identity(world: World) -> None:
    _violates(
        world,
        "uq_security_findings_identity",
        lambda: [
            world.finding(fingerprint=HEX64),
            world.finding(fingerprint=HEX64),
        ],
    )


# ---------------------------------------------------------------------------
# Tenancy: the copied project_id and check_type must match the parents
# ---------------------------------------------------------------------------


def test_occurrence_cannot_claim_another_project(world: World) -> None:
    run_id = world.run()
    other_finding = world.finding(project_id=world.other_project.id)
    _violates(
        world,
        "fk_security_check_results_run",
        lambda: world.result(
            run_id=run_id, finding_id=other_finding, project_id=world.other_project.id
        ),
    )


def test_occurrence_cannot_attach_to_another_projects_finding(world: World) -> None:
    run_id = world.run()
    other_finding = world.finding(project_id=world.other_project.id)
    _violates(
        world,
        "fk_security_check_results_finding",
        lambda: world.result(run_id=run_id, finding_id=other_finding),
    )


def test_occurrence_check_type_must_match_its_run(world: World) -> None:
    run_id = world.run(check_type="iac")
    finding_id = world.finding(check_type="sast")
    _violates(
        world,
        "fk_security_check_results_run",
        lambda: world.result(run_id=run_id, finding_id=finding_id, check_type="sast"),
    )


# ---------------------------------------------------------------------------
# FK behaviour
# ---------------------------------------------------------------------------


def _count(session: Session, model: type[Base], **where: Any) -> int:
    table = model.__table__  # type: ignore[attr-defined]
    clause = sa.and_(*(table.c[k] == v for k, v in where.items()))
    return int(
        session.execute(sa.select(sa.func.count()).select_from(table).where(clause)).scalar_one()
    )


def _scalar(session: Session, model: type[Base], column: str, row_id: uuid.UUID) -> Any:
    table = model.__table__  # type: ignore[attr-defined]
    return session.execute(sa.select(table.c[column]).where(table.c.id == row_id)).scalar_one()


def test_deleting_a_run_cascades_occurrences_and_nulls_finding_pointers(world: World) -> None:
    run_id = world.run()
    finding_id = world.finding(
        first_seen_run_id=run_id,
        last_seen_run_id=run_id,
        last_seen_baseline_run_id=run_id,
        first_seen_baseline_at=NOW,
        last_seen_baseline_at=NOW,
    )
    world.result(run_id=run_id, finding_id=finding_id)
    world.s.commit()

    world.s.execute(sa.delete(SecurityCheckRun).where(SecurityCheckRun.id == run_id))
    world.s.commit()

    assert _count(world.s, SecurityCheckResult, run_id=run_id) == 0
    assert _count(world.s, SecurityFinding, id=finding_id) == 1
    for column in ("first_seen_run_id", "last_seen_run_id", "last_seen_baseline_run_id"):
        assert _scalar(world.s, SecurityFinding, column, finding_id) is None, column


def test_deleting_a_finding_cascades_its_occurrences(world: World) -> None:
    run_id = world.run()
    finding_id = world.finding()
    world.result(run_id=run_id, finding_id=finding_id)
    world.s.commit()

    world.s.execute(sa.delete(SecurityFinding).where(SecurityFinding.id == finding_id))
    world.s.commit()

    assert _count(world.s, SecurityCheckResult, finding_id=finding_id) == 0
    assert _count(world.s, SecurityCheckRun, id=run_id) == 1


def test_deleting_a_scan_nulls_the_run_scan_id(world: World) -> None:
    run_id = world.run(
        source="trusca_scan", scan_id=world.scan.id, document_sha256=None, document_bytes=None
    )
    world.s.commit()

    world.s.execute(sa.delete(Scan).where(Scan.id == world.scan.id))
    world.s.commit()

    assert _scalar(world.s, SecurityCheckRun, "scan_id", run_id) is None


def test_deleting_an_api_key(world: World) -> None:
    """Designations and the key's rejection buckets go; runs stay with NULL pointers."""
    designation = world.baseline_key()
    run_id = world.run(
        api_key_id=world.api_key.id,
        baseline_designation_id=designation,
        run_key="k",
    )
    key_id = world.api_key.id
    world.rejection()
    world.s.commit()

    world.s.execute(sa.delete(APIKey).where(APIKey.id == world.api_key.id))
    world.s.commit()

    assert _count(world.s, ProjectSecurityCheckBaselineKey, id=designation) == 0
    assert _count(world.s, SecurityCheckUploadRejection, api_key_id=world.api_key.id) == 0
    assert _scalar(world.s, SecurityCheckRun, "api_key_id", run_id) is None
    assert _scalar(world.s, SecurityCheckRun, "baseline_designation_id", run_id) is None
    # Not a foreign key: the run stays the deleted key's.
    assert _scalar(world.s, SecurityCheckRun, "run_key_principal", run_id) == key_id


def test_deleting_a_user(world: World) -> None:
    """Attribution columns go NULL; the user's own rejection buckets go."""
    user = world.make_user()
    run_id = world.run(uploaded_by_user_id=user.id)
    world.setting(updated_by_user_id=user.id)
    designation = world.baseline_key(
        key_minted_by_user_id=user.id,
        designated_by_user_id=user.id,
        revoked_by_user_id=user.id,
        revoked_at=NOW,
        revoke_reason="manual",
    )
    world.rejection(api_key_id=None, user_id=user.id)
    world.s.commit()

    world.s.execute(sa.delete(User).where(User.id == user.id))
    world.s.commit()

    assert _scalar(world.s, SecurityCheckRun, "uploaded_by_user_id", run_id) is None
    updated_by = world.s.execute(
        sa.select(ProjectSecurityCheckSetting.updated_by_user_id).where(
            ProjectSecurityCheckSetting.project_id == world.project.id
        )
    ).scalar_one()
    assert updated_by is None
    for column in ("key_minted_by_user_id", "designated_by_user_id", "revoked_by_user_id"):
        assert _scalar(world.s, ProjectSecurityCheckBaselineKey, column, designation) is None
    assert _count(world.s, SecurityCheckUploadRejection, user_id=user.id) == 0


def test_deleting_a_project_works_when_rules_are_removed_first(world: World) -> None:
    """PostgreSQL runs the cascades of one parent in trigger name order, and the
    names carry OIDs compared as text, so the order differs between databases.
    Put the rule cascade first, inside a transaction that is rolled back."""
    rule_id = world.rule()
    world.result(rule_info_id=rule_id, message=None, message_rule_id=rule_id)
    world.s.commit()
    trigger = world.s.execute(
        sa.text(
            "SELECT t.tgname FROM pg_trigger t JOIN pg_constraint c ON c.oid = t.tgconstraint "
            "WHERE t.tgrelid = 'projects'::regclass AND t.tgtype & 8 > 0 "
            "AND c.conrelid = 'security_check_rules'::regclass"
        )
    ).scalar_one()
    try:
        world.s.execute(sa.text(f'ALTER TRIGGER "{trigger}" ON projects RENAME TO "RI_0_first"'))
        world.s.execute(sa.delete(Project).where(Project.id == world.project.id))
        # The deferred checks, which a commit would run.
        world.s.execute(sa.text("SET CONSTRAINTS ALL IMMEDIATE"))
        assert _count(world.s, SecurityCheckResult, project_id=world.project.id) == 0
        assert _count(world.s, SecurityCheckRule, project_id=world.project.id) == 0
    finally:
        world.s.rollback()


def test_deleting_a_project_cascades_to_all_seven_tables(world: World) -> None:
    run_id = world.run()
    finding_id = world.finding()
    rule_id = world.rule()
    world.result(
        run_id=run_id,
        finding_id=finding_id,
        rule_info_id=rule_id,
        message=None,
        message_rule_id=rule_id,
    )
    world.setting()
    world.baseline_key()
    world.rejection(status_code=403, project_id=world.project.id)
    world.s.commit()
    project_id = world.project.id

    world.s.execute(sa.delete(Project).where(Project.id == project_id))
    world.s.commit()

    for model in (
        SecurityCheckRun,
        SecurityCheckResult,
        SecurityCheckRule,
        SecurityFinding,
        ProjectSecurityCheckSetting,
        ProjectSecurityCheckBaselineKey,
        SecurityCheckUploadRejection,
    ):
        assert _count(world.s, model, project_id=project_id) == 0, model.__tablename__
