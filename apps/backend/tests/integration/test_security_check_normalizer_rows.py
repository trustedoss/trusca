# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Normalizer output against the live schema.

The normalizer is pure, so this is the test that its output is storable: every
real fixture, and a document full of hostile values, is inserted into the
tables of migration 0095. The database is the only oracle for the CHECKs that
depend on how PostgreSQL renders ``jsonb`` (the 4096-byte ``raw_inputs`` cap).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import Session

from integrations.sarif import NormalizedDocument, normalize_sarif
from models import Project, SecurityCheckResult, SecurityCheckRun, SecurityFinding
from services.security_check_ingest_service import store_rules
from tests._db_required import migrate_to_head
from tests.integration.test_security_check_schema import World
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    w = World(sync_session)
    yield w
    sync_session.rollback()
    sync_session.execute(
        sa.delete(Project).where(Project.id.in_([w.project.id, w.other_project.id]))
    )
    sync_session.commit()


def _persist(world: World, document: NormalizedDocument, gate: str) -> uuid.UUID:
    run_id = world.run(check_type=gate, **document.run.run_columns())
    now = datetime.now(tz=UTC)
    findings: list[dict[str, object]] = []
    results: list[dict[str, object]] = []
    rule_ids = store_rules(world.s, world.project.id, gate, document.results)
    for row in document.results:
        finding_id = uuid.uuid4()
        findings.append(
            {
                "id": finding_id,
                "project_id": world.project.id,
                "check_type": gate,
                "first_seen_at": now,
                "last_seen_at": now,
                **row.finding_columns(),
            }
        )
        results.append(
            {
                "run_id": run_id,
                "finding_id": finding_id,
                "project_id": world.project.id,
                "check_type": gate,
                "rule_info_id": (
                    rule_ids[row.rule_info.content_sha256] if row.rule_info else None
                ),
                "message_rule_id": (
                    rule_ids[row.message_info.content_sha256] if row.message_info else None
                ),
                **row.result_columns(),
            }
        )
    if results:
        world.s.execute(sa.insert(SecurityFinding), findings)
        world.s.execute(sa.insert(SecurityCheckResult), results)
    world.s.commit()
    return run_id


def _stored(world: World, run_id: uuid.UUID) -> int:
    count = world.s.scalar(
        sa.select(sa.func.count())
        .select_from(SecurityCheckResult)
        .where(SecurityCheckResult.run_id == run_id)
    )
    assert count is not None
    return count


@pytest.mark.parametrize("name", sorted(fx.ALL_FIXTURES))
def test_real_output_is_accepted_by_the_schema(world: World, name: str) -> None:
    gate = fx.ALL_FIXTURES[name]
    document = fx.normalize(name)
    run_id = _persist(world, document, gate)
    assert _stored(world, run_id) == document.run.results_stored
    rules = world.s.scalar(
        sa.select(SecurityCheckRun.evaluated_rule_ids).where(SecurityCheckRun.id == run_id)
    )
    assert rules == document.run.evaluated_rule_ids
    # SQL NULL, not the JSON value ``null``.
    for table, column in (
        ("security_check_runs", "evaluated_rule_ids"),
        ("security_check_runs", "tool_notification_uris"),
        ("security_check_results", "raw_inputs"),
        ("security_check_results", "tool_fingerprints"),
        ("security_findings", "raw_inputs"),
        ("security_findings", "tool_fingerprints"),
    ):
        json_nulls = world.s.scalar(
            sa.text(
                f"SELECT count(*) FROM {table} "  # noqa: S608 - fixed identifiers
                f"WHERE project_id = :project AND jsonb_typeof({column}) = 'null'"
            ),
            {"project": world.project.id},
        )
        assert json_nulls == 0, (table, column)


def _raw_inputs_document(padding: int) -> bytes:
    # Multi-byte text and 100 array entries: PostgreSQL's rendering adds a space
    # after each separator, which a compact size estimate would miss.
    purls = [f"pkg:npm/\u00e9{'a' * padding}{i:03d}@1" for i in range(100)]
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "grype",
                            "rules": [{"id": "CVE-1-x", "properties": {"purls": purls}}],
                        }
                    },
                    "results": [{"ruleId": "CVE-1-x", "message": {"text": "\u0000\ud800"}}],
                }
            ],
        }
    ).encode()


#: One entry is ``padding`` plus 21 bytes as PostgreSQL renders it, one less
#: compactly, so this range holds sizes only the compact estimate would accept.
_PADDINGS = range(12, 28)


@pytest.mark.parametrize("padding", _PADDINGS)
def test_raw_inputs_around_the_cap_are_always_accepted(world: World, padding: int) -> None:
    """Sweeps the 4096-byte boundary: kept whole or left out, never refused."""
    document = normalize_sarif(_raw_inputs_document(padding), check_type="sca")
    run_id = _persist(world, document, "sca")
    assert _stored(world, run_id) == 1


def test_the_sweep_crosses_the_cap() -> None:
    kept = [
        normalize_sarif(_raw_inputs_document(n), check_type="sca").results[0].raw_inputs
        for n in (_PADDINGS[0], _PADDINGS[-1])
    ]
    assert kept[0] is not None
    # Left out: the column value is SQL NULL.
    assert kept[1] is None


def test_oversized_values_are_accepted_by_the_schema(world: World) -> None:
    long = "é\u0000\ud800" + "a" * 20_000
    rule = {
        "id": long,
        "helpUri": "https://example.com/x",
        "shortDescription": {"text": long},
        "properties": {"tags": [long + str(i) for i in range(50)]},
    }
    result = {
        "ruleId": long,
        "message": {"text": long},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": long}}}],
    }
    for gate, name in (("sast", long), ("secret_detection", "x"), ("iac", "checkov")):
        data = json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": name, "rules": [rule]}},
                        "results": [result],
                    }
                ],
            }
        ).encode()
        run_id = _persist(world, normalize_sarif(data, check_type=gate), gate)
        assert _stored(world, run_id) == 1
