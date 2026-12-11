# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security check run records for the portal's own scans, against real Postgres.

The success writers and the upgrade step are executed, and every assertion
reads the committed rows through a session that did not write them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.db import sync_session_scope
from models import (
    Component,
    ComponentVersion,
    Scan,
    SecurityCheckRun,
    Vulnerability,
    VulnerabilityFinding,
)
from models import security_check_vocab as vocab
from models.scan import SCAN_KIND_VALUES, VULN_FINDING_STATUS_VALUES
from scripts import backfill_self_scan_runs as upgrade_step
from services import security_check_self_scan as self_scan
from tasks import _scan_pipeline, scan_container
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team

pytestmark = pytest.mark.integration

REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
LONG_AGO = datetime(2020, 1, 1, tzinfo=UTC)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def _scan(project_id: uuid.UUID, kind: str, status: str = "running", **columns: Any) -> uuid.UUID:
    with sync_session_scope() as session:
        scan = Scan(project_id=project_id, kind=kind, status=status, **columns)
        session.add(scan)
        session.commit()
        return scan.id


def _finding(scan_id: uuid.UUID, severity: str, status: str = "new") -> None:
    key = uuid.uuid4().hex
    with sync_session_scope() as session:
        component = Component(purl=f"pkg:npm/{key}", package_type="npm", name=key)
        session.add(component)
        session.flush()
        version = ComponentVersion(
            component_id=component.id, version="1", purl_with_version=f"pkg:npm/{key}@1"
        )
        vulnerability = Vulnerability(
            external_id=f"CVE-{key[:20]}", source="NVD", severity=severity
        )
        session.add_all([version, vulnerability])
        session.flush()
        session.add(
            VulnerabilityFinding(
                scan_id=scan_id,
                component_version_id=version.id,
                vulnerability_id=vulnerability.id,
                status=status,
            )
        )
        session.commit()


def _runs(project_id: uuid.UUID) -> list[SecurityCheckRun]:
    with sync_session_scope() as session:
        rows = list(
            session.execute(
                select(SecurityCheckRun)
                .where(SecurityCheckRun.project_id == project_id)
                .order_by(SecurityCheckRun.check_type)
            ).scalars()
        )
        session.expunge_all()
    return rows


def _status(scan_id: uuid.UUID) -> str:
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_id)
        assert scan is not None
        return scan.status


WRITERS = [
    ("source", "sca", _scan_pipeline.mark_succeeded),
    ("sbom", "sca", _scan_pipeline.mark_succeeded),
    ("container", "container", scan_container._mark_succeeded),
]


@pytest.mark.parametrize(("kind", "check_type", "succeed"), WRITERS)
def test_success_records_one_run(project: Any, kind: str, check_type: str, succeed: Any) -> None:
    scan_id = _scan(project.id, kind, ref="main")
    _finding(scan_id, "critical")
    _finding(scan_id, "high", "analyzing")
    _finding(scan_id, "high", "suppressed")

    succeed(scan_id)

    [run] = _runs(project.id)
    assert (run.check_type, run.source, run.scan_id) == (check_type, "self_scan", scan_id)
    assert (run.processing_status, run.baseline_eligible) == ("completed", False)
    assert run.baseline_ineligible_reasons == ["self_scan"]
    assert (run.scan_target, run.ref) == ("", "main")
    assert (run.critical_count, run.high_count, run.medium_count) == (1, 2, 0)
    assert (run.result_count, run.results_stored) == (3, 0)
    assert run.document_sha256 is None and run.run_key is None


@pytest.mark.parametrize("status", VULN_FINDING_STATUS_VALUES)
def test_only_open_findings_are_counted(project: Any, status: str) -> None:
    scan_id = _scan(project.id, "source")
    _finding(scan_id, "low", status)

    _scan_pipeline.mark_succeeded(scan_id)

    closed = {"not_affected", "false_positive", "fixed"}
    assert _runs(project.id)[0].low_count == (0 if status in closed else 1)


@pytest.mark.parametrize("status", ["cancelled", "failed", "queued"])
def test_a_scan_that_did_not_succeed_leaves_none(project: Any, status: str) -> None:
    scan_id = _scan(project.id, "source", status)

    _scan_pipeline.mark_succeeded(scan_id)
    upgrade_step.main()

    assert _runs(project.id) == []


def test_a_refused_record_does_not_undo_the_success(
    project: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[uuid.UUID] = []

    def refused(session: Any, scan: Scan) -> bool:
        calls.append(scan.id)
        session.execute(text("SELECT 1 / 0"))
        return True

    monkeypatch.setattr(_scan_pipeline, "record_self_scan_run", refused)
    scan_id = _scan(project.id, "source")

    _scan_pipeline.mark_succeeded(scan_id)

    assert calls == [scan_id]
    assert _status(scan_id) == "succeeded"


def test_the_upgrade_step_records_only_the_latest_scan_of_each_check(project: Any) -> None:
    def done(kind: str, days: int) -> uuid.UUID:
        at = LONG_AGO + timedelta(days=days)
        return _scan(project.id, kind, "succeeded", created_at=at, completed_at=at)

    done("source", 1)
    latest_sca = done("sbom", 3)
    done("source", 2)
    latest_container = done("container", 1)
    _scan(project.id, "source", "failed", completed_at=LONG_AGO + timedelta(days=9))
    _finding(latest_sca, "medium")

    assert upgrade_step.main() == 0

    container, sca = _runs(project.id)
    assert (container.scan_id, sca.scan_id) == (latest_container, latest_sca)
    assert sca.medium_count == 1
    # An old scan recorded today still reads as old.
    assert sca.received_at == LONG_AGO + timedelta(days=3)


def test_the_upgrade_step_and_the_success_hook_write_a_scan_once(project: Any) -> None:
    scan_id = _scan(project.id, "source")
    _scan_pipeline.mark_succeeded(scan_id)
    [first] = _runs(project.id)

    upgrade_step.main()
    upgrade_step.main()

    assert [run.id for run in _runs(project.id)] == [first.id]


def test_a_rescan_after_the_upgrade_step_adds_its_own_run(project: Any) -> None:
    old = _scan(project.id, "source", "succeeded", completed_at=LONG_AGO)
    upgrade_step.main()
    new = _scan(project.id, "source")

    _scan_pipeline.mark_succeeded(new)

    assert {run.scan_id for run in _runs(project.id)} == {old, new}


def test_the_vocabulary_and_scan_kinds_agree() -> None:
    assert self_scan.SELF_SCAN in vocab.RUN_SOURCE_VALUES
    assert self_scan.SELF_SCAN in vocab.BASELINE_INELIGIBLE_API_REASONS
    assert set(self_scan.CHECK_TYPE_BY_SCAN_KIND) == set(SCAN_KIND_VALUES)
    assert set(self_scan.CHECK_TYPE_BY_SCAN_KIND.values()) <= set(vocab.CHECK_TYPE_VALUES)


def test_upgrade_sh_runs_the_step_after_the_migrations() -> None:
    script = (REPOSITORY_ROOT / "scripts" / "upgrade.sh").read_text()
    commands = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
    migrate = next(i for i, line in enumerate(commands) if "alembic upgrade head" in line)
    step = next(
        i
        for i, line in enumerate(commands)
        if line.startswith("if docker-compose")
        and f"python -m {upgrade_step.__spec__.name}" in line
    )
    assert migrate < step
