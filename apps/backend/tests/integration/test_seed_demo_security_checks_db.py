# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``seed_demo`` gives the demo projects DevSecOps history (plan P1-6c).

The seed runs for real against Postgres (hardening rule 6): recorded tool
outputs go through the upload's own functions and the ingest task body, so
the states below are read back through the dashboard service the
``/devsecops`` screen and the static demo capture use, not from the rows the
seed meant to write.

The static demo shows exactly this, so each project's state per check and
its maturity are pinned: a change to the windows, to the catalog or to the
seed plan that moves a project shows up here before it shows up in the
published demo.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

EXPECTED_CELLS: dict[str, dict[str, str]] = {
    "portal-api": {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "covered",
        "iac": "covered",
        "dast": "covered",
    },
    "portal-web": {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "not_applicable",
        "iac": "not_applicable",
        "dast": "never",
    },
    "scan-pipeline": {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "stale",
        "iac": "covered",
        "dast": "never",
    },
    "portal-mobile": {
        "secret_detection": "covered",
        "sast": "failed",
        "sca": "covered",
        "container": "never",
        "iac": "never",
        "dast": "never",
    },
    "vuln-feed": {
        "secret_detection": "never",
        "sast": "covered",
        "sca": "covered",
        "container": "covered",
        "iac": "never",
        "dast": "never",
    },
}

# (level, checks declared not applicable inside the level, missing for next)
EXPECTED_MATURITY: dict[str, tuple[int, list[str], list[str]]] = {
    "portal-api": (3, [], []),
    "portal-web": (3, ["container", "iac"], []),
    "scan-pipeline": (3, [], []),
    "portal-mobile": (2, [], ["sast", "container", "iac"]),
    "vuln-feed": (1, [], ["secret_detection"]),
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _demo_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.delenv("DEMO_ALLOW_SANDBOX_SCANS", raising=False)
    monkeypatch.delenv("DEVSECOPS_APPLIED_WINDOW_DAYS", raising=False)
    monkeypatch.delenv("DEVSECOPS_MATURITY_MAX_AGE_DAYS", raising=False)
    storage = tmp_path / "security-checks"
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(storage))
    return storage


async def _demo_projects(db_factory: async_sessionmaker[Any]) -> dict[str, uuid.UUID]:
    from models import Organization, Project, Team
    from scripts import seed_demo

    async with db_factory() as session:
        org_id = (
            await session.execute(
                select(Organization.id).where(Organization.slug == seed_demo._DEMO_ORG_SLUG)
            )
        ).scalar_one()
        rows = await session.execute(
            select(Project.slug, Project.id)
            .join(Team, Team.id == Project.team_id)
            .where(Team.organization_id == org_id)
        )
        return {slug: project_id for slug, project_id in rows.all()}


async def _dashboard(db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch) -> Any:
    """The dashboard as the demo's super admin sees it.

    A super admin sees every project in the database, and a shared test
    database holds many other suites' teams and failures. The display caps are
    lifted so the demo rows are not cut from the matrix or the failure list.
    """
    from models import User
    from scripts import seed_demo
    from scripts.security_check_seed import current_user
    from services import devsecops_dashboard_service as service
    from services.devsecops_dashboard_service import get_devsecops_dashboard

    monkeypatch.setattr(service, "MAX_TEAMS", 1_000_000)
    monkeypatch.setattr(service, "MAX_PROJECTS", 1_000_000)
    monkeypatch.setattr(service, "RECENT_FAILURE_LIMIT", 1_000_000)

    async with db_factory() as session:
        email = seed_demo._DEMO_EXPLORE_EMAIL
        explorer = (await session.execute(select(User.id).where(User.email == email))).scalar_one()
        actor = await current_user(session, explorer)
        return await get_devsecops_dashboard(session, actor=actor, failure_window_days=7)


async def _run_count(db_factory: async_sessionmaker[Any], ids: list[uuid.UUID]) -> int:
    from models import SecurityCheckRun

    async with db_factory() as session:
        return int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(SecurityCheckRun)
                    .where(SecurityCheckRun.project_id.in_(ids))
                )
            ).scalar_one()
        )


async def test_the_demo_seed_gives_the_matrix_its_intended_states(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.security import hash_password
    from models import SecurityCheckRun, User
    from scripts import reset_demo, seed_demo

    # The last-active-super_admin trigger refuses _drop_demo when the demo
    # admins are the only super admins (the local case).
    sentinel_email = f"sentinel-{uuid.uuid4().hex[:8]}@example.com"
    async with db_factory() as session:
        session.add(
            User(
                email=sentinel_email,
                hashed_password=hash_password("Sentinel!password12"),
                full_name="Drop Sentinel",
                is_active=True,
                is_superuser=True,
            )
        )
        await session.commit()

    # From an empty demo organisation, so every run below is this seed's.
    await reset_demo._drop_demo()
    try:
        summary = await seed_demo._seed(demo_only=True)
        projects = await _demo_projects(db_factory)
        assert set(EXPECTED_CELLS) <= set(projects)
        by_id = {project_id: slug for slug, project_id in projects.items()}
        dashboard = await _dashboard(db_factory, monkeypatch)
        assert not dashboard.truncated

        cells: dict[str, dict[str, str]] = {}
        maturity: dict[str, tuple[int, list[str], list[str]]] = {}
        for team in dashboard.teams:
            for row in team.projects:
                slug = by_id.get(row.project_id)
                if slug is None:
                    continue
                cells[slug] = {cell.check_type: cell.state for cell in row.cells}
                maturity[slug] = (
                    row.maturity.level,
                    row.maturity.not_applicable_in_level,
                    row.maturity.missing_for_next_level,
                )
        assert cells == EXPECTED_CELLS
        assert maturity == EXPECTED_MATURITY

        # The failure list: the merged document failed processing, and the
        # container job that CI reported as failed is listed without turning
        # the check red.
        failures = [
            (by_id[f.project_id], f.check_type, f.reason, f.processing_status)
            for f in dashboard.recent_failures
            if f.project_id in by_id
        ]
        assert sorted(failures) == [
            ("portal-api", "container", "reported_failed", "completed"),
            ("portal-mobile", "sast", "processing_failed", "failed"),
        ]

        # Only the runs on main sent with the designated key are evidence.
        async with db_factory() as session:
            rows = await session.execute(
                select(
                    SecurityCheckRun.check_type,
                    SecurityCheckRun.trigger,
                    SecurityCheckRun.baseline_eligible,
                    SecurityCheckRun.api_key_id.is_not(None),
                ).where(
                    SecurityCheckRun.project_id == projects["portal-api"],
                    SecurityCheckRun.source == "sarif_upload",
                )
            )
            evidence = sorted(
                (check, trigger) for check, trigger, eligible, _key in rows.all() if eligible
            )
        assert evidence == [("sast", "push"), ("secret_detection", "push")]

        # The seed's own report agrees with what was read back.
        assert summary["security_checks"] == {
            "runs_created": 19,
            "runs_replayed": 0,
            "runs_failed": 1,
            "self_scan_runs": 5,
            "not_applicable": 2,
            "designations": 2,
        }

        # Seeding again replays every run instead of adding one.
        ids = list(projects.values())
        before = await _run_count(db_factory, ids)
        rerun = await seed_demo._seed(demo_only=True)
        assert rerun["security_checks"]["runs_created"] == 0
        assert rerun["security_checks"]["runs_replayed"] == 19
        again = rerun["security_checks"]
        assert (again["not_applicable"], again["designations"]) == (0, 0)
        assert await _run_count(db_factory, ids) == before
    finally:
        await seed_demo._seed()
        async with db_factory() as session:
            sentinel = (
                await session.execute(select(User).where(User.email == sentinel_email))
            ).scalar_one_or_none()
            if sentinel is not None:
                await session.delete(sentinel)
                await session.commit()


async def test_without_writable_storage_the_seed_skips_the_runs_and_says_so(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from scripts import seed_demo

    blocker = tmp_path / "not-a-directory"
    blocker.write_text("", encoding="utf-8")
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(blocker / "security-checks"))

    summary = await seed_demo._seed(demo_only=True)

    assert summary["security_checks"] == {"skipped": "storage_not_writable"}
