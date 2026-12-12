# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``seed_e2e_user --with-security-checks``: the visual gates' DevSecOps data.

The visual and accessibility gates photograph ``/devsecops`` on the stack this
seed fills. Run for real against Postgres (hardening rule 6) and read back
through the dashboard service, so the screen's states are pinned here and not
only in a baseline image.

The seed runs on the CI host, where the upload storage is the backend
container's volume. That case is reproduced: the configured path is not
writable, and the seed must still process the runs.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _script_imports(monkeypatch: pytest.MonkeyPatch) -> None:
    # The seed imports its sibling ``create_super_admin`` the way it does when
    # run as ``python scripts/seed_e2e_user.py``: from its own folder.
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))


async def test_the_two_projects_cover_every_state_the_matrix_draws(
    db_factory: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from scripts import seed_e2e_user
    from scripts.security_check_seed import current_user
    from services.devsecops_dashboard_service import get_devsecops_dashboard

    blocker = tmp_path / "not-a-directory"
    blocker.write_text("", encoding="utf-8")
    # Set through monkeypatch so the seed's own override is undone afterwards.
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(blocker / "security-checks"))
    monkeypatch.delenv("DEVSECOPS_APPLIED_WINDOW_DAYS", raising=False)
    tag = uuid.uuid4().hex[:8]

    summary = await seed_e2e_user._seed(
        project_names=[f"sc-alpha-{tag}", f"sc-beta-{tag}"],
        email=None,
        password=None,
        with_scan=False,
        component_count=0,
        component_prefix=f"sc-{tag}",
        with_security_checks=True,
    )

    assert not os.environ["SECURITY_CHECK_STORAGE_PATH"].startswith(str(blocker))
    alpha, beta = (uuid.UUID(i) for i in summary["project_ids"])  # type: ignore[attr-defined]
    async with db_factory() as session:
        actor = await current_user(session, uuid.UUID(str(summary["user_id"])))
        dashboard = await get_devsecops_dashboard(session, actor=actor)

    rows = {row.project_id: row for team in dashboard.teams for row in team.projects}
    assert set(rows) == {alpha, beta}
    assert {c.check_type: c.state for c in rows[alpha].cells} == {
        "secret_detection": "covered",
        "sast": "covered",
        "sca": "covered",
        "container": "covered",
        "iac": "not_applicable",
        "dast": "covered",
    }
    assert {c.check_type: c.state for c in rows[beta].cells} == {
        "secret_detection": "covered",
        "sast": "failed",
        "sca": "covered",
        "container": "stale",
        "iac": "never",
        "dast": "never",
    }
    assert (rows[alpha].maturity.level, rows[alpha].maturity.not_applicable_in_level) == (
        3,
        ["iac"],
    )
    assert rows[beta].maturity.level == 2
    assert [(f.project_id, f.check_type, f.reason) for f in dashboard.recent_failures] == [
        (beta, "sast", "processing_failed")
    ]
    assert summary["security_checks"] == {
        "runs_created": 8,
        "runs_replayed": 0,
        "runs_failed": 1,
        "self_scan_runs": 2,
        "not_applicable": 1,
        "designations": 0,
    }


async def test_without_the_flag_no_run_is_made(
    db_factory: async_sessionmaker[Any],
) -> None:
    from scripts import seed_e2e_user

    tag = uuid.uuid4().hex[:8]
    summary = await seed_e2e_user._seed(
        project_names=[f"sc-none-{tag}"],
        email=None,
        password=None,
        with_scan=True,
        component_count=0,
        component_prefix=f"sc-{tag}",
    )

    assert summary["security_checks"] is None
    from sqlalchemy import func, select

    from models import SecurityCheckRun

    project_id = uuid.UUID(summary["project_ids"][0])  # type: ignore[index]
    async with db_factory() as session:
        count = (
            await session.execute(
                select(func.count())
                .select_from(SecurityCheckRun)
                .where(SecurityCheckRun.project_id == project_id)
            )
        ).scalar_one()
    assert count == 0
