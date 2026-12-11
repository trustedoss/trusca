"""The CI templates' upload step against the real upload API over a socket.

Each template's shell is run as its CI would run it, the stored row is read
back, and the run is then processed by the worker's code.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import sys
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import yaml  # type: ignore[import-untyped]
from sqlalchemy.ext.asyncio import async_sessionmaker

import api.v1.security_checks as api_module
from tasks.security_check_ingest import run_ingest
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._sarif_templates import (
    CI_SYSTEMS,
    CREATED_AT,
    HEAD_SHA,
    SHELLS,
    ci_environment,
    read_template,
    step_environment,
    stub_tools,
    upload_script,
)
from tests._security_check_upload import SARIF, designate, issue_key, runs_of

pytestmark = pytest.mark.integration

EXPECTED = {
    "github": {
        "ref": ("main", "pr-7"),
        "run_key": "11-1-api-sast",
        "ci_run_url": "https://github.example.com/acme/app/actions/runs/11",
    },
    "gitlab": {
        "ref": ("main", "feature/x"),
        "run_key": "11-22-api-sast",
        "ci_run_url": "https://gitlab.example.com/acme/app/-/jobs/22",
    },
    "jenkins": {
        "ref": ("main", "PR-7"),
        "run_key": "jenkins-app-11-api-sast",
        "ci_run_url": "https://jenkins.example.com/job/app/11/",
    },
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", lambda *a: True)


@pytest.fixture
async def api_url() -> AsyncIterator[str]:
    """The whole application, so the path is the one it registers."""
    from main import app

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, lifespan="off", log_level="warning")
    )
    serving = asyncio.create_task(server.serve())
    while not server.started:
        assert not serving.done(), "the server did not start"
        await asyncio.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await serving
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()
            # The next test has its own event loop and needs its own pool.
            del app.state.engine
            del app.state.session_factory


@pytest.fixture
async def setup(db_factory: async_sessionmaker[Any]) -> dict[str, Any]:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        admin = await make_user(session)
        await make_membership(session, user=admin, team=team, role="group_admin")
    _, ordinary = await issue_key(db_factory, issuer=admin, project_id=project.id)
    baseline_id, baseline = await issue_key(db_factory, issuer=admin, project_id=project.id)
    await designate(db_factory, project_id=project.id, api_key_id=baseline_id)
    return {"project": project, "ordinary": ordinary, "baseline": baseline}


async def _run_template(
    command: list[str], ci: str, tmp_path: Path, env: dict[str, str]
) -> tuple[int, str]:
    work = tmp_path / "work"
    results = work / "trustedoss-sarif"
    results.mkdir(parents=True, exist_ok=True)
    (results / "sast.sarif").write_bytes(SARIF)
    (results / "sast.exit").write_text("1\n")
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=work,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), timeout=300)
    assert process.returncode is not None
    return process.returncode, output.decode()


@pytest.mark.parametrize("pull_request", [False, True], ids=["default-branch", "pull-request"])
@pytest.mark.parametrize("ci", CI_SYSTEMS)
async def test_the_template_step_creates_the_run(
    ci: str,
    pull_request: bool,
    tmp_path: Path,
    api_url: str,
    setup: dict[str, Any],
    db_factory: async_sessionmaker[Any],
) -> None:
    tools, argv_log = stub_tools(tmp_path)
    env = step_environment(
        tools,
        **ci_environment(ci, pull_request=pull_request),
        TRUSTEDOSS_API_URL=api_url,
        TRUSTEDOSS_PROJECT_ID=setup["project"].id,
        TRUSTEDOSS_API_KEY=setup["ordinary"],
        TRUSTEDOSS_BASELINE_API_KEY="" if pull_request else setup["baseline"],
        TRUSTEDOSS_SCAN_TARGET="api",
    )

    code, output = await _run_template([*SHELLS[ci], upload_script(ci)], ci, tmp_path, env)

    assert code == 0, output
    assert "sast accepted (HTTP 202)" in output, output
    # The test server is http, which the step points out; nothing else is wrong.
    assert [line for line in output.splitlines() if "WARNING" in line] == [
        "WARNING: BomLens Portal upload: TRUSTEDOSS_API_URL is http, "
        "so the API key travels unencrypted"
    ], output
    for key in (setup["ordinary"], setup["baseline"]):
        assert key not in output
        assert key not in argv_log.read_text()

    [run] = await runs_of(db_factory, setup["project"].id)
    expected = EXPECTED[ci]
    assert run.check_type == "sast"
    assert run.scan_target == "api"
    assert run.commit_sha == HEAD_SHA
    assert run.trigger == ("pull_request" if pull_request else "push")
    assert run.ref == expected["ref"][int(pull_request)]
    assert run.run_key == expected["run_key"]
    assert run.ci_run_url == expected["ci_run_url"]
    assert run.reported_outcome == "failed"
    assert run.executed_at == datetime.fromisoformat(CREATED_AT)

    # `run_ingest` opens its own synchronous session, as in the worker.
    await asyncio.to_thread(run_ingest, run.id)
    [done] = await runs_of(db_factory, setup["project"].id)
    assert done.processing_status == "completed", done.processing_error
    assert done.baseline_eligible is (not pull_request)

    # The same job sending again is a replay, not a second run.
    code, output = await _run_template([*SHELLS[ci], upload_script(ci)], ci, tmp_path, env)
    assert "sast accepted (HTTP 200)" in output, output
    assert len(await runs_of(db_factory, setup["project"].id)) == 1


async def test_the_gitlab_step_runs_in_the_image_the_template_names(
    tmp_path: Path,
    api_url: str,
    setup: dict[str, Any],
    db_factory: async_sessionmaker[Any],
) -> None:
    """busybox `sh` and the curl build GitLab would use. Needs a Linux Docker
    host, so that the container reaches the server on the loopback address."""
    if sys.platform != "linux" or shutil.which("docker") is None:
        assert not os.environ.get("CI"), "CI has to run this"
        pytest.skip("needs a Linux Docker host")
    values = {
        **ci_environment("gitlab", pull_request=False),
        "TRUSTEDOSS_API_URL": api_url,
        "TRUSTEDOSS_PROJECT_ID": str(setup["project"].id),
        "TRUSTEDOSS_API_KEY": setup["ordinary"],
        "TRUSTEDOSS_BASELINE_API_KEY": setup["baseline"],
    }
    work = tmp_path / "work"
    work.mkdir()
    work.chmod(0o755)
    # `--rm` removes the container; the names alone go on the command line.
    passed = [flag for name in values for flag in ("--env", name)]
    image = yaml.safe_load(read_template("gitlab-ci.yml"))[".trustedoss-sarif"]["image"]
    command = [
        "docker", "run", "--rm", "--network", "host", "--volume", f"{work}:/work",
        "--workdir", "/work", *passed, image, "sh", "-e", "-c",
        upload_script("gitlab"),
    ]  # fmt: skip

    code, output = await _run_template(command, "gitlab", tmp_path, {**os.environ, **values})

    assert code == 0, output
    assert "sast accepted (HTTP 202)" in output, output
    [run] = await runs_of(db_factory, setup["project"].id)
    assert run.commit_sha == HEAD_SHA
    assert run.run_key == "11-22-all-sast"
