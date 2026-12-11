# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/ci/assert-engine-upgrade.sh fails on each thing it is there to catch.

upgrade-uat.yml runs it around scripts/upgrade.sh. A check that cannot fail
would leave that job green with the engine missing, so every condition is broken
here once, against a fake ``docker`` on PATH.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT = REPO_ROOT / "scripts" / "ci" / "assert-engine-upgrade.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")

ENV = "SCAN_WORKSPACE_VOLUME=p_workspace\nSCAN_TRIVY_CACHE_VOLUME=p_trivy-cache\n"

# A healthy upgraded host. Each key is one thing a broken upgrade would change.
HEALTHY = {
    "VOLUMES": "p_workspace p_trivy-cache",
    "HAS_NETWORK": "1",
    "ICC": "false",
    "ENGINE": "e1",
    "PROXY": "p1",
    "SCAN": "s1",
    "HEALTH": "healthy",
    "ENGINE_STATE": "running 0",
    "PROXY_STATE": "running 0",
    "LOG": "celery@x ready.",
    "PING": "0",
    "ENGINE_WORKSPACE": "p_workspace",
    "SCAN_TRIVY": "p_trivy-cache",
    "ENGINE_ENV_TRIVY": "p_trivy-cache",
}

FAKE_DOCKER = r"""#!/bin/sh
case "$1 $2" in
  "volume inspect") case " $VOLUMES " in *" $3 "*) exit 0 ;; *) exit 1 ;; esac ;;
  "network inspect")
    [ -n "$HAS_NETWORK" ] || exit 1
    echo "$ICC"; exit 0 ;;
esac
case "$1" in
  ps) case "$*" in
        *service=worker-engine) echo "$ENGINE" ;;
        *service=docker-socket-proxy) echo "$PROXY" ;;
        *service=worker-scan) echo "$SCAN" ;;
      esac ;;
  logs) echo "$LOG" ;;
  exec) exit "$PING" ;;
  inspect)
    case "$3" in
      *Health*) echo "$HEALTH" ;;
      *RestartCount*) if [ "$4" = e1 ]; then echo "$ENGINE_STATE"; else echo "$PROXY_STATE"; fi ;;
      *'"/workspace"'*) echo "$ENGINE_WORKSPACE" ;;
      *'"/var/lib/trivy"'*) echo "$SCAN_TRIVY" ;;
      *Config.Env*)
        echo "SCAN_WORKSPACE_VOLUME=p_workspace"
        echo "SCAN_TRIVY_CACHE_VOLUME=$ENGINE_ENV_TRIVY" ;;
    esac ;;
esac
"""


def _run(
    tmp_path: Path, command: str, env_text: str = ENV, **overrides: str
) -> subprocess.CompletedProcess[str]:
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text(FAKE_DOCKER)
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
    (tmp_path / ".env").write_text(env_text)
    environ = dict(os.environ, **{**HEALTHY, **overrides}, ENGINE_WAIT_SECONDS="0")
    environ["PATH"] = f"{docker.parent}:{environ['PATH']}"
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, str(SCRIPT), command],
        cwd=tmp_path,
        env=environ,
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_healthy_upgrade_passes(tmp_path: Path) -> None:
    done = _run(tmp_path, "after")
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"VOLUMES": "p_trivy-cache"}, "volume p_workspace does not exist"),
        ({"VOLUMES": "p_workspace"}, "volume p_trivy-cache does not exist"),
        ({"HAS_NETWORK": ""}, "does not exist"),
        ({"ICC": "<no value>"}, "allows traffic between containers"),
        ({"ENGINE": ""}, "worker-engine has no container"),
        ({"PROXY": ""}, "docker-socket-proxy has no container"),
        ({"HEALTH": "starting"}, "not healthy"),
        ({"ENGINE_STATE": "running 3"}, "worker-engine is not running cleanly"),
        ({"PROXY_STATE": "exited 0"}, "docker-socket-proxy is not running cleanly"),
        ({"LOG": "connecting to broker"}, "never reported ready"),
        ({"PING": "1"}, "cannot reach the Docker API"),
        ({"ENGINE_WORKSPACE": "other_workspace"}, "at /workspace"),
        ({"SCAN_TRIVY": "other_trivy"}, "keeps its Trivy database"),
        ({"ENGINE_ENV_TRIVY": ""}, "started with other volume names"),
    ],
)
def test_each_broken_condition_fails_for_its_own_reason(
    tmp_path: Path, overrides: dict[str, str], message: str
) -> None:
    done = _run(tmp_path, "after", **overrides)
    assert done.returncode == 1, done.stdout + done.stderr
    assert message in done.stdout, done.stdout


@pytest.mark.parametrize("key", ["SCAN_WORKSPACE_VOLUME", "SCAN_TRIVY_CACHE_VOLUME"])
def test_a_missing_env_key_fails(tmp_path: Path, key: str) -> None:
    text = "".join(line for line in ENV.splitlines(True) if not line.startswith(key))
    done = _run(tmp_path, "after", text)
    assert done.returncode == 1
    assert f"{key} is not in .env" in done.stdout


def test_before_passes_on_an_install_without_the_engine(tmp_path: Path) -> None:
    done = _run(tmp_path, "before", "FOO=1\n", HAS_NETWORK="", ENGINE="", PROXY="")
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize(
    ("env_text", "overrides"),
    [
        (ENV, {"HAS_NETWORK": "", "ENGINE": "", "PROXY": ""}),
        ("", {"ENGINE": "", "PROXY": ""}),
        ("", {"HAS_NETWORK": "", "PROXY": ""}),
        ("", {"HAS_NETWORK": "", "ENGINE": ""}),
    ],
)
def test_before_refuses_leftover_engine_state(
    tmp_path: Path, env_text: str, overrides: dict[str, str]
) -> None:
    done = _run(tmp_path, "before", env_text, **overrides)
    assert done.returncode == 1
    assert "already" in done.stdout


def test_the_workflow_runs_the_checks_around_upgrade_sh() -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/upgrade-uat.yml").read_text())
    runs = "\n".join(s.get("run", "") for s in workflow["jobs"]["upgrade-uat"]["steps"])
    before = runs.index("assert-engine-upgrade.sh before")
    upgrade = runs.index("bash scripts/upgrade.sh")
    after = runs.index("assert-engine-upgrade.sh after")
    assert before < upgrade < after
