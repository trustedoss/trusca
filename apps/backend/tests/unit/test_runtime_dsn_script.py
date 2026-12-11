# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/runtime_dsn.sh, and the container removal in upgrade and restore.

docker-compose 1.29 leaves ``$DATABASE_URL`` unexpanded inside
``${DATABASE_URL_APP:-$DATABASE_URL}``, and cannot recreate a container on
Docker Engine 26 or later. upgrade-uat.yml checks both on a real host; these
keep the pieces in place on every pull request.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT = REPO_ROOT / "scripts" / "lib" / "runtime_dsn.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")

DSN = "postgresql+asyncpg://trustedoss:p&w|d@postgres:5432/trustedoss"
APP_DSN = "postgresql+asyncpg://trustedoss_app:other@postgres:5432/trustedoss"


def _run(tmp_path: Path, env_text: str) -> str:
    (tmp_path / ".env").write_text(env_text)
    assert BASH is not None
    subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", f'set -euo pipefail; source "{SCRIPT}"; runtime_dsn_prepare'],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    return (tmp_path / ".env").read_text()


def _app_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.startswith("DATABASE_URL_APP=")]


@pytest.mark.parametrize("before", ["", "DATABASE_URL_APP=\n"])
def test_a_single_role_env_gets_the_runtime_dsn(tmp_path: Path, before: str) -> None:
    # No final newline: the new line must not join the last one.
    text = _run(tmp_path, f"{before}DATABASE_URL={DSN}")
    assert _app_lines(text) == [f"DATABASE_URL_APP={DSN}"]
    assert f"DATABASE_URL={DSN}\n" in text


def test_an_app_role_dsn_is_left_alone(tmp_path: Path) -> None:
    before = f"DATABASE_URL={DSN}\nDATABASE_URL_APP={APP_DSN}\n"
    assert _run(tmp_path, before) == before


def test_without_a_dsn_nothing_is_written(tmp_path: Path) -> None:
    assert _run(tmp_path, "APP_ENV=dev\n") == "APP_ENV=dev\n"


def _code(name: str) -> str:
    lines = (REPO_ROOT / "scripts" / name).read_text().splitlines()
    return "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))


def test_upgrade_removes_containers_before_it_starts_them_and_keeps_volumes() -> None:
    code = _code("upgrade.sh")
    up = code.index('docker-compose "${COMPOSE_ARGS[@]}" up -d\n')
    assert code.index('docker-compose "${COMPOSE_ARGS[@]}" rm -f\n') < up
    assert code.index("runtime_dsn_prepare\n") < code.index('"${COMPOSE_ARGS[@]}" pull')
    assert "down -v" not in code and "rm -f -v" not in code and "rm -fv" not in code


def test_restore_removes_the_stopped_application_containers() -> None:
    code = _code("restore.sh")
    removal = code.index("docker-compose.yml rm -f backend")
    assert removal < code.index("docker-compose.yml up -d")
    assert "postgres" not in code[removal : code.index("\n", removal)]
