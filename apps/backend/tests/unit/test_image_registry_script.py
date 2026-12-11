# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/lib/image_registry.sh and its step in scripts/upgrade.sh.

The images moved from ghcr.io/trustedoss/trusca-* to
ghcr.io/bomlens/bomlens-portal-*. An install made before the move has the old
default in .env, and the append-only sync never rewrites a key, so upgrade.sh
rewrites exactly that value and keeps any other. A kept custom registry must
carry the new names, which upgrade.sh checks before it backs up or pulls.

The helper runs against a throwaway directory. The upgrade.sh cases run the
real script from a copy of the repository files it reads, with fake
``docker`` and ``docker-compose`` on PATH that log every call.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
LIB = REPO_ROOT / "scripts" / "lib" / "image_registry.sh"
ENV_SYNC = REPO_ROOT / "scripts" / "lib" / "env_sync.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")

OLD = "ghcr.io/trustedoss"
NEW = "ghcr.io/bomlens"
IMAGES = ("bomlens-portal-backend", "bomlens-portal-backend-worker", "bomlens-portal-frontend")


def _env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k not in {"IMAGE_REGISTRY", "IMAGE_TAG", "COMPOSE_FILE", "UPGRADE_SKIP_REGISTRY_CHECK"}
    }


def _lib(
    tmp_path: Path, body: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, "-c", f'source "{LIB}"; source "{ENV_SYNC}"; {body}'],
        cwd=tmp_path,
        env=env if env is not None else _env(),
        capture_output=True,
        text=True,
        check=False,
    )


def _fake_bin(tmp_path: Path, present: tuple[str, ...] = ()) -> Path:
    """docker answers ``image inspect`` for nothing and ``manifest inspect`` for
    the refs in ``present``. docker-compose logs and succeeds."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "calls.log"
    cases = "".join(f'    "{ref}") exit 0 ;;\n' for ref in present)
    docker = bindir / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        f'echo "docker $*" >> "{log}"\n'
        'if [ "$1 $2" = "image inspect" ]; then exit 1; fi\n'
        'if [ "$1 $2" = "manifest inspect" ]; then\n'
        '  case "$3" in\n'
        f"{cases}"
        "    *) exit 1 ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n"
    )
    compose = bindir / "docker-compose"
    compose.write_text(f'#!/bin/sh\necho "docker-compose $*" >> "{log}"\nexit 0\n')
    for script in (docker, compose):
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return bindir


# --- image_registry_migrate -------------------------------------------------


def test_the_old_default_is_rewritten_and_the_rewrite_is_reported(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(f"SECRET_KEY=abc\nIMAGE_REGISTRY={OLD}\nIMAGE_TAG=0.27.0\n")
    env_file.chmod(0o600)
    result = _lib(tmp_path, 'image_registry_migrate .env; echo "state=$IMAGE_REGISTRY_STATE"')
    assert result.returncode == 0, result.stderr
    assert env_file.read_text() == f"SECRET_KEY=abc\nIMAGE_REGISTRY={NEW}\nIMAGE_TAG=0.27.0\n"
    assert f"rewrote IMAGE_REGISTRY={OLD} to IMAGE_REGISTRY={NEW}" in result.stdout
    assert "state=migrated" in result.stdout
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600


def test_a_quoted_old_default_is_the_same_value(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f'IMAGE_REGISTRY="{OLD}"\r\n')
    result = _lib(tmp_path, 'image_registry_migrate .env; echo "state=$IMAGE_REGISTRY_STATE"')
    assert "state=migrated" in result.stdout
    assert (tmp_path / ".env").read_text() == f"IMAGE_REGISTRY={NEW}\n"


def test_a_duplicate_line_cannot_bring_the_old_value_back(tmp_path: Path) -> None:
    """docker-compose reads the last assignment; both lines are rewritten so the
    file has one value whichever line a reader picks."""
    (tmp_path / ".env").write_text(f"IMAGE_REGISTRY={OLD}\nA=1\nIMAGE_REGISTRY={OLD}\n")
    _lib(tmp_path, "image_registry_migrate .env")
    text = (tmp_path / ".env").read_text()
    assert OLD not in text
    assert text.count(f"IMAGE_REGISTRY={NEW}") == 2


@pytest.mark.parametrize(
    "value",
    [
        "registry.internal.example/portal",
        f"{OLD}/mirror",
        f"{OLD}-mirror",
        "localhost:5000",
    ],
)
def test_any_other_value_is_kept(tmp_path: Path, value: str) -> None:
    original = f"# IMAGE_REGISTRY={OLD}\nIMAGE_REGISTRY={value}\n"
    (tmp_path / ".env").write_text(original)
    result = _lib(tmp_path, 'image_registry_migrate .env; echo "state=$IMAGE_REGISTRY_STATE"')
    assert result.returncode == 0, result.stderr
    assert (tmp_path / ".env").read_text() == original
    assert "state=custom" in result.stdout
    assert "rewrote" not in result.stdout


def test_a_commented_old_default_is_not_a_value(tmp_path: Path) -> None:
    original = f"# IMAGE_REGISTRY={OLD}\nA=1\n"
    (tmp_path / ".env").write_text(original)
    result = _lib(tmp_path, 'image_registry_migrate .env; echo "state=$IMAGE_REGISTRY_STATE"')
    assert "state=absent" in result.stdout
    assert (tmp_path / ".env").read_text() == original


def test_an_absent_key_gets_the_new_default_from_the_append_path(tmp_path: Path) -> None:
    """Nothing to migrate; the existing sync appends the key from .env.example."""
    shutil.copy(REPO_ROOT / ".env.example", tmp_path / ".env.example")
    (tmp_path / ".env").write_text("SECRET_KEY=abc\n")
    result = _lib(
        tmp_path,
        'image_registry_migrate .env; echo "state=$IMAGE_REGISTRY_STATE"; '
        "env_append_only_sync .env.example .env",
    )
    assert result.returncode == 0, result.stderr
    assert "state=absent" in result.stdout
    lines = [
        ln
        for ln in (tmp_path / ".env").read_text().splitlines()
        if ln.startswith("IMAGE_REGISTRY=")
    ]
    assert lines == [f"IMAGE_REGISTRY={NEW}"]


# --- image_registry_effective -----------------------------------------------


def test_the_process_environment_wins_over_the_env_file(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"IMAGE_REGISTRY={NEW}\n")
    env = _env() | {"IMAGE_REGISTRY": "mirror.example/x"}
    assert _lib(tmp_path, "image_registry_effective .env", env).stdout.strip() == "mirror.example/x"
    assert _lib(tmp_path, "image_registry_effective .env").stdout.strip() == NEW
    (tmp_path / ".env").write_text("A=1\n")
    assert _lib(tmp_path, "image_registry_effective .env").stdout.strip() == NEW


# --- image_registry_check ---------------------------------------------------


def test_the_check_passes_only_when_every_image_resolves(tmp_path: Path) -> None:
    reg = "mirror.example/portal"
    refs = tuple(f"{reg}/{name}:0.27.0" for name in IMAGES)
    env = _env()
    env["PATH"] = f"{_fake_bin(tmp_path, present=refs)}:{env['PATH']}"
    ok = _lib(tmp_path, f"image_registry_check {reg} 0.27.0", env)
    assert ok.returncode == 0, ok.stderr

    partial_dir = tmp_path / "partial"
    partial_dir.mkdir()
    env["PATH"] = f"{_fake_bin(partial_dir, present=refs[:2])}:{_env()['PATH']}"
    bad = _lib(tmp_path, f"image_registry_check {reg} 0.27.0", env)
    assert bad.returncode == 1
    assert f"{reg}/bomlens-portal-frontend:0.27.0" in bad.stderr
    assert f"{reg}/bomlens-portal-backend:0.27.0" not in bad.stderr
    assert "Mirror the" in bad.stderr and "bomlens-portal-*" in bad.stderr


# --- upgrade.sh -------------------------------------------------------------


def _project(tmp_path: Path, env_text: str) -> Path:
    project = tmp_path / "portal"
    (project / "scripts").mkdir(parents=True)
    shutil.copytree(REPO_ROOT / "scripts" / "lib", project / "scripts" / "lib")
    for name in ("upgrade.sh", "backup.sh"):
        shutil.copy(REPO_ROOT / "scripts" / name, project / "scripts" / name)
    for name in ("docker-compose.yml", ".env.example"):
        shutil.copy(REPO_ROOT / name, project / name)
    (project / ".env").write_text(env_text)
    return project


def _upgrade(tmp_path: Path, project: Path, present: tuple[str, ...] = ()) -> tuple[int, str, str]:
    env = _env()
    env["PATH"] = f"{_fake_bin(tmp_path, present=present)}:{env['PATH']}"
    env["NO_PROMPT"] = "1"
    assert BASH is not None
    result = subprocess.run(  # noqa: S603 - fixed argv, test only
        [BASH, str(project / "scripts" / "upgrade.sh")],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    log = tmp_path / "calls.log"
    return result.returncode, result.stdout + result.stderr, log.read_text() if log.exists() else ""


SECRET = "SECRET_KEY=" + "ab" * 32 + "\n"


def test_upgrade_moves_the_old_default_before_it_pulls(tmp_path: Path) -> None:
    project = _project(tmp_path, f"{SECRET}IMAGE_REGISTRY={OLD}\nIMAGE_TAG=0.27.0\n")
    code, out, calls = _upgrade(tmp_path, project)
    assert code == 0, out
    assert f"IMAGE_REGISTRY={NEW}\n" in (project / ".env").read_text()
    assert f"IMAGE_REGISTRY={OLD}" not in (project / ".env").read_text()
    assert "rewrote IMAGE_REGISTRY" in out
    assert "docker-compose -f docker-compose.yml pull" in calls
    # The default registry is not probed; the pull is the check.
    assert "manifest inspect" not in calls


def test_upgrade_stops_before_backup_and_pull_when_a_mirror_lacks_the_new_names(
    tmp_path: Path,
) -> None:
    reg = "mirror.example/portal"
    project = _project(tmp_path, f"{SECRET}IMAGE_REGISTRY={reg}\nIMAGE_TAG=0.27.0\n")
    code, out, calls = _upgrade(tmp_path, project)
    assert code != 0
    assert "the new image names are not in mirror.example/portal" in out
    assert f"manifest inspect {reg}/bomlens-portal-backend:0.27.0" in calls
    assert " pull" not in calls
    assert "Pre-upgrade backup" not in out
    assert f"IMAGE_REGISTRY={reg}\n" in (project / ".env").read_text()


def test_upgrade_keeps_a_mirror_that_has_the_new_names(tmp_path: Path) -> None:
    reg = "mirror.example/portal"
    refs = tuple(f"{reg}/{name}:0.27.0" for name in IMAGES)
    project = _project(tmp_path, f"{SECRET}IMAGE_REGISTRY={reg}\nIMAGE_TAG=0.27.0\n")
    code, out, calls = _upgrade(tmp_path, project, present=refs)
    assert code == 0, out
    assert f"IMAGE_REGISTRY={reg}\n" in (project / ".env").read_text()
    assert "docker-compose -f docker-compose.yml pull" in calls


def test_upgrade_checks_the_compose_default_tag_when_none_is_set(tmp_path: Path) -> None:
    reg = "mirror.example/portal"
    project = _project(tmp_path, f"{SECRET}IMAGE_REGISTRY={reg}\n")
    compose = (project / "docker-compose.yml").read_text()
    default_tag = compose.split("bomlens-portal-backend:${IMAGE_TAG:-", 1)[1].split("}", 1)[0]
    _, _, calls = _upgrade(tmp_path, project)
    assert f"manifest inspect {reg}/bomlens-portal-backend:{default_tag}" in calls
