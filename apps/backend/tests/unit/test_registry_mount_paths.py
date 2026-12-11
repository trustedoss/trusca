"""The registry config directory is mounted at the new path and, for one
release, at the path before 0.27.0.

``integrations._subprocess_env`` rewrites a value between the two paths only
when exactly one of them is mounted. The compose files mount both, so an
``.env`` written for 0.26 (``MVN_ARGS=--settings /etc/trusca/registry/...``)
keeps working as written. These tests pin that both mounts exist, from the
same host directory, on the services that run cdxgen.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from integrations._subprocess_env import LEGACY_REGISTRY_CONFIG_DIR, REGISTRY_CONFIG_DIR

REPO_ROOT = Path(__file__).resolve().parents[4]
HOST_DIR = "${REGISTRY_CONFIG_HOST_PATH:-./secrets/registry}"


@pytest.mark.parametrize(
    ("compose_file", "service"),
    [("docker-compose.yml", "worker-scan"), ("docker-compose.dev.yml", "celery-worker")],
)
def test_both_registry_paths_are_mounted_from_one_host_directory(
    compose_file: str, service: str
) -> None:
    doc = yaml.safe_load((REPO_ROOT / compose_file).read_text(encoding="utf-8"))
    volumes = [str(v) for v in doc["services"][service].get("volumes", [])]

    assert f"{HOST_DIR}:{REGISTRY_CONFIG_DIR}:ro" in volumes
    assert f"{HOST_DIR}:{LEGACY_REGISTRY_CONFIG_DIR}:ro" in volumes


def test_the_paths_are_the_ones_the_guides_name() -> None:
    assert REGISTRY_CONFIG_DIR == "/etc/bomlens-portal/registry"
    assert LEGACY_REGISTRY_CONFIG_DIR == "/etc/trusca/registry"
