"""Variables renamed in 0.27.0 still read their old name for one release.

``renamed_env`` is the one place the fallback lives, and
``portal_instance_id`` is the operator-set variable that goes through it. Each
direction is pinned: the old name is read (with a WARNING naming both) only
while the new one is unset or empty, and the new one wins otherwise, without a
warning.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import structlog
import yaml

from core.config import portal_instance_id, renamed_env

NEW, OLD = "BOMLENS_PORTAL_INSTANCE_ID", "TRUSCA_INSTANCE_ID"


def _deprecations(captured: list[dict[str, object]]) -> list[dict[str, object]]:
    return [e for e in captured if e["event"] == "config.env_var_deprecated"]


def test_the_old_name_is_read_when_the_new_one_is_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(NEW, raising=False)
    monkeypatch.setenv(OLD, "from-the-old-env")

    with structlog.testing.capture_logs() as captured:
        assert portal_instance_id() == "from-the-old-env"

    [warning] = _deprecations(captured)
    assert warning["log_level"] == "warning"
    assert (warning["env_var"], warning["replacement"]) == (OLD, NEW)


def test_an_empty_new_name_reads_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    """Compose passes ``${KEY:-}`` as an empty string, not an unset variable."""
    monkeypatch.setenv(NEW, "  ")
    monkeypatch.setenv(OLD, "from-the-old-env")

    assert renamed_env(NEW, OLD) == "from-the-old-env"


def test_the_new_name_wins_and_does_not_warn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(NEW, "from-the-new-env")
    monkeypatch.setenv(OLD, "from-the-old-env")

    with structlog.testing.capture_logs() as captured:
        assert portal_instance_id() == "from-the-new-env"

    assert _deprecations(captured) == []


def test_neither_set_is_the_default_without_a_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(NEW, raising=False)
    monkeypatch.setenv(OLD, "")

    with structlog.testing.capture_logs() as captured:
        assert portal_instance_id() == "default"

    assert _deprecations(captured) == []


def test_compose_passes_both_names_and_leaves_the_new_one_empty() -> None:
    """A compose default for the new name (``:-default``) would always be set,
    so an ``.env`` that still says ``TRUSCA_INSTANCE_ID`` would be ignored
    without a warning. The worker that runs the reaper must see both names,
    the new one empty unless the operator set it."""
    compose = Path(__file__).resolve().parents[5] / "docker-compose.yml"
    services = yaml.safe_load(compose.read_text(encoding="utf-8"))["services"]
    env = services["worker-engine"]["environment"]

    assert env[NEW] == "${BOMLENS_PORTAL_INSTANCE_ID:-}"
    assert env[OLD] == "${TRUSCA_INSTANCE_ID:-}"
