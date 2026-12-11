# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Doc oracle for how long a finished scan's log can be downloaded (rule 4).

The user guide's "Downloading the scan log" section states the cleaner's
interval, the ``WORKSPACE_ORPHAN_MAX_AGE_SECONDS`` default and the resulting
window. Each number is derived here from the code: the default from
``core.config.workspace_orphan_max_age_seconds`` with the variable unset, the
interval from the beat schedule entry that runs ``trustedoss.workspace_cleaner``.
The window is at least the max age (the directory's mtime moves when the
task empties it at the end of the scan) and at most the max age plus one
cleaner interval.
"""

from __future__ import annotations

import pathlib
import re
from datetime import timedelta

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
_GUIDE_EN = REPO_ROOT / "docs-site" / "docs" / "user-guide" / "scans.md"
_GUIDE_KO = (
    REPO_ROOT
    / "docs-site"
    / "i18n"
    / "ko"
    / "docusaurus-plugin-content-docs"
    / "current"
    / "user-guide"
    / "scans.md"
)

# Per locale: (cleaner interval in minutes, max-age default in seconds,
# minimum window in minutes, maximum window in minutes).
_PATTERNS = {
    "en": (
        _GUIDE_EN,
        r"cleaner runs every (\d+) minutes",
        r"`WORKSPACE_ORPHAN_MAX_AGE_SECONDS` \(default `(\d+)`\)",
        r"for at least (\d+) minutes and at most about (\d+) minutes after the scan ends",
    ),
    "ko": (
        _GUIDE_KO,
        r"정리 작업은 (\d+)분마다 실행",
        r"`WORKSPACE_ORPHAN_MAX_AGE_SECONDS`\(기본값 `(\d+)`\)",
        r"최소 (\d+)분, 최대 약 (\d+)분 동안 로그를 내려받을 수 있습니다",
    ),
}


def _section(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8")
    start = text.index("{#scan-log-download}")
    end = text.index("\n### ", start)
    return text[start:end]


def _cleaner_interval() -> timedelta:
    from tasks.celery_app import _build_beat_schedule

    entries = [
        entry
        for entry in _build_beat_schedule().values()
        if entry["task"] == "trustedoss.workspace_cleaner"
    ]
    assert len(entries) == 1
    run_every = entries[0]["schedule"].run_every  # type: ignore[attr-defined]
    assert isinstance(run_every, timedelta)
    return run_every


@pytest.mark.parametrize("locale", sorted(_PATTERNS))
def test_guide_states_the_scan_log_window_the_code_gives(
    locale: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.config import workspace_orphan_max_age_seconds

    monkeypatch.delenv("WORKSPACE_ORPHAN_MAX_AGE_SECONDS", raising=False)
    max_age = workspace_orphan_max_age_seconds()
    interval_minutes = _cleaner_interval().total_seconds() / 60

    path, interval_re, default_re, window_re = _PATTERNS[locale]
    section = _section(path)
    interval = re.search(interval_re, section)
    default = re.search(default_re, section)
    window = re.search(window_re, section)
    assert interval and default and window, f"{locale} guide lost a stated number"

    assert int(interval.group(1)) == interval_minutes
    assert int(default.group(1)) == max_age
    assert int(window.group(1)) == max_age / 60
    assert int(window.group(2)) == max_age / 60 + interval_minutes
