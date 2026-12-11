# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run part of a test in an interpreter that coverage does not trace.

CI runs the unit suite under coverage. A tracer slows Python code several times
over and leaves C code alone, and it allocates while it watches. Ratios of time
or memory measured under it say little about the code, and a sweep over
thousands of documents takes minutes. Such work goes to a child interpreter;
the test keeps the assertion and the threshold.

What the child runs is not counted as covered. Use this only where other tests
cover the same lines.
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

_BACKEND = Path(__file__).resolve().parents[4]
_RESULT = "UNTRACED-RESULT "
_CHILD = (
    "import sys; from tests.unit.integrations.sarif._untraced import child; child(sys.argv[1:])"
)


def untraced(function: Callable[..., Any], *args: str | int | bool) -> Any:
    """``function(*args)`` in a fresh, untraced interpreter.

    ``function`` is module level; its arguments and result are JSON. An
    exception in the child, a failed assertion included, fails the test with
    the child's traceback.
    """
    environment = {k: v for k, v in os.environ.items() if not k.startswith("COV")}
    done = subprocess.run(
        [sys.executable, "-c", _CHILD, function.__module__, function.__name__, json.dumps(args)],
        cwd=_BACKEND,
        env=environment,
        capture_output=True,
        text=True,
        timeout=240,
    )
    for line in done.stdout.splitlines():
        if done.returncode == 0 and line.startswith(_RESULT):
            return json.loads(line[len(_RESULT) :])
    pytest.fail(
        f"{function.__name__}{args} failed in the untraced interpreter "
        f"(exit {done.returncode}):\n{done.stderr[-4000:]}",
        pytrace=False,
    )


def tracer() -> str | None:
    """What is watching this interpreter's execution, if anything."""
    if sys.gettrace() is not None:
        return f"a trace function: {sys.gettrace()!r}"
    if sys.monitoring.get_tool(sys.monitoring.COVERAGE_ID) is not None:
        return "a coverage tool registered with sys.monitoring"
    return None


def child(argv: list[str]) -> None:
    module, name, args = argv
    function = getattr(importlib.import_module(module), name)
    watching = tracer()
    if watching is not None:
        raise SystemExit(f"this interpreter was to run untraced, but has {watching}")
    print(_RESULT + json.dumps(function(*json.loads(args))))
