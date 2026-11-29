"""Values that keep a chart-rendering test on the in-process engine.

The chart defaults to the BomLens engine, which only renders with a
NetworkPolicy and an API server route. A test about something else (autoscalers,
volumes, the check-config Job) pins the in-process engine so that what it asserts
does not depend on the engine's resources.
"""

from __future__ import annotations

INPROCESS_ENGINE_SET = [
    "--set",
    "env.scan.engine=inprocess",
    "--set",
    "env.scan.containerEngine=inprocess",
    "--set",
    "worker.engine.enabled=false",
]
