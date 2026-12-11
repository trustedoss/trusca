# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Retries on a real worker, through the app's own base task class.

``_EngineIsolatedTask`` overrides ``__call__`` and calls ``super()``. Celery's
tracer pushes the real request and then calls such a ``__call__``, and the
plain ``Task.__call__`` would push a second, empty request on top of it: no id,
``retries`` 0, ``called_directly`` True, and ``autoretry_for`` re-raising
instead of publishing a retry. What prevents that is the stack protection a
worker installs at boot (``celery.app.trace.setup_worker_optimizations``).

Only a real worker shows whether that holds. ``.apply()`` and a bare
``build_tracer`` do not install the protection, so they show the empty request
even though no worker has it.

Needs a Redis broker. The worker consumes a queue of its own.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import redis

from tests._celery_worker import celery_command

BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent
PROBE_TASK = "tests.retry_probe"

pytestmark = pytest.mark.integration

_TIMEOUT_SECONDS = 90.0

# Every task that declares autoretry_for, with arguments that bind to its
# signature. No task calls self.retry itself.
_RETRYING_TASKS: dict[str, tuple[list[Any], dict[str, Any]]] = {
    "trustedoss.send_notification": (["scan_completed", {}, ["slack"]], {}),
    "trustedoss.backup.run": ([], {"kind": "manual"}),
    "trustedoss.post_ticket_event": (["scan_completed", {}], {}),
    "trustedoss.export_audit_log": ([], {}),
    "trustedoss.webhook_capacity_retry": (
        [],
        {
            "delivery_id": "00000000-0000-0000-0000-000000000001",
            "project_id": "00000000-0000-0000-0000-000000000002",
            "metadata": {},
        },
    ),
}


class _Worker:
    def __init__(self, client: Any, key: str, queue: str, log_path: Path) -> None:
        self.client = client
        self.key = key
        self.queue = queue
        self.log_path = log_path

    def events(self, event: str, task_id: str | None = None) -> list[dict[str, Any]]:
        rows = [json.loads(raw) for raw in self.client.lrange(self.key, 0, -1)]
        return [
            row
            for row in rows
            if row["event"] == event and (task_id is None or row["id"] == task_id)
        ]

    def wait_for(self, what: str, ready: Callable[[], bool]) -> None:
        deadline = time.monotonic() + _TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if ready():
                return
            time.sleep(0.2)
        pytest.fail(f"timed out waiting for {what}\n{self.log_path.read_text()[-4000:]}")

    def send(self, name: str, args: list[Any], kwargs: dict[str, Any]) -> str:
        from tasks.celery_app import celery_app

        task_id = str(uuid.uuid4())
        celery_app.send_task(name, args=args, kwargs=kwargs, task_id=task_id, queue=self.queue)
        return task_id


def _start_worker(tmp_path: Path, extra_env: dict[str, str]) -> Iterator[_Worker]:
    url = os.getenv("REDIS_URL")
    if not url:
        pytest.skip("REDIS_URL not set: skip real-worker retry integration")
    suffix = uuid.uuid4().hex
    key = f"test:retry-probe:{suffix}"
    queue = f"test.retry-probe.{suffix}"
    client: Any = redis.Redis.from_url(url, decode_responses=True)
    log_path = tmp_path / "worker.log"
    env = {**os.environ, "RETRY_PROBE_KEY": key, "PYTHONUNBUFFERED": "1"}
    env.pop("DOCKER_HOST", None)
    env.update(extra_env)
    with log_path.open("w") as log_file:
        proc = subprocess.Popen(
            celery_command(
                "-A",
                "tests.integration._retry_probe_app:celery_app",
                "worker",
                "--loglevel=info",
                "--concurrency=1",
                # The pool the Compose files run (Celery's default).
                "--pool=prefork",
                "--without-mingle",
                "--without-gossip",
                "-Q",
                queue,
            ),
            cwd=BACKEND_ROOT,
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        worker = _Worker(client, key, queue, log_path)
        try:
            worker.wait_for(
                "the worker to be ready",
                lambda: any(
                    json.loads(raw)["event"] == "ready" for raw in client.lrange(key, 0, -1)
                ),
            )
            yield worker
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            client.delete(key, queue, f"_kombu.binding.{queue}")
            client.close()


@pytest.fixture(scope="module")
def worker(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Worker]:
    yield from _start_worker(tmp_path_factory.mktemp("retry-worker"), {})


@pytest.fixture
def docker_worker(tmp_path: Path) -> Iterator[_Worker]:
    yield from _start_worker(tmp_path, {"DOCKER_HOST": "tcp://docker-socket-proxy:2375"})


def test_a_retry_chain_counts_up_and_stops_at_max_retries(worker: _Worker) -> None:
    task_id = worker.send(PROBE_TASK, [], {})

    worker.wait_for("the final failure", lambda: bool(worker.events("failed", task_id)))

    runs = worker.events("run", task_id)
    assert [(r["id"], r["retries"], r["called_directly"]) for r in runs] == [
        (task_id, 0, False),
        (task_id, 1, False),
        (task_id, 2, False),
    ]
    assert [p["retries"] for p in worker.events("published", task_id)] == [1, 2]
    assert [f["error"] for f in worker.events("failed", task_id)] == ["ValueError"]


@pytest.mark.parametrize("name", sorted(_RETRYING_TASKS))
def test_each_retrying_task_sees_its_request_and_publishes_a_retry(
    worker: _Worker, name: str
) -> None:
    args, kwargs = _RETRYING_TASKS[name]
    task_id = worker.send(name, args, kwargs)

    worker.wait_for(
        f"{name} to publish a retry or fail",
        lambda: bool(worker.events("published", task_id) or worker.events("failed", task_id)),
    )

    first = worker.events("run", task_id)[:1]
    assert [(r["task"], r["retries"], r["called_directly"]) for r in first] == [(name, 0, False)]
    published = worker.events("published", task_id)[:1]
    assert [(p["task"], p["retries"]) for p in published] == [(name, 1)]


def test_the_retrying_task_list_is_complete() -> None:
    from tasks.celery_app import celery_app
    from tests.unit.test_celery_app import _register_tasks_the_way_a_worker_would

    _register_tasks_the_way_a_worker_would()
    declared = {
        name
        for name, task in celery_app.tasks.items()
        # autoretry keeps the unwrapped function on the task as _orig_run.
        if name.startswith("trustedoss.") and hasattr(task, "_orig_run")
    }
    assert declared == set(_RETRYING_TASKS)


@pytest.mark.parametrize("name", [PROBE_TASK, "trustedoss.send_notification"])
def test_a_refused_task_neither_runs_nor_retries(docker_worker: _Worker, name: str) -> None:
    args, kwargs = _RETRYING_TASKS.get(name, ([], {}))
    task_id = docker_worker.send(name, args, kwargs)

    docker_worker.wait_for(
        "the refusal",
        lambda: bool(
            docker_worker.events("failed", task_id) or docker_worker.events("published", task_id)
        ),
    )

    assert [f["error"] for f in docker_worker.events("failed", task_id)] == ["DockerApiReachable"]
    assert docker_worker.events("run", task_id) == []
    assert docker_worker.events("published", task_id) == []
