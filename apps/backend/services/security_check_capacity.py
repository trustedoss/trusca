# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What one caller, and all callers together, can make an upload hold.

The caller decides how long a body takes and how many it sends at once, and
the rate limit only bounds how many start. These bound the rest:

* a deadline for the whole body and a limit on silence between chunks;
* how many uploads one principal, and this process, may have in progress,
  with part of the process's slots kept for baseline keys;
* a thread pool of its own for the CPU work of parsing;
* another for publishing the processing task, with a limit on how long the
  request waits, so an unreachable broker cannot take the threads that API key
  verification runs on.

All state is per API process. With several workers or pods the effective
ceilings are these times the number of processes; they protect each process,
and a deployment-wide limit belongs to the proxy.
"""

from __future__ import annotations

import asyncio
import threading
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import TypeVar

from core.config import (
    security_check_dispatch_threads,
    security_check_dispatch_wait_seconds,
    security_check_evidence_reserve,
    security_check_max_inflight_per_principal,
    security_check_max_inflight_per_process,
    security_check_parser_threads,
    security_check_upload_deadline_seconds,
    security_check_upload_idle_timeout_seconds,
)
from services.security_check_errors import (
    UploadInFlightLimit,
    UploadServerBusy,
    UploadTooSlow,
)

_T = TypeVar("_T")

_IN_FLIGHT_RETRY_SECONDS = 5
_BUSY_RETRY_SECONDS = 10


class UploadSlots:
    """Counts uploads in progress. Used from the event loop only, so no lock."""

    def __init__(self) -> None:
        self._by_principal: Counter[str] = Counter()
        self._total = 0
        self._general = 0

    @property
    def total(self) -> int:
        return self._total

    def held_by(self, principal: str) -> int:
        return self._by_principal[principal]

    @contextmanager
    def hold(self, principal: str, *, evidence: bool = False) -> Iterator[None]:
        """Take a slot or refuse. The principal's own cap is judged first, so
        429 means "you have too many" and 503 means "the server is full".

        ``evidence`` (a baseline key) may use every slot; other uploads leave
        the reserved part free."""
        if self._by_principal[principal] >= security_check_max_inflight_per_principal():
            raise UploadInFlightLimit(_IN_FLIGHT_RETRY_SECONDS)
        cap = security_check_max_inflight_per_process()
        general_cap = cap - security_check_evidence_reserve(cap)
        if self._total >= cap or (not evidence and self._general >= general_cap):
            raise UploadServerBusy(_BUSY_RETRY_SECONDS)
        self._by_principal[principal] += 1
        self._total += 1
        self._general += not evidence
        try:
            yield
        finally:
            self._total -= 1
            self._general -= not evidence
            self._by_principal[principal] -= 1
            if self._by_principal[principal] <= 0:
                del self._by_principal[principal]


upload_slots = UploadSlots()


async def bounded_chunks(stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    """The body's chunks, giving up on a body that is too slow (408).

    Each wait is limited to the idle timeout and to what is left of the total
    deadline, so neither silence nor a steady trickle can hold a slot open.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + security_check_upload_deadline_seconds()
    idle = security_check_upload_idle_timeout_seconds()
    iterator = stream.__aiter__()
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise UploadTooSlow()
        try:
            async with asyncio.timeout(min(idle, remaining)):
                chunk = await anext(iterator)
        except StopAsyncIteration:
            return
        except TimeoutError as exc:
            raise UploadTooSlow() from exc
        yield chunk


_executor: ThreadPoolExecutor | None = None
_executor_lock = threading.Lock()


def parser_executor() -> ThreadPoolExecutor:
    """Created on first use, so the size is read when the process serves."""
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(
                max_workers=security_check_parser_threads(),
                thread_name_prefix="security-check-parser",
            )
        return _executor


async def run_in_parser(function: Callable[..., _T], *args: object) -> _T:
    return await asyncio.get_running_loop().run_in_executor(parser_executor(), function, *args)


_dispatch_executor: ThreadPoolExecutor | None = None


def dispatch_executor() -> ThreadPoolExecutor:
    global _dispatch_executor
    with _executor_lock:
        if _dispatch_executor is None:
            _dispatch_executor = ThreadPoolExecutor(
                max_workers=security_check_dispatch_threads(),
                thread_name_prefix="security-check-dispatch",
            )
        return _dispatch_executor


async def run_dispatch(function: Callable[..., object], *args: object) -> bool:
    """Run a publish off the event loop. False if it did not finish in time.

    A publish still waiting for a thread is then dropped; one already running
    carries on and may yet succeed. Either way the run is stored.
    """
    future = asyncio.get_running_loop().run_in_executor(dispatch_executor(), function, *args)
    try:
        async with asyncio.timeout(security_check_dispatch_wait_seconds()):
            await future
    except TimeoutError:
        return False
    return True


__all__ = [
    "UploadSlots",
    "bounded_chunks",
    "dispatch_executor",
    "run_dispatch",
    "parser_executor",
    "run_in_parser",
    "upload_slots",
]
