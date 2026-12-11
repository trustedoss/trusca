# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Check the caller before FastAPI reads an upload.

FastAPI reads a multipart body before it resolves any dependency. A route marked
with :func:`authorize_before_body` runs its own check first, on a session that is
closed before the body arrives. FastAPI then carries on as usual, so the
dependencies and the service guards judge the caller a second time, after the
body: a credential or a role withdrawn during a long upload does not count.
With ``PERMISSION_CACHE_TTL_SECONDS`` set, a JWT caller's role is subject to
that delay here as everywhere else.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Coroutine
from contextlib import asynccontextmanager
from typing import Any, TypeVar
from uuid import UUID

from fastapi import HTTPException, Request, Response, status
from fastapi.routing import APIRoute
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.types import Message, Receive

from core.db import get_db

#: Raises ``HTTPException`` or returns the refusal; ``None`` lets the body in.
Preflight = Callable[[Request, AsyncSession], Awaitable[Response | None]]

_ATTRIBUTE = "__authorize_before_body__"
#: Multipart boundaries, part headers and small fields on top of the file.
_FRAMING_BYTES = 1024 * 1024

Endpoint = TypeVar("Endpoint", bound=Callable[..., Any])


def authorize_before_body(
    preflight: Preflight, *, max_bytes: Callable[[], int]
) -> Callable[[Endpoint], Endpoint]:
    """Mark an endpoint of an :class:`UploadRoute` router."""

    def mark(endpoint: Endpoint) -> Endpoint:
        setattr(endpoint, _ATTRIBUTE, (preflight, max_bytes))
        return endpoint

    return mark


def _bounded(receive: Receive, limit: int) -> Receive:
    """Stop a body that runs past ``limit``, whatever it declared."""
    received = 0

    async def next_message() -> Message:
        nonlocal received
        message = await receive()
        received += len(message.get("body", b""))
        if received > limit:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="The upload is larger than this endpoint accepts.",
            )
        return message

    return next_message


class UploadRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()
        marked = getattr(self.endpoint, _ATTRIBUTE, None)
        if marked is None:
            return handler
        preflight, max_bytes = marked

        async def authorize_then_handle(request: Request) -> Response:
            async with asynccontextmanager(get_db)(request) as session:
                refusal: Response | None = await preflight(request, session)
            if refusal is not None:
                return refusal
            receive = _bounded(request.receive, max_bytes() + _FRAMING_BYTES)
            return await handler(Request(request.scope, receive))

        return authorize_then_handle


def path_uuid(request: Request, name: str) -> UUID | None:
    """The path parameter as a UUID, or ``None`` for FastAPI to refuse."""
    try:
        return UUID(request.path_params[name])
    except ValueError:
        return None
