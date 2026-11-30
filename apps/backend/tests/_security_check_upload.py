"""Shared harness for the SARIF upload boundary tests.

The router is deliberately not registered in the application yet, so these
tests mount it on their own app with the same exception handlers and the
request-id and audit-context middlewares.

``build_body`` writes the multipart bytes by hand because part ORDER is part
of the contract, and ``BodyProbe`` streams them so a test can tell whether the
server asked for the body at all.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, Response
from limits.storage import MemoryStorage
from limits.strategies import FixedWindowRateLimiter
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from api.v1.security_checks import router
from core.errors import install_exception_handlers
from core.middleware import AuditContextMiddleware, RequestIDMiddleware
from core.ratelimit import limiter
from core.security import (
    TOKEN_TYPE_ACCESS,
    CurrentUser,
    create_access_token,
    decode_token,
)
from models import (
    APIKey,
    ProjectSecurityCheckBaselineKey,
    SecurityCheckRun,
    SecurityCheckUploadRejection,
    User,
)
from services.api_key_service import issue_api_key, parse_bearer

BOUNDARY = "sarif-test-boundary"
PROBLEMS = "https://trustedoss.dev/problems/security-check-"

SARIF = json.dumps(
    {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t"}}, "results": []}]}
).encode()


def build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(AuditContextMiddleware)
    app.add_middleware(RequestIDMiddleware)
    install_exception_handlers(app)
    app.include_router(router)
    return app


@asynccontextmanager
async def upload_client() -> AsyncIterator[tuple[AsyncClient, FastAPI]]:
    app = build_app()
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client, app
    finally:
        engine = getattr(app.state, "engine", None)
        if engine is not None:
            await engine.dispose()


def field_part(name: str, value: str | bytes) -> bytes:
    data = value.encode() if isinstance(value, str) else value
    head = f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
    return head.encode() + data + b"\r\n"


def file_part(
    data: bytes,
    *,
    name: str = "sarif",
    content_type: str | None = "application/sarif+json",
    filename: str = "r.sarif",
) -> bytes:
    head = (
        f"--{BOUNDARY}\r\nContent-Disposition: form-data; "
        f'name="{name}"; filename="{filename}"\r\n'
    )
    if content_type is not None:
        head += f"Content-Type: {content_type}\r\n"
    return head.encode() + b"\r\n" + data + b"\r\n"


CLOSING = f"--{BOUNDARY}--\r\n".encode()


def build_body(
    fields: Sequence[tuple[str, str]] | dict[str, str] | None = None,
    document: bytes = SARIF,
    *,
    content_type: str | None = "application/sarif+json",
) -> bytes:
    if fields is None:
        fields = {"check_type": "sast"}
    pairs = list(fields.items()) if isinstance(fields, dict) else list(fields)
    body = b"".join(field_part(n, v) for n, v in pairs)
    return body + file_part(document, content_type=content_type) + CLOSING


@dataclass
class BodyProbe:
    """A streamed request body that remembers whether anybody read it."""

    body: bytes
    chunk: int = 1024
    served: int = 0
    #: Awaited once, just before the first chunk: "while the body arrives".
    on_start: Callable[[], Awaitable[None]] | None = None
    errors: list[BaseException] = field(default_factory=list)

    async def stream(self) -> AsyncIterator[bytes]:
        if self.on_start is not None:
            try:
                await self.on_start()
            except BaseException as exc:
                self.errors.append(exc)
                raise
        for start in range(0, len(self.body), self.chunk):
            piece = self.body[start : start + self.chunk]
            self.served += len(piece)
            yield piece


def multipart_headers(token: str | None) -> dict[str, str]:
    headers = {"content-type": f"multipart/form-data; boundary={BOUNDARY}"}
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    return headers


def upload_url(project_id: uuid.UUID) -> str:
    return f"/v1/projects/{project_id}/security-checks/sarif"


async def post_upload(
    client: AsyncClient,
    project_id: uuid.UUID,
    token: str | None,
    probe: BodyProbe | None = None,
    *,
    headers: dict[str, str] | None = None,
    **body_kwargs: Any,
) -> Response:
    probe = probe or BodyProbe(build_body(**body_kwargs))
    merged = multipart_headers(token)
    merged.update(headers or {})
    return await client.post(upload_url(project_id), content=probe.stream(), headers=merged)


def jwt_for(user: User) -> str:
    return create_access_token(
        subject=str(user.id), role="super_admin" if user.is_superuser else None
    )


async def issue_key(
    factory: async_sessionmaker[Any],
    *,
    issuer: User,
    issuer_role: str = "group_admin",
    scope: str = "project",
    team_id: uuid.UUID | None = None,
    project_id: uuid.UUID | None = None,
    breadth: str = "read_write",
) -> tuple[uuid.UUID, str]:
    """Issue a real key. The issuing actor is an in-memory super admin, so the
    stored ``created_by_user_id`` is ``issuer`` whatever the issuer may do now;
    what the key can reach is decided at use time from the issuer's rows."""
    async with factory() as session:
        actor = CurrentUser(
            id=issuer.id,
            email=issuer.email,
            role="super_admin",
            is_superuser=True,
        )
        row, plaintext = await issue_api_key(
            session,
            actor,
            name="ci",
            scope=scope,
            team_id=team_id if scope == "team" else None,
            project_id=project_id if scope == "project" else None,
            permission_breadth=breadth,
        )
        return row.id, plaintext


async def designate(
    factory: async_sessionmaker[Any],
    *,
    project_id: uuid.UUID,
    api_key_id: uuid.UUID,
    check_type: str = "sast",
    revoked: bool = False,
) -> uuid.UUID:
    from datetime import UTC, datetime

    async with factory() as session:
        row = ProjectSecurityCheckBaselineKey(
            project_id=project_id,
            check_type=check_type,
            api_key_id=api_key_id,
            declared_default_branch=True,
            declared_full_scope=True,
            declared_unfiltered=True,
            key_kind="group_admin_issued",
            revoked_at=datetime.now(tz=UTC) if revoked else None,
            revoke_reason="manual" if revoked else None,
        )
        session.add(row)
        await session.commit()
        return row.id


async def runs_of(
    factory: async_sessionmaker[AsyncSession], project_id: uuid.UUID
) -> list[SecurityCheckRun]:
    """Committed rows, read from a session that saw none of the writes."""
    async with factory() as session:
        result = await session.execute(
            select(SecurityCheckRun)
            .where(SecurityCheckRun.project_id == project_id)
            .order_by(SecurityCheckRun.received_at)
        )
        return list(result.scalars())


async def rejections_of(
    factory: async_sessionmaker[AsyncSession],
    *,
    api_key_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
) -> list[SecurityCheckUploadRejection]:
    assert (api_key_id is None) != (user_id is None)
    column = (
        SecurityCheckUploadRejection.api_key_id
        if api_key_id is not None
        else SecurityCheckUploadRejection.user_id
    )
    async with factory() as session:
        result = await session.execute(
            select(SecurityCheckUploadRejection)
            .where(column == (api_key_id or user_id))
            .order_by(SecurityCheckUploadRejection.status_code)
        )
        return list(result.scalars())


async def principal_id_of(
    factory: async_sessionmaker[AsyncSession], token: str | None
) -> uuid.UUID:
    """The ``run_key_principal`` an upload with this credential would store."""
    if token is not None:
        parsed = parse_bearer(token)
        if parsed is not None:
            async with factory() as session:
                found = await session.scalar(
                    select(APIKey.id).where(APIKey.key_prefix == parsed[0])
                )
            if found is not None:
                return found
        elif token.count(".") == 2:
            claims = decode_token(token, expected_type=TOKEN_TYPE_ACCESS)
            return uuid.UUID(claims["sub"])
    return uuid.uuid4()


async def seed_run(
    factory: async_sessionmaker[AsyncSession],
    *,
    project_id: uuid.UUID,
    principal: uuid.UUID,
    run_key: str | None,
    status: str = "queued",
    failure_code: str = "document_invalid",
) -> uuid.UUID:
    """A stored upload whose document differs from anything the tests send."""
    async with factory() as session:
        run = SecurityCheckRun(
            project_id=project_id,
            check_type="sast",
            source="sarif_upload",
            run_key=run_key,
            run_key_principal=principal,
            processing_status=status,
            baseline_eligible=None if status in ("queued", "processing") else False,
            baseline_ineligible_reasons=(
                [] if status in ("queued", "processing") else ["processing_failed"]
            ),
            processing_failure_code=failure_code if status == "failed" else None,
            document_sha256="0" * 64,
            document_bytes=1,
        )
        session.add(run)
        await session.commit()
        return run.id


# ---------------------------------------------------------------------------
# Counting without a clock or a neighbour
#
# A test that counts "allowed N times" or "one row with count N" depends on two
# things that are not the code under test.
#
# The limit counters. A fixed window opens at the first hit (not on a clock
# minute) and its Redis key then expires on its own clock. It is also deleted
# by every other pytest process on the same Redis index, because each test
# begins with ``limiter.reset()``, and the app's storage answers "not limited"
# when Redis is slow. Any of the three gives a caller a second budget in the
# middle of a test.
#
# The rejection counters. One row per clock hour of the DATABASE, so requests
# on both sides of an hour boundary make two rows.
# ---------------------------------------------------------------------------


class _StoppedClock:
    def __init__(self, at: float) -> None:
        self._at = at

    def time(self) -> float:
        return self._at


def isolate_limit_counters(monkeypatch: pytest.MonkeyPatch) -> None:
    """Count this test's limit hits where nothing else can touch or expire them.

    The same fixed-window strategy the application uses, over a private
    in-memory store whose clock does not move, so a window opened by this test
    stays open until the test ends. Which strategy and store the application
    itself uses is asserted separately.
    """
    import limits.storage.memory

    monkeypatch.setattr(limits.storage.memory, "time", _StoppedClock(time.time()))
    monkeypatch.setattr(limiter, "_limiter", FixedWindowRateLimiter(MemoryStorage()))


#: Longer than any one of these tests takes, shorter than the 300 s per-test
#: timeout CI runs with.
HOUR_MARGIN_SECONDS = 90.0


async def wait_for_room_in_the_hour(
    factory: async_sessionmaker[AsyncSession], margin_seconds: float = HOUR_MARGIN_SECONDS
) -> None:
    """Return only when the database's current hour has ``margin_seconds`` left.

    Reads the clock the rejection bucket is computed from. Waits at most
    ``margin_seconds`` plus a second, and only in the last stretch of an hour.
    """
    while True:
        async with factory() as session:
            remaining = float(
                await session.scalar(
                    text(
                        "SELECT extract(epoch FROM date_trunc('hour', now(), 'UTC') "
                        "+ interval '1 hour' - now())"
                    )
                )
            )
        if remaining >= margin_seconds:
            return
        await asyncio.sleep(remaining + 1)


async def update_row(
    factory: async_sessionmaker[AsyncSession], model: type[Any], key: uuid.UUID, **values: Any
) -> None:
    async with factory() as session:
        row = await session.get(model, key)
        assert row is not None
        for name, value in values.items():
            setattr(row, name, value)
        await session.commit()


__all__ = [
    "APIKey",
    "BOUNDARY",
    "CLOSING",
    "PROBLEMS",
    "SARIF",
    "BodyProbe",
    "build_app",
    "build_body",
    "designate",
    "field_part",
    "file_part",
    "isolate_limit_counters",
    "issue_key",
    "jwt_for",
    "multipart_headers",
    "post_upload",
    "principal_id_of",
    "seed_run",
    "rejections_of",
    "runs_of",
    "update_row",
    "upload_client",
    "upload_url",
    "wait_for_room_in_the_hour",
]
