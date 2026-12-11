# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Authentication for the SARIF upload (response order 1 and 2) and the run
status query.

The shared dispatchers answer an invalid credential and a read-only key
without leaving a trace. The upload contract (3.4) wants two of those counted
against the key: a key whose secret verifies but whose issuer is deleted or
deactivated (401), and a read-only key trying to write (403). So this module
runs the same steps as :func:`core.api_key_auth.get_api_key_principal`, in
the same order, and records between them.

Expired, revoked and wrong keys are refused before any of that and are not
recorded: :func:`services.api_key_service.authenticate_api_key` filters them
out before it verifies a secret, on the same timing path as an unknown prefix,
and knowing a prefix must not let anyone write counters against another key.

Every 401 has the same body, whatever the cause.
"""

from __future__ import annotations

import uuid
from dataclasses import replace

import structlog
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_key_auth import (
    assert_breadth_allows,
    bind_api_key_audit_actor,
    get_current_api_key,
    has_malformed_scope,
    synthesize_api_key_principal,
)
from core.db import get_db
from core.security import CurrentUser, _bearer_token, get_optional_current_user
from models import APIKey
from services.api_key_service import parse_bearer
from services.security_check_access import (
    KeyGrant,
    Uploader,
    authorize_upload,
    key_is_live,
    uploader_for_key,
)
from services.security_check_errors import (
    ABOUT_BLANK,
    UploadProjectNotFound,
    UploadRoleInsufficient,
)
from services.security_check_rejections import record_upload_rejection

log = structlog.get_logger("security_check.auth")


def _unauthenticated() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")


async def _uploader_from_key_row(
    request: Request, session: AsyncSession, api_key: APIKey
) -> Uploader:
    """From a verified key row to an uploader, recording the two refusals."""
    grant = KeyGrant.of(api_key)
    malformed = has_malformed_scope(api_key)

    principal = await synthesize_api_key_principal(session, api_key)
    if principal is None or not principal.is_active:
        # A malformed scope row also yields no principal; it is not the
        # issuer's state, so it is not recorded as that.
        if not malformed:
            await record_upload_rejection(
                session,
                api_key_id=grant.id,
                user_id=None,
                project_id=None,
                status_code=status.HTTP_401_UNAUTHORIZED,
                problem_type=ABOUT_BLANK,
            )
        raise _unauthenticated()

    try:
        assert_breadth_allows(request, principal)
    except HTTPException as exc:
        await record_upload_rejection(
            session,
            api_key_id=grant.id,
            user_id=None,
            project_id=None,
            status_code=exc.status_code,
            problem_type=ABOUT_BLANK,
        )
        raise

    bind_api_key_audit_actor(principal)
    return Uploader(user=replace(principal), key=grant)


async def _jwt_user(request: Request, session: AsyncSession) -> CurrentUser:
    user = await get_optional_current_user(request, session)
    if user is None or not user.is_active:
        raise _unauthenticated()
    return user


async def require_security_check_uploader(
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> Uploader:
    """Dependency: a read-write API key or a JWT. Reads no request body."""
    token = _bearer_token(request)
    if token and parse_bearer(token) is not None:
        api_key = await get_current_api_key(request, session)
        if api_key is None:
            raise _unauthenticated()
        return await _uploader_from_key_row(request, session, api_key)
    return Uploader(user=await _jwt_user(request, session))


async def require_security_check_reader(
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> Uploader:
    """Dependency of the status query: an API key or a JWT.

    The same steps as the upload, but nothing is counted: rejection records
    are about uploads only (contract 3.4).
    """
    token = _bearer_token(request)
    if token and parse_bearer(token) is not None:
        api_key = await get_current_api_key(request, session)
        if api_key is None:
            raise _unauthenticated()
        grant = KeyGrant.of(api_key)
        principal = await synthesize_api_key_principal(session, api_key)
        if principal is None or not principal.is_active:
            raise _unauthenticated()
        assert_breadth_allows(request, principal)
        return Uploader(user=replace(principal), key=grant)
    return Uploader(user=await _jwt_user(request, session))


async def reauthenticate_uploader(
    request: Request, session: AsyncSession, uploader: Uploader
) -> Uploader:
    """Judge the credential again once the body has arrived.

    A caller controls how long its body takes, so a key revoked, narrowed or
    orphaned during that time must not still get its upload accepted. The
    secret is not verified a second time: it is the same request.
    """
    # Objects loaded before the body was read would otherwise answer for it.
    session.expunge_all()
    if uploader.key is None:
        return Uploader(user=await _jwt_user(request, session))
    api_key = await session.get(APIKey, uploader.key.id)
    if api_key is None or not key_is_live(api_key):
        raise _unauthenticated()
    return await _uploader_from_key_row(request, session, api_key)


async def still_sees_project(
    request: Request, session: AsyncSession, uploader: Uploader, project_id: uuid.UUID
) -> bool:
    """Whether a refusal counter may still name the project.

    Asked before recording a refusal, because the project was judged visible
    before the body arrived. Unlike :func:`reauthenticate_uploader` this
    records nothing and never raises: the response has already been decided,
    and any doubt (including a failure here) means the project is not named.
    A role that dropped below developer still sees the project.
    """
    try:
        await session.rollback()
        session.expunge_all()
        if uploader.key is None:
            current = Uploader(user=await _jwt_user(request, session))
        else:
            api_key = await session.get(APIKey, uploader.key.id)
            found = None if api_key is None else await uploader_for_key(session, api_key)
            if found is None:
                return False
            current = found
        await authorize_upload(session, current, project_id)
    except UploadRoleInsufficient:
        return True
    except (UploadProjectNotFound, HTTPException):
        return False
    except Exception as exc:  # noqa: BLE001 - bookkeeping must not alter the response
        log.error("security_check.visibility_check_failed", error_type=type(exc).__name__)
        return False
    return True


__all__ = [
    "reauthenticate_uploader",
    "require_security_check_reader",
    "require_security_check_uploader",
    "still_sees_project",
]
