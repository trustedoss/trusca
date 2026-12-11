# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Auth domain services — registration, login, refresh rotation, logout.

Phase 1 PR #5. The router layer (`api/v1/auth.py`) is intentionally thin: it
only translates HTTP shapes into service calls and turns domain exceptions
into RFC 7807 responses. All DB I/O lives here.

Refresh rotation contract (CLAUDE.md §3):
  - On each /auth/refresh hit we mark the presented token's row as
    revoked_reason='rotated' and insert a new row with parent_jti pointing
    back at the rotated row.
  - If a request presents a token whose row is already revoked (any reason),
    we treat it as reuse: revoke every still-active refresh token for the user
    (revoked_reason='reuse_detected') — not just the ancestry chain, so the live
    descendant session is killed too — and return 401. This is the standard
    "refresh-token reuse detection" pattern from RFC 6819 §5.2.2.3.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import self_registration_enabled
from core.security import (
    TOKEN_TYPE_REFRESH,
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_password_async,
    hash_refresh_token,
    normalize_email,
    verify_password_async,
)
from models import Membership, Organization, RefreshToken, Team, User

log = structlog.get_logger("auth.service")


# H-2 (security review blocker): timing-oracle fix for /auth/login.
#
# Without this, an attacker can probe whether an email exists by measuring the
# response time: the "user not found" branch skipped bcrypt entirely (~0 ms)
# while the "user found, wrong password" branch paid bcrypt cost 12 (~50 ms+).
# We pre-compute a dummy hash at module load and verify against it whenever no
# real user is found, so every branch pays the same bcrypt cost.
#
# Note re: CLAUDE.md rule #11 (no env vars at import time): this is a static
# computation derived from a literal string, not env-derived configuration.
# Allowed.
_DUMMY_BCRYPT_HASH: str = hash_password("dummy-anti-enum")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class AuthError(Exception):
    """Base class for auth-domain errors. Each carries an HTTP status."""

    status_code: int = 400
    title: str = "Auth Error"


class RegistrationClosed(AuthError):
    """The deployment maintains its roster itself.

    404 rather than 403: a form that answers "registration is disabled" is
    still a form telling an outsider the portal is here and who runs it. The
    deployments that close this want the door to look like a wall.
    """

    status_code = 404
    title = "Not Found"


class EmailAlreadyExists(AuthError):
    status_code = 409
    title = "Email Already Registered"


class InvalidCredentials(AuthError):
    status_code = 401
    title = "Invalid Credentials"


class InvalidRefreshToken(AuthError):
    status_code = 401
    title = "Invalid Refresh Token"


class RefreshReuseDetected(AuthError):
    status_code = 401
    title = "Refresh Token Reuse Detected"


class StaleCredential(AuthError):
    """The credential this request acted on stopped being the user's.

    Raised when a password change committed between the moment a path checked
    a credential and the moment it went to write the session. 401 rather than
    409, because from the caller's side the credential they presented is no
    longer valid, which is what 401 means; a conflict code would invite a retry
    of the same rejected credential.
    """

    status_code = 401
    title = "Credential No Longer Valid"


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def _register_creates_team() -> bool:
    """Whether self-registration provisions a personal org + team.

    Without a membership the new user has no ``team_id`` (``/auth/me`` returns
    an empty list) and cannot create projects — the form blocks with a "no
    team" notice. The demo / open-registration model (CLAUDE.md "데모 SaaS:
    가입 시 개인 Team 자동 생성") gives every signup their own space. On-prem
    org deployments that assign teams via an admin can disable this with
    ``AUTH_REGISTER_CREATES_TEAM=false``.
    """
    return os.getenv("AUTH_REGISTER_CREATES_TEAM", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


async def register_user(
    session: AsyncSession,
    *,
    email: str,
    password: str,
    full_name: str | None,
) -> User:
    """Create a new user. Raises EmailAlreadyExists on duplicate email.

    When ``AUTH_REGISTER_CREATES_TEAM`` is enabled (default) the user also gets
    a personal Organization + Team and a ``team_admin`` Membership so they can
    create projects immediately after signing up.

    Refused entirely when the deployment has closed self-registration. The
    check is here rather than only at the route because this is the function
    that creates the account, and a deployment that has decided its roster is
    maintained by administrators has decided it for every caller.
    """
    if not self_registration_enabled():
        raise RegistrationClosed("this deployment does not accept sign-ups")

    normalized_email = normalize_email(email)

    user = User(
        email=normalized_email,
        # Bcrypt is CPU-bound and registration is public. Keep the request
        # coroutine responsive while the route-level IP limiter bounds how
        # many hashes an unauthenticated caller can make us perform.
        hashed_password=await hash_password_async(password),
        full_name=full_name,
        is_active=True,
        is_superuser=False,
        is_verified=False,
    )
    session.add(user)
    try:
        # Flush (not commit) so we hold user.id for the personal team while the
        # whole signup stays in one transaction — a failed team provision must
        # roll the user back too.
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise EmailAlreadyExists(f"email already registered: {normalized_email}") from exc

    if _register_creates_team():
        suffix = user.id.hex[:12]
        # is_personal=True: security review, self-resource-validation-plan-
        # 2026-08-30.md §6-5. Lets admin_team_service._pick_default_org tell
        # this apart from a platform-provisioned shared org and refuse to
        # auto-attach a new admin-created team to it.
        org = Organization(name=f"Personal org ({suffix})", slug=f"org-{suffix}", is_personal=True)
        session.add(org)
        await session.flush()
        team = Team(
            organization_id=org.id,
            name=f"Personal team ({suffix})",
            slug=f"team-{suffix}",
        )
        session.add(team)
        await session.flush()
        session.add(Membership(user_id=user.id, team_id=team.id, role="group_admin"))

    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise EmailAlreadyExists(f"email already registered: {normalized_email}") from exc

    await session.refresh(user)
    return user


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------


async def authenticate(
    session: AsyncSession,
    *,
    email: str,
    password: str,
) -> User | None:
    """
    Return the User on success, None for any auth failure (no info leak).

    H-2: every branch verifies bcrypt against either the real hash or a
    pre-computed dummy hash so the response time does not reveal whether the
    email exists.
    """
    normalized_email = normalize_email(email)
    result = await session.execute(select(User).where(User.email == normalized_email))
    user = result.scalar_one_or_none()

    hashed = user.hashed_password if user is not None else _DUMMY_BCRYPT_HASH
    # Off the event loop (unit A1), see core.security.verify_password_async.
    password_ok = await verify_password_async(password, hashed)

    # A service account is an identity for automation and has no way to be a
    # person at a login form. It is refused here rather than relying on its
    # unusable password hash: the hash is a second line, and the first should
    # say plainly that this kind of account does not log in. Refused after the
    # bcrypt call so the timing does not separate it from a wrong password.
    if user is not None and user.is_service_account:
        return None

    if user is None or not user.is_active or not password_ok:
        return None
    return user


# ---------------------------------------------------------------------------
# Token issuance
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Serialising session creation against password changes
#
# Revoking "every active refresh token" only covers the rows that exist when
# the revoking statement runs. A path that creates a session reads its inputs,
# then inserts a new row; if a password change commits in between, the sweep
# never had that row as a candidate and the session outlives the change. A row
# lock does not help by itself, because the row being inserted does not exist
# yet to be locked.
#
# So the two sides meet on the user row instead, which both of them touch, and
# every creator takes it before writing. That leaves two orders and closes both:
#
#   creator first  - the change waits, and when its sweep finally runs the new
#                    row is committed and in range.
#   change first   - the creator waits, and on the far side finds the credential
#                    it acted on replaced, so it refuses instead of inserting.
#
# LOCK ORDER: user row first, refresh rows second. Anything touching both must
# keep that order or the two will deadlock, which is why creators go through
# ``lock_user_for_session_write`` rather than writing the SELECT themselves.
# ---------------------------------------------------------------------------


async def _lock_user_row(session: AsyncSession, user_id: uuid.UUID) -> tuple[bool, str | None]:
    """Take the per-user session-write lock. Returns (row exists, stored hash).

    The read happens under the lock, so it reflects whatever a password change
    committed before the lock was granted rather than whatever the caller saw
    earlier.

    The id comes back alongside the hash so the two ways of getting nothing stay
    apart: no such user, and a user whose hash is NULL. ``hashed_password`` is
    NOT NULL today and every signup path fills it (an OAuth signup stores the
    bcrypt of a random string, precisely so the column has a value), so the
    second case does not arise. It is distinguished anyway because if the column
    is ever relaxed, ``None == None`` would read as "unchanged" and wave the
    request through, which is the wrong direction to fail in.
    """
    row = (
        await session.execute(
            select(User.id, User.hashed_password).where(User.id == user_id).with_for_update()
        )
    ).one_or_none()
    if row is None:
        return False, None
    return True, row[1]


async def lock_user_for_session_write(session: AsyncSession, user: User) -> None:
    """Take the lock, then confirm the credential the caller acted on still holds.

    Raises :class:`StaleCredential` if the password was rotated between the
    caller reading the user and this lock being granted. The comparison is on
    the stored hash rather than on a timestamp: no clock is involved, and a
    rotation even to the same password still yields a different bcrypt hash,
    so it cannot miss a change the way comparing times within one second can.
    """
    held_hash = user.hashed_password
    exists, current = await _lock_user_row(session, user.id)

    if not exists:
        # Deleted while we were reading it. Nothing to open a session for.
        raise StaleCredential("user no longer exists")

    if current is None or held_hash is None:
        # Only reachable if the column stops being NOT NULL. Refuse rather than
        # let two absent values compare equal and count as "nothing changed".
        log.warning("session_creation_refused_no_stored_credential", user_id=str(user.id))
        raise StaleCredential("no stored credential to compare against")

    if current != held_hash:
        log.warning("session_creation_refused_stale_credential", user_id=str(user.id))
        raise StaleCredential("the password changed while this request was in flight")


class SecondFactorNotSatisfied(Exception):
    """A session was about to be minted for an account that needs a code.

    Not an error a client sees. It fires when a caller mints a session for an
    account with a second factor without saying the factor was supplied, which
    is a defect in that caller rather than something a person did.
    """


def refuse_session_without_second_factor(user: User, satisfied: bool) -> None:
    """The chokepoint for the second factor.

    Enforcing it in the routes covers the routes that exist. The next thing
    that obtains a session -- an SSO variant, a device-code flow, an
    impersonation tool, a script -- gets no check and nothing fails, which is
    how a control ends up being a comment. The same argument put the
    service-account refusal in ``complete_oauth`` rather than on one of its
    three arrival paths.

    A keyword rather than a lookup, because the answer is not in the row: the
    row says a factor is required, and only the caller knows whether one was
    supplied in this exchange.
    """
    if getattr(user, "mfa_enabled", False) and not satisfied:
        raise SecondFactorNotSatisfied(
            f"refusing to mint a session for user {user.id}: the account "
            "requires a second factor and the caller did not say one was "
            "supplied"
        )


async def issue_token_pair(
    session: AsyncSession,
    *,
    user: User,
    second_factor_satisfied: bool,
) -> tuple[str, str, datetime]:
    """
    Mint an access + refresh pair, persist the refresh row, and return
    (access_token, refresh_token, refresh_expires_at).

    ``second_factor_satisfied`` says whether this exchange supplied the code.
    Required rather than defaulted: a default is a claim every future caller
    makes without noticing.
    """
    refuse_session_without_second_factor(user, second_factor_satisfied)
    await lock_user_for_session_write(session, user)

    access_token = create_access_token(
        subject=str(user.id),
        role="super_admin" if user.is_superuser else None,
    )
    refresh_token, jti, expires_at = create_refresh_token(subject=str(user.id))

    session.add(
        RefreshToken(
            user_id=user.id,
            jti=jti,
            token_hash=hash_refresh_token(refresh_token),
            parent_jti=None,
            expires_at=expires_at,
        )
    )

    # Update last_login_at — also gives the audit listener something to record.
    user.last_login_at = datetime.now(tz=UTC)

    await session.commit()
    return access_token, refresh_token, expires_at


# ---------------------------------------------------------------------------
# Refresh rotation + reuse detection
# ---------------------------------------------------------------------------


async def _revoke_all_active_for_user(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    reason: str,
    now: datetime,
) -> int:
    """Revoke every still-active refresh token for a user (C-1).

    On reuse detection the whole token family is compromised. Our schema links
    tokens only by ``parent_jti`` (a chain), so walking ancestors alone leaves
    the live *descendant* session — the token minted by the legitimate rotation
    that raced the stolen one — still valid (the original C-1 defect: a replayed
    old token was rejected but the current session survived). Revoking every
    active token for the user guarantees that descendant dies and forces re-auth
    on all devices, the RFC 6819 §5.2.2.3 reuse response. Uses the
    ``ix_refresh_tokens_user_revoked`` (user_id, revoked_at) index. Returns the
    number of rows revoked.
    """
    result = await session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now, revoked_reason=reason)
    )
    return result.rowcount or 0


async def rotate_refresh(
    session: AsyncSession,
    *,
    raw_refresh: str,
) -> tuple[str, str, datetime, User]:
    """
    Validate the presented refresh, rotate it, and return a new pair.

    Returns (access_token, new_refresh_token, expires_at, user).

    - Raises InvalidRefreshToken if the JWT is malformed/expired/wrong type.
    - Raises RefreshReuseDetected if the row is already revoked. The whole
      chain (parents + this jti) is marked revoked_reason='reuse_detected'
      and committed before we raise.
    """
    if not raw_refresh:
        raise InvalidRefreshToken("missing refresh token")

    try:
        claims = decode_token(raw_refresh, expected_type=TOKEN_TYPE_REFRESH)
    except (TokenError, ValueError) as exc:
        raise InvalidRefreshToken("invalid refresh token") from exc

    jti = claims.get("jti")
    sub = claims.get("sub")
    if not jti or not sub:
        raise InvalidRefreshToken("malformed refresh token")

    # Take the per-user lock before reading the row. The refresh token is the
    # credential here, so the re-read of ``revoked_at`` below IS the check that
    # it still holds; taking the lock first is what makes that read see a
    # password change that committed, and what makes a change arriving later
    # find this rotation's new row already in range for its sweep. See the
    # LOCK ORDER note above ``_lock_user_row``.
    try:
        subject_id = uuid.UUID(str(sub))
    except (ValueError, AttributeError) as exc:
        raise InvalidRefreshToken("malformed refresh token") from exc
    subject_exists, _ = await _lock_user_row(session, subject_id)
    if not subject_exists:
        raise InvalidRefreshToken("unknown user")

    result = await session.execute(select(RefreshToken).where(RefreshToken.jti == jti))
    row = result.scalar_one_or_none()
    if row is None:
        raise InvalidRefreshToken("unknown refresh token")
    if row.user_id != subject_id:
        # The signed subject and the stored row disagree. We locked the subject,
        # so proceeding would write the row under the wrong lock.
        raise InvalidRefreshToken("refresh token does not match its subject")

    now = datetime.now(tz=UTC)

    # Reuse detection — already revoked. Revoke the user's whole active set so
    # the live descendant session (which the old chain-walk missed) also dies.
    if row.revoked_at is not None:
        revoked = await _revoke_all_active_for_user(
            session, user_id=row.user_id, reason="reuse_detected", now=now
        )
        await session.commit()
        log.warning(
            "refresh_reuse_detected",
            jti=jti,
            user_id=str(row.user_id),
            sessions_revoked=revoked,
        )
        raise RefreshReuseDetected("refresh token already used")

    # Expiration
    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= now:
        row.revoked_at = now
        row.revoked_reason = "expired"
        await session.commit()
        raise InvalidRefreshToken("refresh token expired")

    # Load the user
    user = (await session.execute(select(User).where(User.id == row.user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise InvalidRefreshToken("user inactive")

    # Mark current row revoked, mint new pair pointing back via parent_jti.
    row.revoked_at = now
    row.revoked_reason = "rotated"

    new_access = create_access_token(
        subject=str(user.id),
        role="super_admin" if user.is_superuser else None,
    )
    new_refresh, new_jti, new_expires = create_refresh_token(subject=str(user.id), parent_jti=jti)
    session.add(
        RefreshToken(
            user_id=user.id,
            jti=new_jti,
            token_hash=hash_refresh_token(new_refresh),
            parent_jti=jti,
            expires_at=new_expires,
        )
    )

    await session.commit()
    return new_access, new_refresh, new_expires, user


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------


async def revoke_refresh(
    session: AsyncSession,
    *,
    raw_refresh: str | None,
) -> None:
    """
    Revoke the presented refresh (logout).

    Idempotent — silently no-ops if the cookie is missing or unknown so
    /auth/logout always returns 204 even if called twice.
    """
    if not raw_refresh:
        return
    try:
        claims = decode_token(raw_refresh, expected_type=TOKEN_TYPE_REFRESH)
    except (TokenError, ValueError):
        return

    jti = claims.get("jti")
    if not jti:
        return
    result = await session.execute(select(RefreshToken).where(RefreshToken.jti == jti))
    row = result.scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        await session.commit()
        return
    row.revoked_at = datetime.now(tz=UTC)
    row.revoked_reason = "logout"
    await session.commit()
