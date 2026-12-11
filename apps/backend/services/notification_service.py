# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
In-app notification service — Chore A2.

Pure async DB I/O for the ``/v1/notifications`` and
``/v1/users/me/notification-prefs`` HTTP surfaces. Also exposes a
sync-compatible variant (``create_notification_sync``) used by the
Celery-side dispatcher fan-out, which runs in a sync session scope.

Security contracts:

  - **Tenant isolation** — every read/write is keyed off ``user_id``. The
    service never accepts a "view all" mode. The endpoint layer is a thin
    HTTP adapter; the service is the canonical RBAC site for "this row
    belongs to me".
  - **Existence-hide on cross-user access** — :func:`mark_read` raises
    :class:`NotificationNotFound` whenever the row id does not exist OR
    the row belongs to a different user. The 404 path conveys nothing
    about whether the id is valid.
  - **Idempotent mark-read** — re-marking an already-read row is a no-op
    that returns the row unchanged. The current ``read_at`` timestamp is
    preserved (no clock churn on retries).
  - **Default prefs creation** — :func:`get_or_create_prefs` performs an
    INSERT ... ON CONFLICT DO NOTHING then re-reads the row, so two
    concurrent first-reads cannot both insert. The unique gate is the
    ``user_id`` PK on ``notification_preferences``.

Audit:
  - Mutations on ``notifications`` and ``notification_preferences`` are
    captured by the SQLAlchemy ``before_flush`` listener in
    :mod:`core.audit` (no manual emit). Notifications are domain rows,
    not auth events — the listener picks them up like any other table.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from models import Notification, NotificationPreferences

log = structlog.get_logger("notifications.service")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class NotificationError(Exception):
    """Base class for notification service errors. Carries an HTTP status."""

    status_code: int = 400
    title: str = "Notification Error"


class NotificationNotFound(NotificationError):
    """404 — row does not exist OR belongs to a different user."""

    status_code = 404
    title = "Notification Not Found"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _clamp_page(page: int, page_size: int) -> tuple[int, int]:
    """Mirror the API Key service convention for pagination clamping."""
    page = max(page, 1)
    page_size = max(min(page_size, 200), 1)
    return page, page_size


# ---------------------------------------------------------------------------
# list_notifications
# ---------------------------------------------------------------------------


async def list_notifications(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    unread_only: bool = False,
    page: int = 1,
    page_size: int = 20,
) -> tuple[list[Notification], int, int]:
    """Return (rows, total, unread_count) for the given user.

    ``total`` is the row count under the current ``unread_only`` filter;
    ``unread_count`` is the user's GLOBAL unread count (independent of the
    page filter) so the SPA can render the bell badge from a single
    response. Two separate counts let the drawer say
    "Showing 50 of 87 unread" while the bell still says "12 unread today".
    """
    page, page_size = _clamp_page(page, page_size)

    base = select(Notification).where(Notification.user_id == user_id)
    count_base = (
        select(func.count())
        .select_from(Notification)
        .where(Notification.user_id == user_id)
    )

    if unread_only:
        base = base.where(Notification.read_at.is_(None))
        count_base = count_base.where(Notification.read_at.is_(None))

    total = int((await session.execute(count_base)).scalar_one())

    # Always recompute the global unread_count — the caller may be filtering
    # by ``unread_only=False`` and still want the badge value.
    unread_stmt = (
        select(func.count())
        .select_from(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
    )
    unread_count = int((await session.execute(unread_stmt)).scalar_one())

    rows_stmt = (
        base.order_by(Notification.created_at.desc(), Notification.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = list((await session.execute(rows_stmt)).scalars().all())

    return rows, total, unread_count


# ---------------------------------------------------------------------------
# count_unread
# ---------------------------------------------------------------------------


async def count_unread(session: AsyncSession, *, user_id: uuid.UUID) -> int:
    """Return the unread notification count for the given user."""
    stmt = (
        select(func.count())
        .select_from(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
    )
    return int((await session.execute(stmt)).scalar_one())


# ---------------------------------------------------------------------------
# mark_read / mark_all_read
# ---------------------------------------------------------------------------


async def mark_read(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    notification_id: uuid.UUID,
) -> Notification:
    """Mark a single notification as read. Idempotent.

    Raises :class:`NotificationNotFound` when the row does not exist OR
    belongs to a different user — same response shape so a caller cannot
    probe row ownership across users.
    """
    stmt = select(Notification).where(Notification.id == notification_id)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None or row.user_id != user_id:
        # Existence-hide: identical 404 for "missing" vs "not yours".
        raise NotificationNotFound(f"notification {notification_id} not found")

    if row.read_at is None:
        row.read_at = _now()
        await session.commit()
        await session.refresh(row)
    return row


async def mark_all_read(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
) -> int:
    """Mark every unread notification for the user as read.

    Returns the number of rows actually flipped (already-read rows are
    not touched, so the count never exceeds the user's unread count at
    call time).
    """
    now = _now()
    stmt = (
        update(Notification)
        .where(
            Notification.user_id == user_id,
            Notification.read_at.is_(None),
        )
        .values(read_at=now)
        .execution_options(synchronize_session=False)
    )
    result = await session.execute(stmt)
    await session.commit()
    return int(result.rowcount or 0)


# ---------------------------------------------------------------------------
# Preferences
# ---------------------------------------------------------------------------


_PREFS_DEFAULTS: dict[str, bool] = {
    "email_enabled": True,
    "slack_enabled": False,
    "teams_enabled": False,
    "in_app_enabled": True,
}


async def get_or_create_prefs(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
) -> NotificationPreferences:
    """Return the user's prefs row, inserting defaults on first read.

    Concurrency: two parallel "first read" calls for the same user race
    on the INSERT — we use ``ON CONFLICT (user_id) DO NOTHING`` so the
    loser silently re-reads instead of raising IntegrityError.
    """
    stmt = select(NotificationPreferences).where(
        NotificationPreferences.user_id == user_id
    )
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is not None:
        return row

    insert_stmt = (
        pg_insert(NotificationPreferences)
        .values(user_id=user_id, **_PREFS_DEFAULTS)
        .on_conflict_do_nothing(index_elements=["user_id"])
    )
    await session.execute(insert_stmt)
    await session.commit()

    row = (await session.execute(stmt)).scalar_one()
    return row


async def update_prefs(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    email_enabled: bool,
    slack_enabled: bool,
    teams_enabled: bool,
    in_app_enabled: bool,
) -> NotificationPreferences:
    """Full-row update of the user's prefs. Creates the row if missing."""
    # Ensure the row exists.
    await get_or_create_prefs(session, user_id=user_id)

    stmt = (
        update(NotificationPreferences)
        .where(NotificationPreferences.user_id == user_id)
        .values(
            email_enabled=email_enabled,
            slack_enabled=slack_enabled,
            teams_enabled=teams_enabled,
            in_app_enabled=in_app_enabled,
            updated_at=_now(),
        )
        .execution_options(synchronize_session=False)
    )
    await session.execute(stmt)
    await session.commit()

    row = (
        await session.execute(
            select(NotificationPreferences).where(
                NotificationPreferences.user_id == user_id
            )
        )
    ).scalar_one()
    return row


# ---------------------------------------------------------------------------
# create_notification — async (tests + future async callers)
# ---------------------------------------------------------------------------


async def create_notification(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    kind: str,
    title: str,
    body: str,
    link: str | None = None,
    target_table: str | None = None,
    target_id: uuid.UUID | None = None,
    message_key: str | None = None,
    params: dict[str, Any] | None = None,
) -> Notification:
    """Insert an in-app notification row for ``user_id`` and return it.

    The function does NOT consult preferences — the dispatcher fan-out
    (Celery side) is responsible for skipping the call when
    ``in_app_enabled=False``. Keeping the gate in one place avoids a
    "should we have written this row?" decision being smeared across
    multiple call sites.

    ``message_key`` + ``params`` let the SPA render the message in the
    reader's language; ``title``/``body`` remain the English rendering and
    the fallback. Both pass through :func:`_message_fields`, which drops a
    malformed key or value rather than refusing the row.
    """
    row = Notification(
        user_id=user_id,
        kind=kind,
        title=_truncate(title, 256),
        body=_truncate(body, 1024),
        link=_safe_link(link),
        target_table=target_table,
        target_id=target_id,
        **_message_fields(message_key, params),
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    log.info(
        "notification.created",
        user_id=str(user_id),
        notification_id=str(row.id),
        kind=kind,
    )
    return row


# ---------------------------------------------------------------------------
# Sync variants — used by the Celery dispatcher fan-out
# ---------------------------------------------------------------------------


def get_prefs_sync(
    session: Session,
    *,
    user_id: uuid.UUID,
) -> NotificationPreferences:
    """Sync analogue of :func:`get_or_create_prefs` for Celery callers."""
    stmt = select(NotificationPreferences).where(
        NotificationPreferences.user_id == user_id
    )
    row = session.execute(stmt).scalar_one_or_none()
    if row is not None:
        return row
    insert_stmt = (
        pg_insert(NotificationPreferences)
        .values(user_id=user_id, **_PREFS_DEFAULTS)
        .on_conflict_do_nothing(index_elements=["user_id"])
    )
    session.execute(insert_stmt)
    session.commit()
    return session.execute(stmt).scalar_one()


def create_notification_sync(
    session: Session,
    *,
    user_id: uuid.UUID,
    kind: str,
    title: str,
    body: str,
    link: str | None = None,
    target_table: str | None = None,
    target_id: uuid.UUID | None = None,
    message_key: str | None = None,
    params: dict[str, Any] | None = None,
) -> Notification:
    """Sync analogue of :func:`create_notification` for Celery callers."""
    row = Notification(
        user_id=user_id,
        kind=kind,
        title=_truncate(title, 256),
        body=_truncate(body, 1024),
        link=_safe_link(link),
        target_table=target_table,
        target_id=target_id,
        **_message_fields(message_key, params),
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    log.info(
        "notification.created_sync",
        user_id=str(user_id),
        notification_id=str(row.id),
        kind=kind,
    )
    return row


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _truncate(value: str, max_len: int) -> str:
    """Defensive truncation — the DB column has the same cap, but defending
    in code lets us emit a single notification (truncated) rather than a
    failed INSERT that throws away the whole context.
    """
    if len(value) <= max_len:
        return value
    # Reserve 1 char for the ellipsis so we never hit the column cap.
    return value[: max_len - 1] + "…"


# Message key + params (migration 0094).
# The SPA looks the key up in its catalog (``messages.<key>``) and
# interpolates ``params`` into the translated text. The key is held to a
# plain identifier so it can never walk into another part of the catalog
# (i18next treats ``.`` as a path separator). Params are flat scalars: the
# catalog interpolates them as text, so a nested structure would only ever
# render as ``[object Object]``. Anything outside these rules is dropped
# with a warning rather than failing the insert, the same fail-safe choice
# as ``link`` below: the English ``title``/``body`` still reach the reader.
_MESSAGE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
# i18next reads these names from its options object as lookup controls
# (language, namespace, context), so a param with one of them would change
# which text is shown rather than fill a placeholder. The client drops the
# same names (notificationText.ts).
_RESERVED_PARAM_NAMES = frozenset(
    {"lng", "lngs", "ns", "context", "ordinal", "replace", "interpolation", "defaultvalue"}
)
_MAX_PARAMS = 16
_MAX_PARAM_STR = 512


def _clean_params(params: dict[str, Any] | None) -> dict[str, Any] | None:
    """Keep the well-formed scalar entries of ``params``; ``None`` if none."""
    if not params or not isinstance(params, dict):
        return None
    cleaned: dict[str, Any] = {}
    for name, value in params.items():
        if len(cleaned) >= _MAX_PARAMS:
            log.warning("notification.params_truncated", kept=_MAX_PARAMS)
            break
        if (
            not isinstance(name, str)
            or not _PARAM_NAME_RE.fullmatch(name)
            or name in _RESERVED_PARAM_NAMES
        ):
            log.warning("notification.param_name_rejected", name=str(name)[:40])
            continue
        if isinstance(value, bool) or value is None:
            cleaned[name] = value
        elif isinstance(value, int | float):
            cleaned[name] = value
        elif isinstance(value, str):
            cleaned[name] = _truncate(value, _MAX_PARAM_STR)
        else:
            log.warning("notification.param_value_rejected", name=name)
    return cleaned or None


def _message_fields(
    message_key: str | None, params: dict[str, Any] | None
) -> dict[str, Any]:
    """Validated ``message_key`` / ``params`` column values for a new row.

    A key that is not a plain identifier is dropped together with its
    params: params without a key have nothing to render them.
    """
    if message_key is None:
        return {"message_key": None, "params": None}
    if not isinstance(message_key, str) or not _MESSAGE_KEY_RE.fullmatch(message_key):
        log.warning("notification.message_key_rejected", key=str(message_key)[:80])
        return {"message_key": None, "params": None}
    return {"message_key": message_key, "params": _clean_params(params)}


# Marathon bundle 4 (S / L1) — Notification.link safe-URL allow-list.
# The SPA renders this value into an ``<a href>`` so anything here that
# would let an attacker route a click to ``javascript:``, ``data:``, an
# off-domain ``//evil.com``, or sneak in CRLF / NUL is a stored-XSS or
# open-redirect primitive.
#
# Policy: only same-origin paths beginning with a single ``/`` and not
# starting with ``//`` (which browsers treat as protocol-relative) or
# ``/\\`` (which some old IE / WebKit versions parse as protocol-
# relative). Reject anything containing CRLF / NUL / control bytes /
# backslashes outright. ``#`` fragments stay rejected everywhere.
# Any rejected value becomes ``None`` (the row is still inserted but
# the SPA renders it as plain text — fail-safe rather than fail-loud,
# since notifications are best-effort and we don't want a malformed
# link to block the alert from reaching the user).
#
# Query strings (X1 step 2 amendment — REQUIRES security review sign-off):
# the original Medium follow-up rejected ``?`` outright to defeat
# open-redirect primitives (``?return_to=//evil``, ``?next=javascript:...``).
# X1's SLA alert needs a filter deep link (``?tab=vulnerabilities&sla=
# overdue``) and the approvals alert has ALWAYS built ``/approvals?id=…``
# (silently degraded to NULL under the blanket ban). Instead of the blanket
# ban we now allow a query component restricted to the charset
# ``[A-Za-z0-9_=&-]`` — no ``/`` ``:`` ``.`` ``%`` — which makes every known
# redirect/scheme payload INEXPRESSIBLE inside the QUERY: ``//evil`` needs
# slashes, ``javascript:`` needs a colon, ``evil.example.com`` needs dots,
# and ``%2F%2F`` percent-smuggling needs ``%``. Every pre-amendment
# adversarial case in tests/unit/services/test_notification_link_validator.py
# is still rejected verbatim; the suite adds query-shaped attack cases.
#
# Scope of that guarantee (security review, X1 step 2): the ``%``/``.``/
# ``:`` exclusions apply to the query component ONLY — the PATH component
# has always accepted them (``/p/%2F%2Fevil`` passes today, as before this
# amendment). That is acceptable under the CONSUMPTION CONTRACT this
# validator is allowed to assume: a notification ``link`` is consumed
# exclusively by the SPA's React Router ``navigate(item.link)``
# (NotificationsPage) — a same-origin ``history.pushState``, never an
# ``<a href>``, ``window.location`` sink or an outbound e-mail body. Anyone
# adding a new consumer of ``link`` MUST revisit this validator first; a
# unit test pins the path-side acceptance so a tightening is a conscious
# decision, not a silent behavior drift.
_LINK_SAFE_RE = re.compile(
    r"^/(?![/\\])[^\x00-\x1f\x7f\\?#]*(\?[A-Za-z0-9_=&-]*)?$"
)


def _validate_link(link: str | None) -> str | None:
    """Return ``link`` if same-origin safe (path + allowlisted query); else ``None``."""
    if link is None:
        return None
    if not isinstance(link, str):
        return None
    candidate = link.strip()
    if not candidate or not _LINK_SAFE_RE.fullmatch(candidate):
        log.warning("notification.link_rejected", link=link[:120])
        return None
    # Defence-in-depth: reject literal ``..`` segments. The regex blocks
    # ``//`` and ``/\\`` but ``/foo/../etc/passwd`` is path-syntactically
    # legal and would resolve outside the SPA's intended surface. We
    # don't walk the FS — just reject any segment that equals ``..``.
    parts = [p for p in candidate.split("/") if p]
    if any(p == ".." for p in parts):
        log.warning("notification.link_traversal_rejected", link=link[:120])
        return None
    return candidate


def _safe_link(link: str | None) -> str | None:
    """Compose ``_validate_link`` with the same 512-char truncation cap.

    Returns None when the link is rejected (the SPA then renders the
    alert as plain text — fail-safe).
    """
    cleaned = _validate_link(link)
    if cleaned is None:
        return None
    return _truncate(cleaned, 512)


def prefs_to_dict(prefs: NotificationPreferences) -> dict[str, Any]:
    """Stable serialization helper used by the API + dispatcher fan-out."""
    return {
        "email_enabled": bool(prefs.email_enabled),
        "slack_enabled": bool(prefs.slack_enabled),
        "teams_enabled": bool(prefs.teams_enabled),
        "in_app_enabled": bool(prefs.in_app_enabled),
    }


__all__ = [
    "NotificationError",
    "NotificationNotFound",
    "count_unread",
    "create_notification",
    "create_notification_sync",
    "get_or_create_prefs",
    "get_prefs_sync",
    "list_notifications",
    "mark_all_read",
    "mark_read",
    "prefs_to_dict",
    "update_prefs",
]
