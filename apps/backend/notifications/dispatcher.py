# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Notification dispatcher — Phase 6 PR #18.

Single entry point that the rest of the backend uses to send a notification.
Callers pass:

  - ``kind``       — one of :class:`NotificationKind` (drives the message
                     builder lookup and the audit-log breadcrumb).
  - ``context``    — a dict of variables consumed by the kind-specific
                     builder (e.g. ``user_email``, ``reset_url``,
                     ``cve_id``, ``project_name``). The dispatcher does NOT
                     interpret these; it forwards them to the builder so
                     each kind can declare its own contract.
  - ``channels``   — list of channel names to deliver to (subset of
                     ``email`` / ``slack`` / ``teams``). The dispatcher
                     iterates the list in order; if a channel raises
                     :class:`NotificationDisabled` the dispatcher records
                     ``status='skipped'`` and moves on without retrying.
  - ``recipients`` — list of email recipients (only consulted by the
                     ``email`` channel). Slack / Teams use the configured
                     webhook URL.

Returns a structured per-channel report::

    {
        "kind": "password_reset",
        "channels": [
            {"channel": "email",  "status": "ok"},
            {"channel": "slack",  "status": "skipped",
             "reason": "Slack not configured"},
        ],
        "delivered_count": 1,
        "skipped_count": 1,
        "failed_count": 0,
        "retryable_failures": False,
    }

The Celery task wrapper (:mod:`tasks.notify`) inspects
``retryable_failures`` to decide whether to bubble
:class:`NotificationDeliveryError` back to Celery's autoretry envelope. If
some channels delivered and only some are transient-failed we still raise
so the task is retried. The task passes a
:class:`notifications.delivery_ledger.DeliveryLedger` for the event, and the
dispatcher skips every unit (a channel, or one email recipient) the ledger
already records as delivered and records each new success as it happens, so
a retry resends only what failed.

Email goes out as one message per recipient over one SMTP connection
(:class:`notifications.email.EmailBatch`). A single message to several
addresses either reaches all of them or has to be resent to all of them;
one per recipient lets a retry reach only the ones that did not get it, and
no recipient sees the others' addresses. A recipient the server rejects
with a 5xx is recorded as failed and not retried.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from enum import Enum
from typing import Any

import structlog

from . import NotificationDeliveryError, NotificationDisabled, NotificationError
from .delivery_ledger import DeliveryLedger, NullLedger, email_unit
from .email import EmailBatch
from .slack import send_slack
from .teams import send_teams

log = structlog.get_logger("notifications.dispatcher")


# ---------------------------------------------------------------------------
# Kinds
# ---------------------------------------------------------------------------


class NotificationKind(str, Enum):
    """Closed set of notification kinds the portal currently emits.

    Adding a kind requires:
      1. A new entry here.
      2. A builder in :data:`_BUILDERS` that turns ``context`` into the
         per-channel payload tuple.
      3. (Optional) a frontend i18n string for the receipt-side rendering.
    """

    NEW_CRITICAL_CVE = "new_critical_cve"
    SCAN_COMPLETED = "scan_completed"
    APPROVAL_STATE_CHANGED = "approval_state_changed"
    USER_DEACTIVATED = "user_deactivated"
    PASSWORD_RESET = "password_reset"  # noqa: S105 — kind name, not a credential
    # S6 (concurrency-scaling-plan-2026-08-22.md §3.2/§4): a Celery queue has
    # stayed over its backlog threshold long enough that it is an operational
    # incident, not a burst. Dispatch-only - deliberately no in-app row (see
    # ``tests/unit/test_catalog_contracts.py``'s ``_DISPATCH_ONLY_KINDS``):
    # this is a deployment-wide capacity signal, not addressed to any one
    # user, so there is no ``user_id`` to fan an inbox row out to.
    QUEUE_BACKLOG_ALERT = "queue_backlog_alert"
    # S7 (concurrency-scaling-plan-2026-08-22.md §3.2/§4): a webhook-
    # triggered scan's automatic capacity retry (``tasks.webhook_capacity_retry``)
    # gave up after its bounded attempt count without capacity ever freeing
    # up. Dispatch-only for the same reason as QUEUE_BACKLOG_ALERT above:
    # nobody triggered this delivery by hand, so there is no ``user_id`` to
    # address an inbox row to.
    WEBHOOK_CAPACITY_RETRY_EXHAUSTED = "webhook_capacity_retry_exhausted"


# Channel name strings used in the public API.
CHANNEL_EMAIL = "email"
CHANNEL_SLACK = "slack"
CHANNEL_TEAMS = "teams"
_KNOWN_CHANNELS = frozenset({CHANNEL_EMAIL, CHANNEL_SLACK, CHANNEL_TEAMS})


# ---------------------------------------------------------------------------
# Per-channel payload builders
# ---------------------------------------------------------------------------


def _ctx_str(context: dict[str, Any], key: str, default: str = "") -> str:
    """Read ``context[key]`` defensively — always return a string.

    Builders should not crash on missing keys; the audit trail captures the
    full ``context`` so the operator can debug a misshapen call upstream.
    """
    value = context.get(key, default)
    if value is None:
        return default
    return str(value)


def _build_password_reset(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return ``(email_kwargs, slack_kwargs, teams_kwargs)`` for password reset."""
    reset_url = _ctx_str(context, "reset_url")
    expires_minutes = _ctx_str(context, "expires_minutes", "60")
    user_email_hint = _ctx_str(context, "user_email_hint", "your account")

    subject = "BomLens Portal - Reset your password"
    body_text = (
        f"A password reset was requested for {user_email_hint}.\n\n"
        f"Open the link below within {expires_minutes} minutes to set a new password:\n\n"
        f"  {reset_url}\n\n"
        "If you did not request this, you can safely ignore this message.\n"
    )
    body_html = (
        "<p>A password reset was requested for <strong>"
        f"{user_email_hint}</strong>.</p>"
        f"<p>Open the link below within {expires_minutes} minutes to set a new"
        " password:</p>"
        f"<p><a href=\"{reset_url}\">{reset_url}</a></p>"
        "<p>If you did not request this, you can safely ignore this message.</p>"
    )

    return (
        {"subject": subject, "body_text": body_text, "body_html": body_html},
        {"text": "A password reset link was issued for a BomLens Portal user."},
        {
            "title": "Password reset requested",
            "text": "A password reset link was issued for a BomLens Portal user.",
        },
    )


def _build_new_critical_cve(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    cve_id = _ctx_str(context, "cve_id", "<unknown>")
    project_name = _ctx_str(context, "project_name", "<unknown project>")
    severity = _ctx_str(context, "severity", "CRITICAL")
    summary = (
        f"[{severity}] {cve_id} found in project {project_name}."
    )
    return (
        {
            "subject": f"BomLens Portal - {severity} CVE in {project_name}",
            "body_text": (
                f"{summary}\n\nReview the project's Vulnerabilities tab for"
                " details and triage."
            ),
        },
        {"text": summary},
        {"title": f"{severity} CVE detected", "text": summary},
    )


def _build_scan_completed(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    project_name = _ctx_str(context, "project_name", "<unknown project>")
    scan_id = _ctx_str(context, "scan_id")
    status = _ctx_str(context, "status", "completed")
    summary = f"Scan {scan_id} for project {project_name} {status}."
    return (
        {
            "subject": f"BomLens Portal - Scan {status}: {project_name}",
            "body_text": summary,
        },
        {"text": summary},
        {"title": f"Scan {status}", "text": summary},
    )


def _build_approval_state_changed(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    component = _ctx_str(context, "component_label", "<component>")
    new_state = _ctx_str(context, "new_state", "updated")
    summary = f"Component approval changed: {component} → {new_state}."
    return (
        {
            "subject": f"BomLens Portal - Approval {new_state}: {component}",
            "body_text": summary,
        },
        {"text": summary},
        {"title": f"Approval {new_state}", "text": summary},
    )


def _build_user_deactivated(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    user_email_hint = _ctx_str(context, "user_email_hint", "<user>")
    summary = f"Account deactivated: {user_email_hint}."
    return (
        {
            "subject": "BomLens Portal - Account deactivated",
            "body_text": summary,
        },
        {"text": summary},
        {"title": "Account deactivated", "text": summary},
    )


def _build_queue_backlog_alert(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """S6: a Celery queue stayed over its backlog threshold long enough to page.

    ``context`` comes from ``tasks.queue_backlog_alert`` - see that module's
    docstring for the full sizing story this message points the operator at.
    """
    queue = _ctx_str(context, "queue", "<unknown queue>")
    backlog = _ctx_str(context, "backlog", "0")
    threshold = _ctx_str(context, "threshold", "0")
    sustained_minutes = _ctx_str(context, "sustained_minutes", "0")
    summary = (
        f"BomLens Portal queue '{queue}' has {backlog} messages waiting "
        f"(threshold {threshold}), sustained for {sustained_minutes} min."
    )
    detail = (
        f"{summary}\n\n"
        "This is a capacity signal, not a crash: the queue is receiving work "
        "faster than the worker pool assigned to it can drain. Scale the "
        "worker service that consumes this queue "
        "(`docker-compose up -d --scale worker-scan=N` for trustedoss.scan, "
        "`--scale worker-default=N` for trustedoss.default; Helm deployments "
        "raise worker.scan.replicaCount / worker.default.replicaCount) or "
        "investigate a stuck worker. See the installation guide's queue "
        "capacity section and the on-call runbook's queue-backlog scenario."
    )
    return (
        {
            "subject": f"BomLens Portal - Queue backlog: {queue}",
            "body_text": detail,
        },
        {"text": summary},
        {"title": "Queue backlog alert", "text": summary},
    )


def _build_webhook_capacity_retry_exhausted(
    context: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """S7: a webhook's automatic capacity retry ran out of attempts.

    ``context`` comes from ``tasks.webhook_capacity_retry._dispatch_exhausted_notification``.
    Deliberately does not name the project by URL/name (only its id) - this
    module has no session to resolve one, and the operator receiving this
    already has the portal open to look the delivery up.
    """
    delivery_id = _ctx_str(context, "delivery_id", "<unknown>")
    project_id = _ctx_str(context, "project_id", "<unknown>")
    reason = _ctx_str(context, "reason", "capacity")
    attempts = _ctx_str(context, "attempts", "0")
    summary = (
        f"BomLens Portal gave up retrying webhook delivery {delivery_id} for project "
        f"{project_id} after {attempts} attempts (still {reason})."
    )
    detail = (
        f"{summary}\n\n"
        "The scan this delivery would have triggered never ran. A manual "
        "redelivery from the Git host still works once capacity frees up - "
        "see the webhooks guide's redelivery section - or scale the "
        "worker-scan service (see the installation guide's queue capacity "
        "section)."
    )
    return (
        {
            "subject": "BomLens Portal - Webhook capacity retry exhausted",
            "body_text": detail,
        },
        {"text": summary},
        {"title": "Webhook capacity retry exhausted", "text": summary},
    )


# Lookup keyed by the ``str`` value of NotificationKind so the Celery task —
# which accepts the kind as a JSON string per CLAUDE.md (no pickle) — can
# resolve it without importing the enum.
_BUilderResult = tuple[dict[str, Any], dict[str, Any], dict[str, Any]]
_BUILDERS: dict[str, Callable[[dict[str, Any]], _BUilderResult]] = {
    NotificationKind.PASSWORD_RESET.value: _build_password_reset,
    NotificationKind.NEW_CRITICAL_CVE.value: _build_new_critical_cve,
    NotificationKind.SCAN_COMPLETED.value: _build_scan_completed,
    NotificationKind.APPROVAL_STATE_CHANGED.value: _build_approval_state_changed,
    NotificationKind.USER_DEACTIVATED.value: _build_user_deactivated,
    NotificationKind.QUEUE_BACKLOG_ALERT.value: _build_queue_backlog_alert,
    NotificationKind.WEBHOOK_CAPACITY_RETRY_EXHAUSTED.value: (
        _build_webhook_capacity_retry_exhausted
    ),
}


# ---------------------------------------------------------------------------
# Per-channel send wrappers
#
# Each wrapper returns ``None`` on success and raises one of the domain
# exceptions in ``notifications.__init__``. The dispatcher's job is to
# classify the outcome into ``ok / skipped / failed`` and aggregate.
# ---------------------------------------------------------------------------


def _open_email_batch(payload: dict[str, Any]) -> Any:
    """One SMTP connection for this event's email. A seam for tests."""
    return EmailBatch(
        subject=payload["subject"],
        body_text=payload["body_text"],
        body_html=payload.get("body_html"),
    )


async def _send_email_per_recipient(
    *,
    recipients: list[str],
    payload: dict[str, Any],
    ledger: DeliveryLedger,
) -> bool:
    """Send one message per recipient over one connection, skipping those the
    ledger has. Returns ``True`` when every recipient was already finished by
    an earlier attempt (nothing was sent now).

    Raises :class:`NotificationDisabled` when there is nobody to send to or
    SMTP is not configured, :class:`NotificationDeliveryError` when any
    recipient failed transiently (so the task retries, and the retry reaches
    only the recipients still missing), and :class:`NotificationError` when
    the only failures are permanent.

    A recipient the server rejects permanently (5xx) is recorded in the
    ledger as finished, like a delivered one: a retry caused by somebody
    else's transient failure must not send to it again.
    """
    unique: list[str] = []
    seen: set[str] = set()
    for recipient in recipients:
        folded = recipient.strip().lower()
        if folded and folded not in seen:
            seen.add(folded)
            unique.append(recipient)
    if not unique:
        # Reported as "skipped, no recipients" rather than "ok".
        raise NotificationDisabled("email channel requested with no recipients")

    pending = [r for r in unique if not ledger.is_done(email_unit(r))]
    if not pending:
        return True

    sent = 0
    transient: list[str] = []
    permanent: list[str] = []
    async with _open_email_batch(payload) as batch:
        for recipient in pending:
            unit = email_unit(recipient)
            try:
                await batch.send_to(recipient)
            except NotificationDisabled:
                raise
            except NotificationDeliveryError as exc:
                transient.append(str(exc))
            except (NotificationError, ValueError) as exc:
                ledger.mark_done(unit)
                permanent.append(str(exc))
            else:
                ledger.mark_done(unit)
                sent += 1

    log.info(
        "notification_email_recipients",
        total=len(unique),
        sent=sent,
        already_finished=len(unique) - len(pending),
        transient_failures=len(transient),
        permanent_failures=len(permanent),
    )
    if transient:
        raise NotificationDeliveryError(
            f"{len(transient)} of {len(unique)} email recipients failed: {transient[0]}"
        )
    if permanent:
        raise NotificationError(
            f"{len(permanent)} of {len(unique)} email recipients failed: {permanent[0]}"
        )
    return False


async def _send_slack_channel(*, payload: dict[str, Any]) -> None:
    await send_slack(text=payload["text"], blocks=payload.get("blocks"))


async def _send_teams_channel(*, payload: dict[str, Any]) -> None:
    await send_teams(title=payload["title"], text=payload["text"])


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


async def dispatch(
    *,
    kind: NotificationKind | str,
    context: dict[str, Any],
    channels: list[str],
    recipients: list[str] | None = None,
    ledger: DeliveryLedger | None = None,
) -> dict[str, Any]:
    """Build per-channel payloads and deliver to each requested channel.

    ``ledger`` records which units of this event were already delivered by
    an earlier attempt; those are skipped and reported as ``ok`` with
    ``already_delivered``. Without one every unit is attempted.

    Returns a structured report (see module docstring). Raises
    :class:`NotificationDeliveryError` ONLY when at least one channel
    suffered a transient failure — Celery uses this as the retry signal.

    The dispatcher does NOT raise on permanent failures (4xx) or skips
    (channel not configured). Those are recorded in the report and the
    caller decides whether to surface them.
    """
    kind_str = kind.value if isinstance(kind, NotificationKind) else str(kind)
    builder = _BUILDERS.get(kind_str)
    if builder is None:
        # H-5 defensive: a producer may dispatch a kind that has no external
        # builder (e.g. an in-app-only kind such as license_violation). Skip the
        # external fan-out and report it rather than raising — a crash here would
        # fail the whole Celery task (and lose any in-app row it also writes).
        log.warning("notification_kind_no_builder", kind=kind_str)
        return {
            "kind": kind_str,
            "channels": [
                {"channel": c, "status": "skipped", "reason": "no_builder_for_kind"}
                for c in channels
            ],
            "delivered_count": 0,
            "skipped_count": len(channels),
            "failed_count": 0,
            "retryable_failures": False,
        }

    # Validate channel set up front so a typo never silently no-ops.
    unknown = [c for c in channels if c not in _KNOWN_CHANNELS]
    if unknown:
        raise ValueError(f"unknown channels: {unknown}")

    email_payload, slack_payload, teams_payload = builder(context)
    recipient_list = list(recipients or [])

    results: list[dict[str, Any]] = []
    delivered = 0
    skipped = 0
    failed = 0
    retryable = False

    # Channel name -> coroutine factory. The factory captures the per-channel
    # payload so the dispatch loop only worries about the kind/status mapping.
    record: DeliveryLedger = ledger if ledger is not None else NullLedger()
    channel_runners: dict[str, Callable[[], Awaitable[bool | None]]] = {
        CHANNEL_EMAIL: lambda: _send_email_per_recipient(
            recipients=recipient_list, payload=email_payload, ledger=record
        ),
        CHANNEL_SLACK: lambda: _send_slack_channel(payload=slack_payload),
        CHANNEL_TEAMS: lambda: _send_teams_channel(payload=teams_payload),
    }

    for channel in channels:
        runner = channel_runners[channel]
        # Email is recorded per recipient inside its runner; the other
        # channels are one unit each.
        if channel != CHANNEL_EMAIL and record.is_done(channel):
            delivered += 1
            results.append(
                {"channel": channel, "status": "ok", "already_delivered": True}
            )
            continue
        try:
            already_finished = await runner()
        except NotificationDisabled as exc:
            skipped += 1
            results.append(
                {"channel": channel, "status": "skipped", "reason": str(exc)}
            )
            log.info(
                "notification_channel_skipped",
                kind=kind_str,
                channel=channel,
                reason=str(exc),
            )
        except NotificationDeliveryError as exc:
            failed += 1
            retryable = True
            results.append(
                {
                    "channel": channel,
                    "status": "failed",
                    "retryable": True,
                    "error": str(exc),
                }
            )
            log.warning(
                "notification_channel_retryable_failure",
                kind=kind_str,
                channel=channel,
                error=str(exc),
            )
        except NotificationError as exc:
            failed += 1
            results.append(
                {
                    "channel": channel,
                    "status": "failed",
                    "retryable": False,
                    "error": str(exc),
                }
            )
            log.warning(
                "notification_channel_permanent_failure",
                kind=kind_str,
                channel=channel,
                error=str(exc),
            )
        except ValueError as exc:
            # Programmer error inside the builder / channel wrapper. Treat
            # as permanent so the Celery retry envelope does not loop on it.
            failed += 1
            results.append(
                {
                    "channel": channel,
                    "status": "failed",
                    "retryable": False,
                    "error": f"value_error: {exc}",
                }
            )
            log.error(
                "notification_channel_value_error",
                kind=kind_str,
                channel=channel,
                error=str(exc),
            )
        else:
            if channel != CHANNEL_EMAIL:
                record.mark_done(channel)
            delivered += 1
            if already_finished:
                results.append(
                    {"channel": channel, "status": "ok", "already_delivered": True}
                )
            else:
                results.append({"channel": channel, "status": "ok"})

    summary = {
        "kind": kind_str,
        "channels": results,
        "delivered_count": delivered,
        "skipped_count": skipped,
        "failed_count": failed,
        "retryable_failures": retryable,
    }
    log.info(
        "notification_dispatch_complete",
        kind=kind_str,
        delivered=delivered,
        skipped=skipped,
        failed=failed,
        retryable=retryable,
    )
    return summary


__all__ = [
    "CHANNEL_EMAIL",
    "CHANNEL_SLACK",
    "CHANNEL_TEAMS",
    "NotificationKind",
    "dispatch",
]
