# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
License policy service — v2.2 (Track C — c1 "per-team/org dynamic license policy").

Pure async DB I/O for the ``/v1/license-policies`` HTTP surface. Mirrors the
shape of :mod:`services.api_key_service` (domain exceptions carrying
``status_code`` / ``title``, ``bind_audit_team`` before commit, structlog).

What c1 delivers (THIS PR):
  - CRUD on ``license_policies`` rows (upsert team / org, get, list, delete).
  - RBAC: team policies require ``team_admin`` of that team (or super_admin);
    org-default policies require super_admin.
  - ``get_effective_policy`` — the precedence resolver c2 will call:
        team (present + enabled) → org default (present + enabled) → None.
  - ``effective_category`` — a PURE helper that resolves a SINGLE, SIMPLE SPDX
    id (NOT a compound expression) against a policy + a static-catalog default.

What c1 does NOT do:
  - It does NOT touch ``services.policy_gate``. Wiring the gate to consult these
    policies is c2.
  - ``effective_category`` handles ONLY a single SPDX id. Compound expressions
    (``A AND B``, ``A OR B``, ``A WITH exc``) and SPDX adversarial-input
    hardening are c2 (it will consume ``compound_operator_strategy``). Passing a
    compound string here is the caller's bug; this helper does not split it.

Audit:
  The SQLAlchemy ``before_flush`` listener emits an ``audit_logs`` row for each
  INSERT / UPDATE / DELETE on ``license_policies``. Services call
  :func:`core.audit.bind_audit_team` after the access gate and before the
  mutating commit so the resulting ``audit_logs.team_id`` is non-NULL.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from core.audit import bind_audit_team
from core.authz import can_access_group, super_admin_group_filter, super_admin_reaches
from core.security import CurrentUser
from models import LicensePolicy, Team
from schemas.license_policy import (
    _MAX_EXCEPTIONS,
    LicenseException,
    LicensePolicyUpsertIn,
)
from services.group_service import group_scoped_subquery_predicate, subtree_scope_filter

log = structlog.get_logger("license_policy.service")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class LicensePolicyError(Exception):
    """Base class for license-policy domain errors. Each carries an HTTP status."""

    status_code: int = 400
    title: str = "License Policy Error"


class LicensePolicyNotFound(LicensePolicyError):
    status_code = 404
    title = "License Policy Not Found"


class LicensePolicyForbidden(LicensePolicyError):
    status_code = 403
    title = "Forbidden"


class LicensePolicyConflict(LicensePolicyError):
    """409 — uniqueness conflict (e.g. a second org-default for the same org)."""

    status_code = 409
    title = "License Policy Conflict"


class LicensePolicyValidationError(LicensePolicyError):
    """422 — a waiver violates governance policy (e.g. a forbidden-license waiver
    with no expiry, or one that outlives ``LICENSE_WAIVE_MAX_DAYS``)."""

    status_code = 422
    title = "License Policy Validation Error"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(tz=UTC)


# ---------------------------------------------------------------------------
# Forbidden-license waiver TTL governance
# ---------------------------------------------------------------------------
#
# A waiver on a *forbidden* license relaxes the build gate, so it must NOT be
# allowed to live forever: it requires an expiry, capped at
# ``LICENSE_WAIVE_MAX_DAYS`` (default 90). Conditional / allowed licenses may be
# waived indefinitely. To decide "is this SPDX id forbidden?" we resolve the
# license's BASE category (the policy's overrides + the static catalog +
# unknown-posture) WITHOUT the exception itself — i.e. ``effective_category``
# precedence steps 2–4, skipping the step-1 exception match.

_DEFAULT_MAX_WAIVE_DAYS = 90
# Shorter than the licence cap on purpose — a malicious waiver is a stopgap
# while an advisory is challenged upstream, not a settled decision.
_DEFAULT_MALICIOUS_WAIVE_DAYS = 30
# Default unknown-license posture when no policy row exists yet (mirrors
# ``schemas.license_policy.LicensePolicyUpsertIn.unknown_license_category``).
_DEFAULT_UNKNOWN_POSTURE = "conditional"


def _max_waive_days() -> int:
    """The cap on a forbidden-license waiver's lifetime, in days.

    Read at call time from ``LICENSE_WAIVE_MAX_DAYS`` (CLAUDE.md rule #11 — no
    module-level env caching). Unset / unparseable / non-positive → the default
    (90); a bad value is logged and ignored rather than crashing a waive.
    """
    raw = os.getenv("LICENSE_WAIVE_MAX_DAYS")
    if raw is None or raw.strip() == "":
        return _DEFAULT_MAX_WAIVE_DAYS
    try:
        value = int(raw.strip())
    except (TypeError, ValueError):
        log.warning("license_policy.max_waive_days_unparseable", raw=raw)
        return _DEFAULT_MAX_WAIVE_DAYS
    if value <= 0:
        log.warning("license_policy.max_waive_days_out_of_range", value=value)
        return _DEFAULT_MAX_WAIVE_DAYS
    return value


def _static_category(spdx_id: str) -> str:
    """Static-catalog category for a single simple SPDX id (``"unknown"`` on miss).

    Lazily imports the heavy ``tasks.scan_source`` catalog so importing this
    service stays cheap, and avoids a circular import with ``services.policy_gate``
    (which imports ``effective_category`` from here).
    """
    from tasks.scan_source import _LICENSE_CATEGORY_DEFAULTS

    return str(_LICENSE_CATEGORY_DEFAULTS.get(spdx_id, "unknown"))


def _base_category(
    spdx_id: str,
    category_overrides: dict[str, Any] | None,
    unknown_posture: str,
) -> str:
    """Resolve the category of *spdx_id* IGNORING any waiver (exception).

    Mirrors ``effective_category`` precedence steps 2–4: explicit override →
    static catalog (if concrete) → unknown posture.
    """
    overrides = category_overrides or {}
    if spdx_id in overrides:
        return str(overrides[spdx_id])
    static = _static_category(spdx_id)
    if static != "unknown":
        return static
    return unknown_posture


def _max_malicious_waive_days() -> int:
    """Cap on a malicious-package waiver's lifetime, in days.

    Deliberately shorter than the licence cap. A licence waiver can be a
    settled decision — counsel cleared the dependency. A malicious waiver only
    buys time to challenge the advisory upstream and wait for the next
    snapshot, so a long one is a decision nobody finished making.

    Read at call time from ``MALICIOUS_WAIVE_MAX_DAYS`` (rule #11).
    """
    raw = os.getenv("MALICIOUS_WAIVE_MAX_DAYS")
    if raw is None or raw.strip() == "":
        return _DEFAULT_MALICIOUS_WAIVE_DAYS
    try:
        value = int(raw.strip())
    except (TypeError, ValueError):
        log.warning("license_policy.bad_malicious_waive_days", raw=raw)
        return _DEFAULT_MALICIOUS_WAIVE_DAYS
    if value <= 0:
        log.warning("license_policy.bad_malicious_waive_days", raw=raw)
        return _DEFAULT_MALICIOUS_WAIVE_DAYS
    return value


def _prune_expired_waivers(exceptions: list[Any]) -> list[Any]:
    """Drop waivers whose expiry has passed.

    The gate already ignores them, so no verdict changes — this keeps the
    persisted array equal to the live set, which is what makes the policy
    response worth reading during an incident.
    """
    now = _now()
    live: list[Any] = []
    for exc in exceptions:
        raw = exc.get("expires_at") if isinstance(exc, dict) else None
        if not isinstance(raw, str):
            continue
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        if parsed > now:
            live.append(exc)
    return live


def _enforce_malicious_ttl(exceptions: list[Any]) -> None:
    """Reject a malicious waiver that outlives the cap.

    The schema makes ``expires_at`` required; this adds the bound a required
    field cannot express — that it is not so far out as to be permanent in
    practice. Without it ``9999-12-31`` is a valid answer, which is exactly
    the open-ended waiver the required field was meant to prevent.

    Already-expired entries are NOT rejected. Rejecting them would lock the
    whole policy: a waiver written 30 days ago lapses, and from then on any
    read-edit-write round trip fails validation, including edits that have
    nothing to do with this axis. They are pruned on write instead (see
    ``_prune_expired_waivers``), which also keeps the stored array equal to
    the set of live waivers.
    """
    max_days = _max_malicious_waive_days()
    now = _now()
    cap = now + timedelta(days=max_days)
    for exc in exceptions:
        expires_at = exc.expires_at
        if expires_at.tzinfo is None:
            # Naive input is read as UTC everywhere downstream; say so rather
            # than letting an operator's local midnight drift by their offset.
            raise LicensePolicyValidationError(
                f"the waiver for '{exc.component_purl}' must give expires_at "
                "with a timezone (e.g. 2026-08-20T00:00:00Z)"
            )
        if expires_at > cap:
            raise LicensePolicyValidationError(
                f"the waiver for '{exc.component_purl}' exceeds the maximum of "
                f"{max_days} days"
            )


def _enforce_forbidden_ttl(
    exceptions: list[LicenseException],
    category_overrides: dict[str, Any] | None,
    unknown_posture: str,
) -> None:
    """Reject any waiver on a forbidden license that has no expiry, or one that
    outlives the ``LICENSE_WAIVE_MAX_DAYS`` cap. Raises 422.

    *category_overrides* / *unknown_posture* describe the policy the waiver lands
    in (the existing row for the add-shortcut, the incoming payload for a PUT),
    so an override that demotes a forbidden license to conditional correctly
    skips the requirement, and one that promotes a license to forbidden enforces
    it.
    """
    max_days = _max_waive_days()
    cap = _now() + timedelta(days=max_days)
    for exc in exceptions:
        if _base_category(exc.spdx_id, category_overrides, unknown_posture) != "forbidden":
            continue
        if exc.expires_at is None:
            raise LicensePolicyValidationError(
                f"a waiver for the forbidden license '{exc.spdx_id}' must set an "
                f"expiry of at most {max_days} days"
            )
        expires_at = exc.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at > cap:
            raise LicensePolicyValidationError(
                f"the waiver expiry for the forbidden license '{exc.spdx_id}' "
                f"exceeds the maximum of {max_days} days"
            )


async def _can_admin_team(session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID) -> bool:
    """True iff *actor* may write the policy of *team_id* (team_admin or super)."""
    if await super_admin_reaches(session, actor, team_id):
        return True
    return actor.team_roles.get(team_id) == "group_admin"


def _apply_upsert(row: LicensePolicy, payload: LicensePolicyUpsertIn) -> None:
    """Copy validated upsert fields onto an ORM row (create or update path)."""
    # ``mode="json"`` collapses the Literal-typed dicts to plain ``dict[str, str]``
    # / JSON-safe values so the JSONB columns (``dict[str, Any]``) accept them and
    # mypy sees compatible types.
    dumped = payload.model_dump(mode="json")
    row.name = payload.name
    row.category_overrides = dumped["category_overrides"]
    row.license_exceptions = dumped["license_exceptions"]
    row.malicious_exceptions = _prune_expired_waivers(dumped["malicious_exceptions"])
    row.unknown_license_category = payload.unknown_license_category
    row.compound_operator_strategy = dumped["compound_operator_strategy"]
    row.enabled = payload.enabled


async def _resolve_team_org(session: AsyncSession, team_id: uuid.UUID) -> uuid.UUID:
    """Return the organization_id for *team_id*, or raise 404 if the team is gone."""
    org_id = (
        await session.execute(select(Team.organization_id).where(Team.id == team_id))
    ).scalar_one_or_none()
    if org_id is None:
        # Existence-hide: don't leak whether the team exists.
        raise LicensePolicyNotFound(f"team {team_id} not found")
    return org_id


# ---------------------------------------------------------------------------
# upsert_team_policy
# ---------------------------------------------------------------------------


async def upsert_team_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    payload: LicensePolicyUpsertIn,
) -> LicensePolicy:
    """
    Create or update the license policy for *team_id*.

    RBAC: ``team_admin`` of *team_id* (or super_admin). A second PUT UPDATES the
    existing row (idempotent on the (org, team) scope — no duplicate created).
    """
    org_id = await _resolve_team_org(session, team_id)

    if not await _can_admin_team(session, actor, team_id):
        raise LicensePolicyForbidden(
            f"actor lacks permission to write the license policy for team {team_id}"
        )

    # Forbidden-license waivers in the incoming policy must carry a capped
    # expiry. Evaluate against the PAYLOAD (a PUT replaces overrides + exceptions
    # wholesale), not any pre-existing row.
    _enforce_forbidden_ttl(
        payload.license_exceptions,
        payload.category_overrides,
        payload.unknown_license_category,
    )
    _enforce_malicious_ttl(payload.malicious_exceptions)

    bind_audit_team(team_id)

    existing = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == org_id,
                LicensePolicy.team_id == team_id,
            )
        )
    ).scalar_one_or_none()

    created = existing is None
    if existing is None:
        row = LicensePolicy(
            organization_id=org_id,
            team_id=team_id,
            created_by_user_id=actor.id,
        )
        _apply_upsert(row, payload)
        session.add(row)
    else:
        row = existing
        _apply_upsert(row, payload)
        row.updated_at = _now()

    try:
        await session.commit()
    except IntegrityError as exc:  # pragma: no cover - guarded by the SELECT above
        await session.rollback()
        raise LicensePolicyConflict(
            f"license policy for team {team_id} conflicts with an existing row"
        ) from exc

    await session.refresh(row)
    log.info(
        "license_policy.team_upsert",
        actor_id=str(actor.id),
        policy_id=str(row.id),
        team_id=str(team_id),
        created=created,
        enabled=row.enabled,
    )
    return row


# ---------------------------------------------------------------------------
# add / remove a single license exception (the "waive this component" shortcut)
# ---------------------------------------------------------------------------


async def add_license_exception(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    exception: LicenseException,
) -> LicensePolicy:
    """Append (or update) one ``license_exceptions`` entry on the team policy.

    The "waive this component" shortcut from the Licenses screen, avoiding a
    read-modify-write of the whole policy. Idempotent on
    ``(spdx_id, component_purl)``: a repeat updates the reason / expiry instead
    of duplicating. Creates the team policy (enabled, defaults) when none exists.

    RBAC: ``team_admin`` of *team_id* (or super_admin).
    """
    org_id = await _resolve_team_org(session, team_id)
    if not await _can_admin_team(session, actor, team_id):
        log.warning(
            "license_policy.exception_denied",
            actor_id=str(actor.id),
            team_id=str(team_id),
            spdx_id=exception.spdx_id,
            action="add",
        )
        raise LicensePolicyForbidden(
            f"actor lacks permission to write the license policy for team {team_id}"
        )
    bind_audit_team(team_id)

    # FOR UPDATE locks the existing policy row so two concurrent waives cannot
    # read the same license_exceptions list and last-commit-wins (lost update on
    # a governance record). Harmless no-op when the row does not exist yet.
    row = (
        await session.execute(
            select(LicensePolicy)
            .where(
                LicensePolicy.organization_id == org_id,
                LicensePolicy.team_id == team_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()

    # A waiver on a forbidden license must carry a capped expiry. The base
    # category is resolved against the EXISTING policy's overrides / posture (the
    # add-shortcut never changes those); no row yet → catalog + default posture.
    _enforce_forbidden_ttl(
        [exception],
        row.category_overrides if row is not None else None,
        row.unknown_license_category if row is not None else _DEFAULT_UNKNOWN_POSTURE,
    )

    entry = exception.model_dump(mode="json")
    if row is None:
        row = LicensePolicy(
            organization_id=org_id,
            team_id=team_id,
            created_by_user_id=actor.id,
            license_exceptions=[entry],
        )
        session.add(row)
    else:
        # Idempotent on (spdx_id, component_purl): drop any existing match first.
        excs = [
            e
            for e in (row.license_exceptions or [])
            if not (
                e.get("spdx_id") == exception.spdx_id
                and e.get("component_purl") == exception.component_purl
            )
        ]
        excs.append(entry)
        if len(excs) > _MAX_EXCEPTIONS:
            raise LicensePolicyError(
                f"license_exceptions exceeds {_MAX_EXCEPTIONS} entries"
            )
        row.license_exceptions = excs
        row.updated_at = _now()

    try:
        await session.commit()
    except IntegrityError as exc:
        # Concurrent create of the same (org, team) policy lost the unique race.
        await session.rollback()
        raise LicensePolicyConflict(
            f"license policy for team {team_id} was concurrently created; retry"
        ) from exc
    await session.refresh(row)
    log.info(
        "license_policy.exception_add",
        actor_id=str(actor.id),
        team_id=str(team_id),
        policy_id=str(row.id),
        spdx_id=exception.spdx_id,
        component_scoped=bool(exception.component_purl),
    )
    return row


async def remove_license_exception(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    spdx_id: str,
    component_purl: str | None = None,
) -> LicensePolicy:
    """Remove the ``license_exceptions`` entry matching (spdx_id, component_purl).

    Un-waive. A no-op match (already absent) still returns the policy (idempotent
    delete). RBAC: ``team_admin`` of *team_id*. 404 if the team has no policy.
    """
    org_id = await _resolve_team_org(session, team_id)
    if not await _can_admin_team(session, actor, team_id):
        log.warning(
            "license_policy.exception_denied",
            actor_id=str(actor.id),
            team_id=str(team_id),
            spdx_id=spdx_id,
            action="remove",
        )
        raise LicensePolicyForbidden(
            f"actor lacks permission to write the license policy for team {team_id}"
        )
    bind_audit_team(team_id)

    row = (
        await session.execute(
            select(LicensePolicy)
            .where(
                LicensePolicy.organization_id == org_id,
                LicensePolicy.team_id == team_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if row is None:
        raise LicensePolicyNotFound(f"no license policy for team {team_id}")

    row.license_exceptions = [
        e
        for e in (row.license_exceptions or [])
        if not (
            e.get("spdx_id") == spdx_id and e.get("component_purl") == component_purl
        )
    ]
    row.updated_at = _now()
    await session.commit()
    await session.refresh(row)
    log.info(
        "license_policy.exception_remove",
        actor_id=str(actor.id),
        team_id=str(team_id),
        policy_id=str(row.id),
        spdx_id=spdx_id,
    )
    return row


# ---------------------------------------------------------------------------
# upsert_org_policy
# ---------------------------------------------------------------------------


async def upsert_org_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    payload: LicensePolicyUpsertIn,
) -> LicensePolicy:
    """
    Create or update the ORG-DEFAULT license policy (``team_id IS NULL``).

    RBAC: super_admin ONLY. At most one org-default per org — the partial unique
    index ``uq_license_policies_org_default`` backstops this; the service finds
    the existing row first so the common path is a clean UPDATE.
    """
    if not await super_admin_reaches(session, actor, None):
        raise LicensePolicyForbidden("only super_admin may write the org-default license policy")

    _enforce_forbidden_ttl(
        payload.license_exceptions,
        payload.category_overrides,
        payload.unknown_license_category,
    )
    _enforce_malicious_ttl(payload.malicious_exceptions)

    existing = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == organization_id,
                LicensePolicy.team_id.is_(None),
            )
        )
    ).scalar_one_or_none()

    created = existing is None
    if existing is None:
        row = LicensePolicy(
            organization_id=organization_id,
            team_id=None,
            created_by_user_id=actor.id,
        )
        _apply_upsert(row, payload)
        session.add(row)
    else:
        row = existing
        _apply_upsert(row, payload)
        row.updated_at = _now()

    try:
        await session.commit()
    except IntegrityError as exc:
        # A concurrent creator raced us to the single org-default slot. Surface a
        # clean 409, never a 500.
        await session.rollback()
        raise LicensePolicyConflict(
            f"an org-default license policy already exists for organization " f"{organization_id}"
        ) from exc

    await session.refresh(row)
    log.info(
        "license_policy.org_upsert",
        actor_id=str(actor.id),
        policy_id=str(row.id),
        organization_id=str(organization_id),
        created=created,
        enabled=row.enabled,
    )
    return row


# ---------------------------------------------------------------------------
# get_policy / get_effective_policy
# ---------------------------------------------------------------------------


async def get_team_policy_row(session: AsyncSession, *, team_id: uuid.UUID) -> LicensePolicy | None:
    """Return the team's own policy row (regardless of ``enabled``), or None."""
    return (
        await session.execute(select(LicensePolicy).where(LicensePolicy.team_id == team_id))
    ).scalar_one_or_none()


async def get_org_default_policy_row(
    session: AsyncSession, *, organization_id: uuid.UUID
) -> LicensePolicy | None:
    """Return the org-default policy row (regardless of ``enabled``), or None."""
    return (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == organization_id,
                LicensePolicy.team_id.is_(None),
            )
        )
    ).scalar_one_or_none()


async def get_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
) -> LicensePolicy:
    """
    Return the EFFECTIVE policy for *team_id* (the c2 resolution order):
        team policy (present + enabled) → org default (present + enabled) → 404.

    RBAC: any member of *team_id* (or super_admin). Existence-hide: a non-member
    gets 403 (membership is the gate); a member with no policy at any scope gets
    404 so the UI can render "no policy → static fallback".
    """
    org_id = await _resolve_team_org(session, team_id)

    if not await can_access_group(session, actor, team_id):
        raise LicensePolicyForbidden(f"actor is not a member of team {team_id}")

    effective = await get_effective_policy(session, team_id=team_id, organization_id=org_id)
    if effective is None:
        raise LicensePolicyNotFound(
            f"no enabled license policy applies to team {team_id} "
            f"(falls back to the static catalog)"
        )
    return effective


async def get_org_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
) -> LicensePolicy:
    """
    Return the org-default policy row.

    RBAC is enforced at the router via ``require_super_admin_or_404`` (admin
    existence-hide). This service raises 404 if no org default exists, and
    also when the caller's super-admin reach does not cover an organisation-
    wide row (the public demo, see ``core.authz.super_admin_reaches``).
    """
    if not await super_admin_reaches(session, actor, None):
        raise LicensePolicyNotFound(
            f"no org-default license policy for organization {organization_id}"
        )
    row = await get_org_default_policy_row(session, organization_id=organization_id)
    if row is None:
        raise LicensePolicyNotFound(
            f"no org-default license policy for organization {organization_id}"
        )
    return row


async def get_effective_policy(
    session: AsyncSession,
    *,
    team_id: uuid.UUID,
    organization_id: uuid.UUID | None = None,
) -> LicensePolicy | None:
    """
    Resolve the policy that applies to *team_id* (any group in the tree, a
    project's owning group today, but the algorithm has no notion of
    "project"), in precedence order:

        the group's OWN policy (present AND enabled)
          else its nearest ancestor's policy (present AND enabled)
            else the next ancestor up, ... all the way to the root
              else the org-default policy (present AND enabled)
                else None  → caller falls back to the static catalog.

    Group-hierarchy generalisation (Phase 3): this used to be a fixed two-tier
    fall-through (team, then org-default). Groups now nest without limit
    (migrations 0090/0091), so "the org default" is really just the LAST
    stop on a chain that can be arbitrarily deep. A disabled or absent policy
    at *team_id* itself falls through to its parent group's policy, not
    straight to the org default. The org-default row is not special-cased in
    the walk below; it is exactly the ``group_id IS NULL`` entry appended
    after every real ancestor, so one loop handles both.

    This is unconditional on ``core.config.group_cascade_enabled``; that flag
    gates the RBAC *access* cascade (who may read/write a group's resources),
    a completely different axis from this one. A group's ``path`` already
    reflects its real ancestry the moment it is created (Phase 0/1), so policy
    inheritance follows the actual tree regardless of whether the permission
    cascade is turned on.

    Two round trips, not one per ancestor: *team_id*'s own ``path`` column
    already IS its full ancestor-id chain (materialised by the DB trigger), so
    one query gets the whole chain, and a second fetches every candidate
    policy row (every ancestor's + the org default's) in one ``IN`` list.
    ``organization_id``, when supplied, is IGNORED for the query itself (the
    group's own ``organization_id`` is authoritative and comes back in the
    same first query as the chain); it is accepted only so existing callers
    that already resolved it do not need to change their call sites.
    """
    chain_row = (
        await session.execute(
            select(Team.id, Team.path, Team.organization_id).where(Team.id == team_id)
        )
    ).one_or_none()
    if chain_row is None:
        return None
    group_id, ancestor_path, org_id = chain_row

    # Nearest first: the group itself, then its immediate parent, ... up to
    # (but not including; that is the org-default row, handled separately
    # below) the root. ``ancestor_path`` is root-first (the DB trigger's
    # convention, see the ``Group`` model docstring), so nearest-first is the
    # reverse.
    chain: list[uuid.UUID] = [group_id, *reversed(list(ancestor_path))]

    rows = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == org_id,
                or_(LicensePolicy.team_id.in_(chain), LicensePolicy.team_id.is_(None)),
            )
        )
    ).scalars().all()

    by_group_id = {row.team_id: row for row in rows if row.team_id is not None}
    org_default = next((row for row in rows if row.team_id is None), None)

    for ancestor_id in chain:
        candidate = by_group_id.get(ancestor_id)
        if candidate is not None and candidate.enabled:
            return candidate

    if org_default is not None and org_default.enabled:
        return org_default
    return None


# ---------------------------------------------------------------------------
# list_policies
# ---------------------------------------------------------------------------


async def list_policies(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID | None = None,
    team_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[LicensePolicy], int]:
    """
    Return a paginated list of policies visible to *actor*.

    Visibility:
      - super_admin: all policies (optionally filtered by org / team).
      - everyone else: only policies for teams they belong to. Org-default rows
        (team_id IS NULL) are visible to a member of any team in that org.
    """
    page = max(page, 1)
    page_size = max(min(page_size, 200), 1)

    base = select(LicensePolicy)
    count_base = select(func.count()).select_from(LicensePolicy)

    if not await super_admin_reaches(session, actor, None):
        # On the public demo a super admin lands here too: org defaults are
        # target-less, so it sees them only through membership, and team
        # policies of demo groups through ``super_reach``.
        super_reach = super_admin_group_filter(actor, LicensePolicy.team_id)
        if not actor.team_ids and super_reach is None:
            # No memberships → nothing visible.
            return [], 0
        # Org ids the actor can see org-defaults for: orgs of the actor's
        # ACCESSIBLE teams. Phase 2 PR 2-C: this used to be
        # `Team.id.in_(team_ids)` (direct membership only); `subtree_scope_filter`
        # is the same query-time expansion `core.authz.team_scope_filter` uses,
        # applied here directly against `Team.id` (== `Group.id`; `Team` is a
        # module-level alias for `Group`) rather than through the
        # `Project`-specific subquery wrapper, since this query already starts
        # from `Team`.
        org_rows = (
            await session.execute(
                select(Team.id, Team.organization_id).where(
                    subtree_scope_filter(actor.team_ids)
                )
            )
        ).all()
        visible_org_ids = {r[1] for r in org_rows}
        team_predicate = group_scoped_subquery_predicate(
            LicensePolicy.team_id, actor.team_ids
        )
        visibility: ColumnElement[bool] = team_predicate
        if visible_org_ids:
            visibility = or_(
                team_predicate,
                and_(
                    LicensePolicy.team_id.is_(None),
                    LicensePolicy.organization_id.in_(visible_org_ids),
                ),
            )
        if super_reach is not None:
            visibility = or_(visibility, super_reach)
        base = base.where(visibility)
        count_base = count_base.where(visibility)

    if organization_id is not None:
        base = base.where(LicensePolicy.organization_id == organization_id)
        count_base = count_base.where(LicensePolicy.organization_id == organization_id)
    if team_id is not None:
        base = base.where(LicensePolicy.team_id == team_id)
        count_base = count_base.where(LicensePolicy.team_id == team_id)

    total = int((await session.execute(count_base)).scalar_one())
    rows_stmt = (
        base.order_by(LicensePolicy.created_at.desc(), LicensePolicy.id.desc())
        .limit(page_size)
        .offset((page - 1) * page_size)
    )
    rows = list((await session.execute(rows_stmt)).scalars().all())

    log.info(
        "license_policy.list",
        actor_id=str(actor.id),
        total=total,
        page=page,
        page_size=page_size,
    )
    return rows, total


# ---------------------------------------------------------------------------
# delete_team_policy
# ---------------------------------------------------------------------------


async def delete_team_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
) -> None:
    """
    Delete (reset) the team's own license policy.

    RBAC: ``team_admin`` of *team_id* (or super_admin). Idempotent — deleting a
    non-existent policy raises 404 so the caller can distinguish "already gone".
    After deletion the team falls back to the org default (or the static
    catalog).
    """
    org_id = await _resolve_team_org(session, team_id)

    if not await _can_admin_team(session, actor, team_id):
        raise LicensePolicyForbidden(
            f"actor lacks permission to reset the license policy for team {team_id}"
        )

    row = (
        await session.execute(
            select(LicensePolicy).where(
                LicensePolicy.organization_id == org_id,
                LicensePolicy.team_id == team_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise LicensePolicyNotFound(f"no license policy for team {team_id}")

    bind_audit_team(team_id)
    await session.delete(row)
    await session.commit()

    log.info(
        "license_policy.team_deleted",
        actor_id=str(actor.id),
        team_id=str(team_id),
        policy_id=str(row.id),
    )


# ---------------------------------------------------------------------------
# effective_category — PURE single-SPDX-id resolver (c1 scope)
# ---------------------------------------------------------------------------


def effective_category(
    spdx_id: str,
    policy: LicensePolicy | None,
    static_default: str,
    component_purl: str | None = None,
) -> str:
    """
    Resolve the effective category for a SINGLE, SIMPLE SPDX id.

    Precedence:
      1. A matching, non-expired entry in ``policy.license_exceptions`` → ``"allowed"``.
         An exception matches when its ``spdx_id`` equals *spdx_id* AND either it
         is **org/team-wide** (no ``component_purl``) OR it is **component-scoped**
         and its ``component_purl`` equals the *component_purl* passed in (c3 —
         "waive this specific component"). A component-scoped exception is skipped
         when no purl is in hand (e.g. the c1 callers that pass none).
      2. ``policy.category_overrides[spdx_id]`` if present → that category.
      3. If *spdx_id* is recognised by the static catalog (``static_default`` is
         a concrete category, i.e. NOT ``"unknown"``) → ``static_default``.
      4. Otherwise (uncatalogued / static_default == "unknown") →
         ``policy.unknown_license_category``.

    When *policy* is None OR ``policy.enabled`` is False, the static behaviour is
    returned unchanged (``static_default``) — the dynamic policy is off.

    SCOPE NOTE: this handles ONE simple SPDX identifier. Compound expressions
    (``A AND B`` / ``A OR B`` / ``A WITH exc``) are split by the c2 evaluator,
    which calls this per operand (passing the component's purl through for c3).
    Do NOT pass a compound string here; this function does not split it.
    """
    if policy is None or not policy.enabled:
        return static_default

    # 1. Exception — org/team-wide, or component-scoped matching *component_purl*.
    now = _now()
    for exc in policy.license_exceptions or []:
        if not isinstance(exc, dict):
            continue
        if exc.get("spdx_id") != spdx_id:
            continue
        exc_purl = exc.get("component_purl")
        if exc_purl:
            # Component-scoped (c3): applies only to that exact component. Skip
            # when we have no purl, or the purl does not match.
            if component_purl is None or exc_purl != component_purl:
                continue
        expires_at = exc.get("expires_at")
        if expires_at is not None and _is_expired(expires_at, now):
            continue
        return "allowed"

    # 2. Explicit override.
    overrides = policy.category_overrides or {}
    if spdx_id in overrides:
        return str(overrides[spdx_id])

    # 3. Static catalog verdict, if concrete.
    if static_default and static_default != "unknown":
        return static_default

    # 4. Uncatalogued posture.
    return policy.unknown_license_category


def _is_expired(expires_at: Any, now: datetime) -> bool:
    """True if the (ISO-8601 string or datetime) *expires_at* is in the past."""
    if isinstance(expires_at, datetime):
        dt = expires_at
    elif isinstance(expires_at, str):
        try:
            dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError:
            # Unparseable expiry → treat as no expiry (defensive; validated at
            # write time by the Pydantic schema, so this is belt-and-braces).
            return False
    else:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt < now


__all__ = [
    "LicensePolicyConflict",
    "LicensePolicyError",
    "LicensePolicyForbidden",
    "LicensePolicyNotFound",
    "LicensePolicyValidationError",
    "delete_team_policy",
    "effective_category",
    "get_effective_policy",
    "get_org_default_policy_row",
    "get_org_policy",
    "get_policy",
    "get_team_policy_row",
    "list_policies",
    "upsert_org_policy",
    "upsert_team_policy",
]
