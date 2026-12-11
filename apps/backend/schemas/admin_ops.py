# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin operational dashboards — Phase 4 PR #14 schemas.

Pydantic v2 schemas for the operations-facing admin endpoints:

  - Scan Queue    (GET /v1/admin/scans; POST /v1/admin/scans/{id}/cancel)
  - Disk          (GET /v1/admin/disk)
  - Audit Log     (GET /v1/admin/audit; GET /v1/admin/audit/export.csv)
  - System Health (GET /v1/admin/health)

W6-#43a (ADR-0001): the DT Connector sub-router was removed when DT was
replaced by Trivy. All DT-shaped schemas (DTStatusOut, DTOrphanItem,
OrphanCleanupRequest, HealthProbeOut, BreakerResetOut, BreakerState) and the
``dt_volume`` AdminDiskItem name are deleted.

These schemas are deliberately split out of ``schemas/admin.py`` (PR #13's
Users / Teams shapes) so the operational surface evolves independently from
identity management. Both modules are re-exported from ``schemas`` for
ergonomic imports.

Adversarial input notes:
  - ``AdminScanListQuery``: ``status`` is constrained to the closed
    SCAN_STATUS_VALUES enum so an attacker cannot smuggle SQL fragments
    via the filter; Literal[...] becomes a Pydantic enum validator.
  - ``AdminAuditSearchQuery``: ``target_table`` is constrained to a
    closed whitelist of audited domain tables; ``q`` is bounded at 255
    characters. Free-text is parameterized at the SQL layer (the service
    uses bound parameters), but the boundary still rejects oversized /
    obviously-malicious input early.

Closed enums (must stay in sync with ``models.scan.SCAN_STATUS_VALUES``):
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Mirrors models.scan.SCAN_STATUS_VALUES. Keeping this Literal narrows
# Pydantic's accepted values to the closed enum so the URL ``?status=`` filter
# can only ever be one of these five strings — no escape hatches for SQL
# injection / path traversal / typos.
ScanStatus = Literal["queued", "running", "succeeded", "failed", "cancelled"]

# Closed whitelist of tables we audit. Any other ``target_table`` filter is
# rejected at the boundary. The list mirrors the domain-table set actually
# touched by the audit listener (``core.audit._NON_AUDITED_TABLES`` is the
# negation; this is the positive side).
AuditTargetTable = Literal[
    "users",
    "teams",
    "memberships",
    "organizations",
    "projects",
    "scans",
    "scan_artifacts",
    "components",
    "component_versions",
    "scan_components",
    "vulnerabilities",
    "vulnerability_findings",
    "licenses",
    "license_findings",
    "obligations",
    "refresh_tokens",
    "password_reset_tokens",
    "license_fetch_cache",
]

# How the audit ``action`` filter compares. ``contains`` is the original
# case-insensitive substring match and stays the default so existing API
# callers and scripts keep their results. ``exact`` is a case-insensitive
# equality the admin UI sends, because its Action select names one action and
# a substring would also return ``unarchive`` for ``archive``.
AuditActionMatch = Literal["contains", "exact"]

# System Health component status values.
HealthStatus = Literal["ok", "degraded", "down"]


# ---------------------------------------------------------------------------
# Scan Queue (4.5)
# ---------------------------------------------------------------------------


class AdminScanListItem(BaseModel):
    """One row in the admin scan queue listing — joins scan + project + team."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    project_name: str
    team_id: uuid.UUID
    team_name: str
    status: ScanStatus
    kind: str
    progress_percent: int = 0
    started_at: datetime | None = None
    finished_at: datetime | None = Field(
        default=None,
        description=(
            "Mapped from ``scans.completed_at``. Renamed for clarity in the "
            "admin queue UI."
        ),
    )
    duration_seconds: float | None = None
    error_message: str | None = None
    requested_by_user_id: uuid.UUID | None = None
    created_at: datetime


class AdminScanListPage(BaseModel):
    """Paginated response of ``GET /v1/admin/scans``."""

    items: list[AdminScanListItem]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)


# ---------------------------------------------------------------------------
# Disk (4.6)
# ---------------------------------------------------------------------------


class AdminDiskItem(BaseModel):
    """
    One mount / volume entry returned by ``GET /v1/admin/disk``.

    ``used_pct`` is computed server-side as ``used_bytes / total_bytes * 100``
    rounded to one decimal so the UI does not need to repeat the math.
    Threshold cells are static configuration (80% warn, 90% critical);
    a later change may make them per-mount tunable.
    """

    name: Literal["workspace", "trivy_db", "root_fs", "postgres", "redis"]
    path: str | None = Field(
        default=None,
        description=(
            "Filesystem path the bytes were read from (only set for the "
            "filesystem-backed ``workspace`` / ``trivy_db`` / ``root_fs`` "
            "entries; DB-backed entries have no single canonical path)."
        ),
    )
    total_bytes: int | None = Field(default=None, ge=0)
    used_bytes: int = Field(ge=0)
    free_bytes: int | None = Field(default=None, ge=0)
    used_pct: float | None = Field(default=None, ge=0, le=100)
    threshold_warning: float = 80.0
    threshold_critical: float = 90.0
    status: HealthStatus = Field(
        description=(
            "ok / degraded / down derived from ``used_pct`` against the "
            "thresholds. ``degraded`` = warning band, ``down`` = critical."
        ),
    )
    error: str | None = Field(
        default=None,
        description="Set when telemetry could not be collected (e.g. mount missing).",
    )


class AdminDiskOut(BaseModel):
    """Response of ``GET /v1/admin/disk``."""

    items: list[AdminDiskItem]
    collected_at: datetime


# ---------------------------------------------------------------------------
# Audit Log (4.7)
# ---------------------------------------------------------------------------


class AuditLogItem(BaseModel):
    """One row in the admin audit log search response."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    created_at: datetime
    actor_user_id: uuid.UUID | None = None
    actor_email: str | None = Field(
        default=None,
        description=(
            "Joined from ``users.email`` for display. ``null`` when the actor "
            "was deleted (FK is ``ondelete='SET NULL'``) or the row was "
            "system-initiated."
        ),
    )
    team_id: uuid.UUID | None = None
    target_table: str
    target_id: str | None = None
    action: str
    request_id: str | None = None
    # diff is intentionally returned to the UI but excluded from the CSV
    # export — see service.stream_audit_csv for the export column shape.
    diff: dict[str, Any] | None = None


class AuditLogListPage(BaseModel):
    """Paginated response of ``GET /v1/admin/audit``."""

    items: list[AuditLogItem]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    has_more: bool


class AuditSearchQuery(BaseModel):
    """
    Validated query parameters for the audit search.

    The router constructs this from FastAPI ``Query(...)`` params; we put the
    field-validators on the model so service-layer unit tests can drive it
    directly with kwargs and adversarial parametrize cases stay one-step
    away from the field they target.

    ``populate_by_name=True`` lets unit tests pass either ``from_`` (the
    Python attr) or ``from`` (the alias) — Pydantic v2 defaults to alias-only
    on ``model_validate``, so the keyword form would otherwise be rejected.
    """

    model_config = ConfigDict(populate_by_name=True)

    actor_user_id: uuid.UUID | None = None
    target_table: AuditTargetTable | None = None
    action: str | None = Field(default=None, max_length=64)
    action_match: AuditActionMatch = "contains"
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None
    q: str | None = Field(default=None, max_length=255)
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=200)

    @field_validator("action")
    @classmethod
    def _strip_action(cls, value: str | None) -> str | None:
        """Strip whitespace and reject empty / control-char inputs.

        Action strings are short ascii-ish identifiers (``create`` /
        ``update`` / ``delete`` / ``revoke`` …). Reject anything that
        contains a NUL or CR/LF — log-injection vectors that have no
        legitimate use here.
        """
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            return None
        if any(c in stripped for c in ("\x00", "\r", "\n")):
            raise ValueError("action must not contain control characters")
        return stripped

    @field_validator("q")
    @classmethod
    def _strip_q(cls, value: str | None) -> str | None:
        """Free-text JSONB search fragment.

        Bound at 255 chars by ``Field(max_length=...)``. We strip + reject
        empty so ``q=`` (zero-length) does not degrade to a full-table
        sequential scan, and we reject NUL / CR / LF for the same reason
        as ``action`` above. SQL escaping happens at the query layer via
        bound parameters; this validator is the boundary, not the only
        defense.
        """
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            return None
        if any(c in stripped for c in ("\x00", "\r", "\n")):
            raise ValueError("q must not contain control characters")
        return stripped


# ---------------------------------------------------------------------------
# System Health (4.8)
# ---------------------------------------------------------------------------


class HealthComponent(BaseModel):
    """One probe in the system-health summary."""

    # W6-#43a: the ``dt`` component was removed alongside the DT integration
    # (ADR-0001). Keeping the Literal in sync with the runtime is the explicit
    # DoD gate of #43a — any future re-add must go through schema review.
    name: Literal[
        "postgres",
        "redis",
        "celery",
        "disk",
        "active_scans",
        "last_24h_errors",
    ]
    status: HealthStatus
    detail: str | None = Field(
        default=None,
        description=(
            "Human-readable explanation of the status (1-line), in English. "
            "Prefer ``detail_code`` when it is present — this field stays as "
            "the fallback for the states that have no code (probe exceptions) "
            "and for non-UI consumers."
        ),
    )
    detail_code: str | None = Field(
        default=None,
        description=(
            "Stable identifier for a KNOWN detail, e.g. ``celery.no_workers``. "
            "Set only for the states this service produces itself, so a UI can "
            "translate them; ``null`` when ``detail`` carries a probe "
            "exception, which is a diagnostic and is not translated."
        ),
    )
    detail_params: dict[str, str | int | float] | None = Field(
        default=None,
        description=(
            "Interpolation values for ``detail_code`` (e.g. ``{\"count\": 3}``)."
        ),
    )
    value: float | int | None = Field(
        default=None,
        description=(
            "Numeric reading (e.g. ``celery`` worker count, ``active_scans`` "
            "row count, ``last_24h_errors`` row count). ``null`` for boolean "
            "probes."
        ),
    )


class SystemHealthOut(BaseModel):
    """Response of ``GET /v1/admin/health`` — aggregated probe set."""

    components: list[HealthComponent]
    updated_at: datetime


# ---------------------------------------------------------------------------
# Trivy vulnerability DB status
# ---------------------------------------------------------------------------

# Pair the FE badge colour with this closed set so the renderer can ``switch``
# without a default arm. ``unknown`` is the "metadata.json not present yet"
# case — the FE renders the EmptyState instead of a badge.
TrivyDbFreshness = Literal["fresh", "stale", "very_stale", "unknown"]


class TrivyDbStatusOut(BaseModel):
    """
    Response of ``GET /v1/admin/trivy/health``.

    Every numeric / temporal field is optional so the "not yet downloaded"
    case can serialise cleanly. The FE keys empty state off ``last_update is
    None`` or ``freshness == "unknown"``.

    Configuration fields (``refresh_interval_hours``, ``cache_dir``,
    ``repository``) are always present — they reflect runtime env, not
    on-disk state, so they survive the no-DB case.
    """

    last_update: datetime | None = Field(
        default=None,
        description=(
            "``UpdatedAt`` field of the on-disk ``$TRIVY_CACHE_DIR/db/"
            "metadata.json``. ``null`` when the DB has not been downloaded "
            "yet (fresh worker boot)."
        ),
    )
    next_refresh_at: datetime | None = Field(
        default=None,
        description=(
            "``last_update + refresh_interval_hours``. ``null`` when "
            "``last_update`` is unknown."
        ),
    )
    vuln_count: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Total advisories tracked. Best-effort: read from "
            "``metadata.json`` if Trivy populates a count key, otherwise "
            "``null`` — the panel falls back to '—'."
        ),
    )
    db_version: str | None = Field(
        default=None,
        description=(
            "Trivy DB schema descriptor (e.g. ``trivy-db schema v2``). "
            "``null`` before the first download."
        ),
    )
    db_size_bytes: int | None = Field(
        default=None,
        ge=0,
        description="Sum of file sizes inside ``cache_dir/db/`` in bytes.",
    )
    refresh_interval_hours: int = Field(
        ge=1,
        description=(
            "Configured cadence between Trivy DB refreshes. Mirrors "
            "``TRIVY_DB_REFRESH_HOURS`` (default 168h / weekly)."
        ),
    )
    freshness: TrivyDbFreshness = Field(
        description=(
            "``fresh`` (< 7d), ``stale`` (7-14d), ``very_stale`` (> 14d), "
            "or ``unknown`` (DB not yet downloaded)."
        ),
    )
    cache_dir: str = Field(
        description=(
            "Resolved Trivy cache directory the worker reads / writes "
            "against. Useful for operators verifying air-gapped mounts."
        ),
    )
    repository: str = Field(
        description=(
            "OCI repository the worker pulls the DB from. Mirrors "
            "``TRIVY_DB_REPOSITORY`` (default ``ghcr.io/aquasecurity/"
            "trivy-db``)."
        ),
    )


# ---------------------------------------------------------------------------
# CISA KEV feed sync status (Phase C — admin KEV panel)
# ---------------------------------------------------------------------------

# Closed 2-value outcome vocabulary OWNED by tasks/kev_catalog_refresh (it is
# what the task writes into ``kev_sync_state.last_result`` — see the model
# docstring). Mirrored here as a Literal so the FE renderer can ``switch``
# without a default arm, same posture as ``TrivyDbFreshness`` above.
KevSyncResult = Literal["synced", "skipped"]


class KevFeedStatusOut(BaseModel):
    """
    Response of ``GET /v1/admin/kev/health`` — Phase C KEV feed panel.

    Independent panel schema, deliberately NOT a new arm on the
    ``HealthComponent`` name Literal — the aggregated ``/v1/admin/health``
    probe set and the per-feed panels (Trivy DB, KEV) are separate surfaces
    (same split as ``TrivyDbStatusOut``).

    Every sync-derived field is optional: before the first beat tick ever
    runs there is no ``kev_sync_state`` row, and a skipped tick carries no
    counters. The FE keys the empty state off ``last_attempt_at is None``
    ("never ran"). Configuration-derived fields (``enabled``, ``feed_host``,
    ``next_refresh_at``) reflect runtime env / the live beat schedule, so
    they survive the no-row case.
    """

    enabled: bool = Field(
        description=(
            "Mirrors ``KEV_REFRESH_ENABLED``. ``false`` on air-gapped "
            "deployments without a mirror — the beat still ticks but each "
            "tick records a ``disabled`` skip."
        ),
    )
    last_synced_at: datetime | None = Field(
        default=None,
        description=(
            "Timestamp of the last SUCCESSFUL reconcile. NOT moved by "
            "skipped ticks — pair with ``last_attempt_at`` to distinguish "
            "'healthy but idle' from 'attempting and failing'."
        ),
    )
    last_attempt_at: datetime | None = Field(
        default=None,
        description=(
            "Timestamp of the most recent tick of ANY outcome "
            "(``kev_sync_state.updated_at``). ``null`` = the refresh has "
            "never run on this deployment."
        ),
    )
    last_result: KevSyncResult | None = Field(
        default=None,
        description="Outcome of the most recent tick: ``synced`` | ``skipped``.",
    )
    skipped_reason: str | None = Field(
        default=None,
        description=(
            "Why the most recent tick skipped, when ``last_result`` is "
            "``skipped``: ``disabled`` / ``feed_unavailable`` / "
            "``feed_below_sanity_floor`` / ``unexpected:<ExceptionName>``."
        ),
    )
    feed_count: int | None = Field(
        default=None,
        ge=0,
        description="Entries parsed from the CISA feed on the last successful reconcile.",
    )
    listed: int | None = Field(
        default=None,
        ge=0,
        description="Catalog rows flagged / date-corrected on the last successful reconcile.",
    )
    delisted: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Catalog rows cleared (CVE dropped out of the feed) on the last "
            "successful reconcile."
        ),
    )
    duration_ms: int | None = Field(
        default=None,
        ge=0,
        description="Wall-clock duration of the last successful reconcile, in milliseconds.",
    )
    kev_flagged_total: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Live ``count(*)`` of catalog vulnerabilities currently "
            "``kev=true`` (rides the partial index "
            "``ix_vulnerabilities_kev``). ``null`` only when the DB read "
            "failed and the response degraded to config-only."
        ),
    )
    next_refresh_at: datetime | None = Field(
        default=None,
        description=(
            "Next fire time of the daily KEV beat, derived from the live "
            "Celery beat schedule (never a hardcoded copy of the cron "
            "spec). ``null`` if the schedule entry cannot be resolved."
        ),
    )
    feed_host: str | None = Field(
        default=None,
        description=(
            "Host of the configured ``KEV_FEED_URL`` — host only, never the "
            "full URL (an internal mirror URL may carry path tokens). Lets "
            "operators verify air-gapped mirror wiring at a glance."
        ),
    )


# Closed fetch-outcome vocabulary owned by tasks/eol_catalog_refresh (same
# posture as KevSyncResult above).
EolSyncResult = Literal["synced", "skipped"]


MaliciousSyncResult = Literal["synced", "skipped"]


class MaliciousStatusOut(BaseModel):
    """
    Response of ``GET /v1/admin/malicious/health`` — #26 snapshot panel.

    Sibling of :class:`EolStatusOut`. Two fields differ in meaning and are
    worth reading carefully:

    ``snapshot_date`` warns past 60 days rather than EOL's 180. End-of-life
    dates move on a product's release calendar; malicious advisories are
    published daily, so a two-month-old snapshot has stopped answering the
    question it is asked.

    ``newly_flagged`` is the number of catalog rows that went from clear to
    flagged on the last re-stamp — packages already in stock that an advisory
    caught up with. That is the count this beat exists to produce.
    """

    enabled: bool = Field(
        description="Mirrors ``MALICIOUS_ENABLED`` — the flagging itself.",
    )
    refresh_enabled: bool = Field(
        description=(
            "Mirrors ``MALICIOUS_REFRESH_ENABLED`` — the optional snapshot "
            "rebuild. ``false`` (the default) means verdicts come from the "
            "snapshot shipped with the release; the weekly re-stamp still runs."
        ),
    )
    snapshot_date: date | None = Field(
        default=None,
        description=(
            "Date of the snapshot in effect. The panel's staleness signal "
            "(warn past ``MALICIOUS_SNAPSHOT_STALE_DAYS``, default 60). "
            "``null`` when no snapshot loads."
        ),
    )
    snapshot_stale: bool = Field(
        default=False,
        description="Whether ``snapshot_date`` is past the staleness window.",
    )
    purl_count: int = Field(
        default=0,
        ge=0,
        description="Package identifiers carried by the snapshot in effect.",
    )
    ecosystems: list[str] = Field(
        default_factory=list,
        description="Ecosystems the snapshot covers.",
    )
    flagged_total: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Live count of catalog component versions currently "
            "``malicious_state='flagged'`` (rides the partial index). "
            "``null`` only on DB-read degrade."
        ),
    )
    last_synced_at: datetime | None = Field(
        default=None,
        description="Timestamp of the last SUCCESSFUL snapshot rebuild.",
    )
    last_attempt_at: datetime | None = Field(
        default=None,
        description="Most recent beat tick of any outcome. ``null`` = never ran.",
    )
    last_result: MaliciousSyncResult | None = Field(
        default=None,
        description="Fetch outcome of the most recent tick.",
    )
    skipped_reason: str | None = Field(
        default=None,
        description=(
            "Why the most recent fetch skipped: ``disabled`` / "
            "``refresh_disabled`` / ``feed_unavailable`` / "
            "``feed_below_sanity_floor`` / ``unexpected:<ExceptionName>``."
        ),
    )
    stamped: int | None = Field(
        default=None,
        ge=0,
        description="Catalog rows whose verdict changed on the last re-stamp.",
    )
    newly_flagged: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Rows that went clear → flagged on the last re-stamp — packages "
            "already in stock that a new advisory caught up with. Non-zero "
            "means the beat found something no scan would have."
        ),
    )
    next_refresh_at: datetime | None = Field(
        default=None,
        description="Next scheduled beat fire, derived from the live crontab.",
    )


class EolStatusOut(BaseModel):
    """
    Response of ``GET /v1/admin/eol/health`` — Phase M EOL snapshot panel.

    Structural mirror of :class:`KevFeedStatusOut` with the dataset-specific
    additions: the EFFECTIVE snapshot date (max of vendored and fetched — the
    dataset the weekly re-stamp actually used), its origin, and the re-stamp
    counters that update on every tick (the re-stamp half runs even when the
    fetch is disabled).
    """

    enabled: bool = Field(
        description="Mirrors ``EOL_ENABLED`` — the flagging feature itself.",
    )
    refresh_enabled: bool = Field(
        description=(
            "Mirrors ``EOL_REFRESH_ENABLED`` — the optional live fetch. "
            "``false`` (the default) means verdicts come from the vendored "
            "snapshot only; the weekly re-stamp still runs."
        ),
    )
    snapshot_date: date | None = Field(
        default=None,
        description=(
            "Date of the EFFECTIVE dataset — the newer of the vendored "
            "snapshot and the last fetched one. The panel's staleness "
            "signal (warn past 180 days). ``null`` when no dataset loads."
        ),
    )
    snapshot_origin: Literal["vendored", "feed"] | None = Field(
        default=None,
        description="Where the effective dataset came from.",
    )
    rule_count: int = Field(
        default=0,
        ge=0,
        description="Rules in the vendored purl→product whitelist.",
    )
    product_count: int = Field(
        default=0,
        ge=0,
        description="Products carried by the effective dataset.",
    )
    eol_flagged_total: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Live count of catalog component versions currently "
            "``eol_state='eol'`` (rides the partial index "
            "``ix_component_versions_eol``). ``null`` only on DB-read "
            "degrade."
        ),
    )
    last_synced_at: datetime | None = Field(
        default=None,
        description="Timestamp of the last SUCCESSFUL feed fetch.",
    )
    last_attempt_at: datetime | None = Field(
        default=None,
        description=(
            "Timestamp of the most recent beat tick of any outcome "
            "(``eol_sync_state.updated_at``). ``null`` = never ran."
        ),
    )
    last_result: EolSyncResult | None = Field(
        default=None,
        description="Fetch outcome of the most recent tick.",
    )
    skipped_reason: str | None = Field(
        default=None,
        description=(
            "Why the most recent fetch skipped: ``disabled`` / "
            "``refresh_disabled`` / ``feed_unavailable`` / "
            "``feed_below_sanity_floor`` / ``unexpected:<ExceptionName>``."
        ),
    )
    stamped: int | None = Field(
        default=None,
        ge=0,
        description="Catalog rows (re)stamped on the most recent tick.",
    )
    cleared: int | None = Field(
        default=None,
        ge=0,
        description="Stale stamps cleared on the most recent tick.",
    )
    duration_ms: int | None = Field(
        default=None,
        ge=0,
        description="Wall-clock duration of the most recent tick, in milliseconds.",
    )
    next_refresh_at: datetime | None = Field(
        default=None,
        description=(
            "Next fire time of the weekly EOL beat, derived from the live "
            "Celery beat schedule. ``null`` if the entry cannot be resolved."
        ),
    )
    feed_host: str | None = Field(
        default=None,
        description=(
            "Host of ``EOL_FEED_URL_TEMPLATE`` — host only, never the full "
            "URL."
        ),
    )


__all__ = [
    "AdminDiskItem",
    "AdminDiskOut",
    "AdminScanListItem",
    "AdminScanListPage",
    "AuditLogItem",
    "AuditLogListPage",
    "AuditSearchQuery",
    "AuditTargetTable",
    "HealthComponent",
    "HealthStatus",
    "EolStatusOut",
    "EolSyncResult",
    "KevFeedStatusOut",
    "KevSyncResult",
    "ScanStatus",
    "SystemHealthOut",
    "TrivyDbFreshness",
    "TrivyDbStatusOut",
]
