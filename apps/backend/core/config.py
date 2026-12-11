# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Runtime configuration accessors.

CLAUDE.md core rule #11: do not cache environment variables in module-level
constants. Every accessor below calls os.getenv() at the moment it is invoked
so the values stay correct when the process re-reads its environment (e.g.
docker-compose --env-file changes between sessions).
"""

from __future__ import annotations

import ipaddress
import math
import os
from urllib.parse import quote_plus, urlparse

DEFAULT_DATABASE_URL = "postgresql+asyncpg://trustedoss:trustedoss@postgres:5432/trustedoss"
DEFAULT_REDIS_URL = "redis://redis:6379/0"

# C-1: minimum SECRET_KEY length (HS256 JWT). 32 chars is the floor we enforce
# in non-dev environments so an attacker cannot guess the signing key.
_MIN_SECRET_LEN = 32

# Dev-only placeholder. Used only when APP_ENV=dev and SECRET_KEY is unset.
# The string is intentionally self-documenting so a leak is obvious.
_DEV_PLACEHOLDER_SECRET = "dev-only-secret-key-min-32-chars-DO-NOT-USE-IN-PROD"  # noqa: S105

# Words that only appear in a key nobody generated. `.env.example` shipped
# `change-this-to-a-random-secret-key-min-32-chars`, which is 47 characters and
# therefore cleared the length floor above; the no-clone install instructions
# tell operators to `curl` that file down as their `.env`, so every deployment
# that took the quick path and skipped the edit was signing JWTs with a key
# published in a public repository. Anyone could mint a token for any of them.
#
# Matched case-insensitively as substrings, because the failure is a value
# somebody left alone rather than a value somebody typed exactly. None of these
# can occur in a key from the documented generator (`openssl rand -hex 32`):
# each contains at least one letter outside `[0-9a-f]`.
_PLACEHOLDER_SECRET_MARKERS: tuple[str, ...] = (
    "change",
    "replace",
    "placeholder",
    "example",
    "your-secret",
    "your_secret",
    "yoursecret",
    "insecure",
    "do-not-use",
    "donotuse",
    "dev-only",
    "min-32-chars",
)

# A key built from a handful of distinct characters is not random regardless of
# how long it is; `"ab" * 32` clears any length floor. Sixteen distinct
# characters is what a hex key of this length has, so the floor sits well under
# anything the documented generator produces.
_MIN_DISTINCT_SECRET_CHARS = 8


def database_url() -> str:
    """Return the SQLAlchemy async DSN (asyncpg driver) for runtime use.

    Resolution order (Chore O — security review finding fix; marathon
    bundle 8 — L1 role separation):

    1. ``DATABASE_URL_APP`` — runtime DML-only role (``trustedoss_app``).
       Set by install.sh / upgrade.sh after migration 0014 grants the
       role its DML privileges. When set, the runtime cannot DROP
       triggers, ALTER tables, TRUNCATE audit_logs, etc. Migration code
       paths use :func:`database_url_owner` instead.
    2. ``DATABASE_URL`` — single connection string (legacy / dev /
       single-role deployments). Preserves docker-compose dev/prod and
       any operator-supplied DSN. Returned verbatim.
    3. Composed from ``DB_USER`` / ``DB_PASSWORD`` / ``DB_HOST`` / ``DB_NAME``
       (+ optional ``DB_PORT``, default ``5432``). Used by the GCP Cloud Run
       module which mounts ``DB_PASSWORD`` from Secret Manager — building the
       URL at runtime keeps the secret out of Terraform state and out of the
       Cloud Run revision spec.
    4. Fallback to :data:`DEFAULT_DATABASE_URL` so unit tests and local bring-up
       work without explicit configuration.

    Per CLAUDE.md core rule #11 every ``os.getenv`` call happens here at
    invocation time — no module-level caching.

    The composed branch URL-encodes ``DB_PASSWORD`` via ``quote_plus`` so
    passwords containing ``@``, ``:``, ``/``, ``#``, or ``%`` survive the round
    trip into asyncpg's DSN parser.
    """
    runtime_url = os.getenv("DATABASE_URL_APP")
    if runtime_url:
        return runtime_url
    direct = os.getenv("DATABASE_URL")
    if direct:
        return direct

    user = os.getenv("DB_USER")
    password = os.getenv("DB_PASSWORD")
    host = os.getenv("DB_HOST")
    name = os.getenv("DB_NAME")

    # All-or-nothing on the composed path: a partial set is almost always a
    # misconfiguration we want to fail fast on (rather than silently falling
    # through to DEFAULT_DATABASE_URL and hitting a confusing auth error).
    composed = [user, password, host, name]
    if any(composed):
        missing = [
            label
            for label, value in (
                ("DB_USER", user),
                ("DB_PASSWORD", password),
                ("DB_HOST", host),
                ("DB_NAME", name),
            )
            if not value
        ]
        if missing:
            raise RuntimeError(
                "DATABASE_URL not set and composed DB_* env vars incomplete; "
                f"missing: {', '.join(missing)}"
            )
        # `missing` empty implies all four are set — narrow types for mypy.
        assert user is not None
        assert password is not None
        assert host is not None
        assert name is not None
        port = os.getenv("DB_PORT", "5432")
        # asyncpg accepts host=/cloudsql/... as a unix socket path encoded in
        # the host segment (Cloud SQL Auth Proxy). quote_plus on the password
        # is the only piece that needs URL escaping; the host comes from
        # operator-controlled Terraform variables.
        return f"postgresql+asyncpg://{user}:{quote_plus(password)}@{host}:{port}/{name}"

    return DEFAULT_DATABASE_URL


def database_url_sync() -> str:
    """
    Sync DSN derived from :func:`database_url`.

    Alembic runs migrations through the synchronous engine (psycopg2) while the
    application uses asyncpg. We strip the ``+asyncpg`` suffix here so callers
    do not have to think about driver dialects.
    """
    raw = database_url()
    return raw.replace("postgresql+asyncpg://", "postgresql://")


def database_url_owner() -> str:
    """Return the DSN for the migration-owning role (Marathon bundle 8 / L1).

    Resolution order:

    1. ``DATABASE_URL_OWNER`` — explicit owner DSN (``trustedoss_owner``
       in the L1 split deployment). Used by ``alembic/env.py`` so DDL
       (CREATE / ALTER / DROP) runs as a role with table ownership.
    2. ``DATABASE_URL`` — legacy single-role fallback. Dev / CI use
       this; the migration's GRANT block is a no-op when the
       ``trustedoss_app`` runtime role doesn't exist.
    3. Composed ``DB_*`` env or ``DEFAULT_DATABASE_URL`` — same fallback
       chain as :func:`database_url`.

    Critical: this MUST NOT silently fall back to ``DATABASE_URL_APP``.
    If only the runtime URL is set, alembic would try to run DDL as a
    role without the necessary privileges and fail mid-migration.
    Operators following the L1 procedure set BOTH env vars; mixing
    them is an invalid configuration.

    Per CLAUDE.md core rule #11 — read at call time.
    """
    owner_url = os.getenv("DATABASE_URL_OWNER")
    if owner_url:
        return owner_url
    # Fall back to the legacy single-role DSN. We deliberately do NOT
    # consult DATABASE_URL_APP here — see docstring.
    direct = os.getenv("DATABASE_URL")
    if direct:
        return direct
    # Compose from DB_* env or use the default — duplicate the
    # database_url() composition path so the owner fallback shape stays
    # symmetric with the runtime fallback shape.
    user = os.getenv("DB_USER")
    password = os.getenv("DB_PASSWORD")
    host = os.getenv("DB_HOST")
    name = os.getenv("DB_NAME")
    if any([user, password, host, name]):
        if not all([user, password, host, name]):
            raise RuntimeError(
                "DATABASE_URL_OWNER unset and composed DB_* env vars "
                "incomplete; specify DATABASE_URL_OWNER or fill all of "
                "DB_USER / DB_PASSWORD / DB_HOST / DB_NAME"
            )
        assert user and password and host and name
        port = os.getenv("DB_PORT", "5432")
        return f"postgresql+asyncpg://{user}:{quote_plus(password)}@{host}:{port}/{name}"
    return DEFAULT_DATABASE_URL


def database_url_owner_sync() -> str:
    """Sync owner DSN — used by alembic/env.py (psycopg2)."""
    raw = database_url_owner()
    return raw.replace("postgresql+asyncpg://", "postgresql://")


def redis_url() -> str:
    return os.getenv("REDIS_URL", DEFAULT_REDIS_URL)


# ---------------------------------------------------------------------------
# B1 — connection-pool tuning (concurrency / stability for hundreds of
# simultaneous users).
#
# SQLAlchemy's QueuePool defaults (pool_size=5, max_overflow=10) cap the
# FastAPI process at ~15 connections, which exhausts under a few dozen
# concurrent request handlers each holding a session across an awaited DB
# round-trip. We raise the ceiling and expose every knob via os.getenv so an
# operator can match the pool to their Postgres `max_connections` budget
# without a rebuild (CLAUDE.md core rule #11 — read at call time, no
# module-level caching).
#
# Sizing guidance (per process):
#   total connections = pool_size + max_overflow
# Multiply by the number of uvicorn workers AND add the Celery worker pools
# (see *_sync helpers below) to stay under Postgres `max_connections`. W2
# (concurrency-scaling-plan-2026-08-22.md §1.6) found the PREVIOUS defaults
# (20 + 10 = 30 per FastAPI process) already over budget on their own once
# multiplied by the image's baked-in 4 uvicorn workers (120, before the
# Celery worker + beat pools are even added); the docstring said "leaves
# generous headroom" while the arithmetic said otherwise. The defaults below
# (5 + 3 = 8 per FastAPI process; 3 + 3 = 6 per Celery worker/beat process)
# are sized so every deployment shape this repo ships (prod/dev/demo compose,
# Helm) fits under its Postgres `max_connections` with the process-count
# multiplier applied; see `core.connection_budget` for the shared formula
# and `.env.example`'s worked examples for the per-deployment numbers.
# ---------------------------------------------------------------------------


# L2 (security review): upper bounds on the connection-pool knobs. A typo
# like ``DB_POOL_SIZE=100000`` would otherwise have each FastAPI/Celery process
# try to open tens of thousands of connections, blowing past Postgres'
# ``max_connections`` (default 100) and DoS-ing the very database the pool is
# meant to serve. We clamp each knob to a generous ceiling — high enough that
# no legitimate single-process deployment is constrained, low enough that a
# fat-finger cannot exhaust ``max_connections``. Per-process total connections
# are ``pool_size + max_overflow``; with the ceilings below a single process
# tops out at 200 + 200 = 400, which an operator running that hot would have
# raised ``max_connections`` for deliberately.
_MAX_POOL_SIZE = 200
_MAX_POOL_OVERFLOW = 200
# Timeout / recycle are time values, not connection counts, but an absurd value
# (a multi-hour acquire timeout, a recycle age of years) is still a misconfig
# worth bounding so the pool stays responsive / fresh.
_MAX_POOL_TIMEOUT_SECONDS = 3600  # 1h — far past any sane acquire wait
_MAX_POOL_RECYCLE_SECONDS = 86_400  # 24h — past any proxy idle-reaper window


def _int_env(name: str, default: int, *, minimum: int = 0, maximum: int | None = None) -> int:
    """Parse an int env var, clamping to ``[minimum, maximum]`` and ignoring junk.

    A misconfigured pool size (negative, zero where positive is required, a
    non-numeric string, or an absurdly large typo) must never crash engine
    construction at startup *or* let a single fat-finger exhaust Postgres'
    ``max_connections``. We fall back to the default on junk, clamp up to
    ``minimum`` (lower bound), and — when ``maximum`` is given — clamp down to
    ``maximum`` (upper bound). An over-the-ceiling value is logged at WARNING
    so the operator notices the typo instead of silently running clamped.
    """
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        value = default
    else:
        try:
            value = int(raw)
        except ValueError:
            value = default
    value = max(value, minimum)
    if maximum is not None and value > maximum:
        # Local import keeps config import-time free of the logging stack.
        import structlog

        structlog.get_logger("config").warning(
            "config.int_env_clamped_to_max",
            env_var=name,
            requested=value,
            clamped_to=maximum,
        )
        value = maximum
    return value


def _float_env(name: str, default: float, *, minimum: float, maximum: float) -> float:
    """Parse a float env var, clamping to ``[minimum, maximum]`` and ignoring junk.

    The float counterpart of :func:`_int_env`, with two differences that the
    type forces:

    - ``NaN`` and the infinities parse fine as floats but break every
      comparison they take part in (``x >= nan`` is always False), so a guard
      threshold set to one silently stops guarding. They are treated as junk.
    - Both bounds are required. An unbounded float knob has no safe reading of
      "0 or negative means disabled" the way an int cap does; a threshold that
      lands outside its meaningful range is a typo, not an opt-out.

    Junk and out-of-range values both emit a WARNING naming the variable. An
    operator who typed the value needs to learn that the deployment is not
    running what they wrote: silently falling back is how a misconfiguration
    survives to the next incident.
    """
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default

    def _warn(event: str, **fields: object) -> None:
        # Local import keeps config import-time free of the logging stack.
        import structlog

        structlog.get_logger("config").warning(event, env_var=name, **fields)

    try:
        value = float(raw)
    except ValueError:
        _warn("config.float_env_invalid", fell_back_to=default)
        return default
    if not math.isfinite(value):
        _warn("config.float_env_invalid", fell_back_to=default)
        return default
    if value < minimum:
        _warn("config.float_env_clamped_to_min", requested=value, clamped_to=minimum)
        return minimum
    if value > maximum:
        _warn("config.float_env_clamped_to_max", requested=value, clamped_to=maximum)
        return maximum
    return value


def db_pool_size() -> int:
    """Persistent connections kept open by the async (FastAPI) engine pool.

    W2: 5 (default) is sized against the *process count*, not just one
    process; the image bakes 4 uvicorn workers, so this multiplies by 4
    before it even reaches Postgres. See the module-level sizing comment
    above and `core.connection_budget`.
    """
    return _int_env("DB_POOL_SIZE", 5, minimum=1, maximum=_MAX_POOL_SIZE)


def db_max_overflow() -> int:
    """Burst connections allowed above ``db_pool_size()`` under load.

    0 is valid (hard cap at pool_size); negative is clamped to 0; an absurd
    value is clamped down to ``_MAX_POOL_OVERFLOW`` (L2).
    """
    return _int_env("DB_MAX_OVERFLOW", 3, minimum=0, maximum=_MAX_POOL_OVERFLOW)


def db_pool_timeout_seconds() -> int:
    """Seconds a request waits for a free connection before raising.

    Bounds tail latency: a request that cannot get a connection within this
    window fails fast (and surfaces as a 500 problem+json) instead of hanging
    the worker indefinitely under a connection stampede.
    """
    return _int_env("DB_POOL_TIMEOUT", 30, minimum=1, maximum=_MAX_POOL_TIMEOUT_SECONDS)


def db_pool_recycle_seconds() -> int:
    """Recycle a pooled connection after this many seconds of age.

    Defends against Postgres / proxy idle-connection reaping (PgBouncer,
    Cloud SQL, stateful firewalls drop idle TCP after ~30-60 min). 1800s
    (30 min) keeps connections fresh well inside typical reaper windows.
    -1 disables recycling. An absurdly large value is clamped down to
    ``_MAX_POOL_RECYCLE_SECONDS`` (24h) so a typo cannot effectively disable
    recycling (the -1 disable sentinel is below the ceiling and unaffected).
    """
    return _int_env("DB_POOL_RECYCLE", 1800, minimum=-1, maximum=_MAX_POOL_RECYCLE_SECONDS)


def db_sync_pool_size() -> int:
    """Persistent connections for the sync (Celery worker) engine pool.

    Celery worker concurrency is low (default 2), so each worker process needs
    far fewer connections than a FastAPI process. Kept on a separate env var
    so operators can tune worker pools independently of the API pool. Clamped
    up to ``_MAX_POOL_SIZE`` (L2) so a typo cannot exhaust max_connections.
    W2: this budget applies per WORKER PROCESS *and* per beat process, both of
    which multiply by their own replica counts; see `core.connection_budget`.
    """
    return _int_env("DB_SYNC_POOL_SIZE", 3, minimum=1, maximum=_MAX_POOL_SIZE)


def db_sync_max_overflow() -> int:
    """Burst connections above ``db_sync_pool_size()`` for the Celery engine."""
    return _int_env("DB_SYNC_MAX_OVERFLOW", 3, minimum=0, maximum=_MAX_POOL_OVERFLOW)


# ---------------------------------------------------------------------------
# W1: uvicorn worker count, a REAL knob.
#
# ``apps/backend/Dockerfile.prod``'s CMD reads UVICORN_WORKERS at container
# start (``${UVICORN_WORKERS:-4}`` inside an explicit ``sh -c``, evaluated at
# runtime, not a Dockerfile ARG/ENV substitution baked in at build time), so
# this accessor and the process uvicorn actually launched with always agree.
# Before W1, `core.connection_budget`'s estimate and the actual worker count
# were two independently-set values (a now-removed CONN_BUDGET_UVICORN_WORKERS
# hint vs. whatever the image/compose `command:` happened to bake in); an
# operator changing one without the other left the boot-time warning wrong.
# Reading the real env var here removes that double-configuration state.
# ---------------------------------------------------------------------------

_MAX_CONN_BUDGET_REPLICAS = 256


def uvicorn_workers() -> int:
    """How many uvicorn worker processes THIS container was launched with.

    Default 4 matches ``Dockerfile.prod``'s CMD default for an unset env
    (a bare ``docker run`` with no compose/Helm wiring). Minimum 1: zero
    workers would mean no server. Read at call time (rule #11): this only
    describes what the CMD already did at process start, it cannot change a
    running process's actual worker count.
    """
    return _int_env("UVICORN_WORKERS", 4, minimum=1, maximum=_MAX_CONN_BUDGET_REPLICAS)


# ---------------------------------------------------------------------------
# W2: connection-budget fleet-shape hints (informational only).
#
# The backend process cannot see how many sibling CONTAINERS exist (there is
# no env var a container can read to learn its own replica count), unlike
# uvicorn worker count above, which W1 turned into a real, directly-readable
# knob. These two remain estimates only, so `core.connection_budget` can
# still total this deployment's connection draw and warn at boot if it is
# over the Postgres `max_connections` the database actually reports. Set
# them to match how you actually run the containers; a mismatch only
# weakens the boot-time warning, it does not change how many connections the
# pools actually open (that is governed entirely by DB_POOL_SIZE /
# DB_MAX_OVERFLOW / DB_SYNC_* above, multiplied by however many processes
# you actually run).
#
# Defaults mirror this repo's own production docker-compose.yml (1 backend
# container, 1 worker container) so an operator who deploys with the shipped
# defaults and never touches these gets an accurate warning without any
# extra setup.
# ---------------------------------------------------------------------------


def conn_budget_backend_replicas() -> int:
    """How many backend CONTAINERS/PODS this deployment runs.

    Plain `docker-compose up` never scales the backend service (no
    `deploy.replicas`), so the compose default is 1. The Helm chart sets this
    from `.Values.backend.replicaCount` (default 2).
    """
    return _int_env("CONN_BUDGET_BACKEND_REPLICAS", 1, minimum=1, maximum=_MAX_CONN_BUDGET_REPLICAS)


def conn_budget_worker_replicas() -> int:
    """How many Celery worker CONTAINERS/PODS this deployment runs.

    Compose's `WORKER_REPLICAS` only takes effect under Docker Swarm's
    `deploy.replicas` (plain `docker-compose up` ignores it; operators scale
    with `--scale worker=N` instead), so it cannot double as this hint. Set
    this to match whichever scaling method you actually use; the Helm chart
    sets it to the scan and default worker replica counts. Default 2, the
    compose shape (one `worker-scan` and one `worker-default`).
    """
    return _int_env("CONN_BUDGET_WORKER_REPLICAS", 2, minimum=1, maximum=_MAX_CONN_BUDGET_REPLICAS)


def conn_budget_security_check_replicas() -> int:
    """Security check workers in the deployment, for the connection budget."""
    return _int_env(
        "CONN_BUDGET_SECURITY_CHECK_REPLICAS", 1, minimum=0, maximum=_MAX_CONN_BUDGET_REPLICAS
    )


def conn_budget_engine_replicas() -> int:
    """BomLens engine workers in the deployment, for the connection budget."""
    return _int_env("CONN_BUDGET_ENGINE_REPLICAS", 1, minimum=0, maximum=_MAX_CONN_BUDGET_REPLICAS)


def db_sync_pool_timeout_seconds() -> int:
    """Connection-acquire timeout (seconds) for the Celery sync engine."""
    return _int_env("DB_SYNC_POOL_TIMEOUT", 30, minimum=1, maximum=_MAX_POOL_TIMEOUT_SECONDS)


def db_sync_pool_recycle_seconds() -> int:
    """Connection recycle age (seconds) for the Celery sync engine."""
    return _int_env("DB_SYNC_POOL_RECYCLE", 1800, minimum=-1, maximum=_MAX_POOL_RECYCLE_SECONDS)


# ---------------------------------------------------------------------------
# B1 — scan-trigger abuse controls.
#
# Two independent layers guard the scan-trigger surface against abuse and
# accidental overload from hundreds of concurrent users:
#
#   1. Per-user rate limit (slowapi) on POST /v1/projects/{id}/scans — caps
#      how *fast* a single authenticated user can fire triggers.
#   2. Per-team concurrent-scan cap (counted in the service) — caps how *many*
#      scans one team can have queued+running at once, protecting the shared
#      Celery worker pool from a single team's burst.
#
# These are stability caps, distinct from free-tier *quota* (project count /
# daily scan budget), which is a separate concern (bundle 5).
# ---------------------------------------------------------------------------


def scan_trigger_rate_limit() -> str:
    """slowapi limit string for POST /v1/projects/{id}/scans (per user).

    Format is slowapi's ``"<n>/<period>"`` (e.g. ``"20/minute"``). Keyed by
    authenticated user id (falling back to client IP for anonymous callers —
    though the route requires auth, so the fallback only matters for malformed
    tokens). Default 20/minute is generous for interactive use and CI bursts
    while still throttling a runaway script.
    """
    return os.getenv("SCAN_TRIGGER_RATE_LIMIT", "20/minute")


def api_read_rate_limit() -> str:
    """slowapi limit string for api-key-accepting read GETs (per actor).

    Covers the scan-status / SBOM-conformance polling endpoints that the CI
    scan-action hits with a ``tos_`` API key. Those routes had NO limiter
    decorator, and because the limiter is decorator-opt-in
    (``default_limits=[]``) an undecorated route has zero throttling. Every
    miss in :func:`services.api_key_service.authenticate_api_key` pays a
    constant-time dummy bcrypt (cost 12, ~50-100ms CPU), so an unbounded flood
    of ``Authorization: Bearer tos_...`` requests on these GETs is a CPU
    exhaustion amplifier (security review, low severity).

    Keyed by actor via ``_authenticated_user_key`` (``apikey:<prefix>`` for a
    key, ``user:<sub>`` for a JWT, ``ip:<addr>`` otherwise) so the key-prefix
    bucket caps failed/garbage ``tos_`` floods BEFORE the bcrypt verify on the
    hot path. Default 60/minute is generous for a CI poller (typically 1 req
    every few seconds) while bounding abuse.
    """
    return os.getenv("API_READ_RATE_LIMIT", "60/minute")


def api_key_last_used_at_update_interval_seconds() -> int:
    """Minimum gap between ``api_keys.last_used_at`` write commits (A2).

    concurrency-scaling-plan-2026-08-22.md §1.3 / §3.3 (A2): before this,
    every successful API-key authentication ran a write transaction to
    stamp ``last_used_at`` with the current time on the auth hot path, and
    the code's own comment already called that write best-effort. Under
    CI-heavy traffic a single scan polls the same key repeatedly over its
    ~20-minute run (trigger, status polls, result reads;
    concurrency-scaling-plan-2026-08-22.md §0.2 G6), so that was a write
    transaction per request for a column nothing reads at per-request
    granularity.

    CONTRACT CHANGE (services.api_key_service.authenticate_api_key):
    ``last_used_at`` no longer means "the instant of the most recent use".
    It means "used at some point within this interval". Two uses inside
    one interval leave the first commit's value unchanged; the write is
    skipped, not merely delayed. This is documented for operators in
    docs-site's API-key admin guide. The key-list UI (IntegrationsPage)
    still renders the raw value with no in-UI explanation of the coarser
    resolution; adding that note there is a follow-up for frontend-dev.

    Default 900s (15 minutes), chosen to be short enough that an admin
    scanning the API-keys list for "is this key still alive" (the
    operational purpose this column actually serves; nothing consumes it
    at finer grain) sees an answer stale by at most a coffee break, and
    long enough that a scan's burst of polling requests collapses from
    one write per request to one or two writes for the whole run. Read at
    call time per CLAUDE.md core rule #11.
    """
    return int(os.getenv("API_KEY_LAST_USED_AT_UPDATE_INTERVAL_SECONDS", "900"))


def search_rate_limit() -> str:
    """slowapi limit string for the global search endpoint (per actor).

    Global search (``GET /v1/search``) matches a leading-wildcard ``ILIKE`` over
    ``components`` / ``vulnerabilities``, served by the GIN trigram indexes from
    migration ``0043_search_trigram_indexes`` (``pg_trgm`` + ``gin_trgm_ops`` on
    ``components.name``, ``components.purl``, ``vulnerabilities.external_id``,
    and ``vulnerabilities.summary``) rather than a sequential scan. Trigram
    indexing only serves substrings of 3+ characters, which is exactly the
    floor ``services.search_service.MIN_QUERY_LEN`` enforces (raised from 2,
    concurrency-scaling plan Q1): a query the endpoint accepts always has an
    index to use. The ⌘K palette fires one
    debounced query per keystroke, so search gets its OWN, tighter budget
    instead of sharing the CI-poll ``api_read_rate_limit`` bucket, bounding
    the short-query scan-cost amplifier a scripted client could otherwise
    drive (security-review H-2, Low-1). Keyed per actor via
    ``_authenticated_user_key``. Default 20/minute comfortably covers
    interactive typing while capping abuse.
    """
    return os.getenv("SEARCH_RATE_LIMIT", "20/minute")


def external_package_lookup_rate_limit() -> str:
    """slowapi limit string for ``GET /v1/external-packages`` (per actor).

    Unlike ``search_rate_limit``, every call here is a real round trip to a
    third party (``api.deps.dev``), not an indexed local query, so it is
    kept more conservative even though the endpoint is submit-triggered
    (a button click, not per-keystroke). Default 10/minute. Keyed per actor
    via ``_authenticated_user_key``.
    """
    return os.getenv("EXTERNAL_PACKAGE_LOOKUP_RATE_LIMIT", "10/minute")


def external_advisory_lookup_rate_limit() -> str:
    """slowapi limit string for ``GET /v1/external-advisories/{id}`` (per actor).

    This one rides the ``/search`` page's existing debounced typing flow
    (a CVE/GHSA-shaped search term triggers it automatically, the same
    cadence as ``search_rate_limit``), not a deliberate button click like
    the package lookup, so it gets the same 20/minute budget as
    ``search_rate_limit`` rather than the package lookup's tighter one.
    Keyed per actor via ``_authenticated_user_key``.
    """
    return os.getenv("EXTERNAL_ADVISORY_LOOKUP_RATE_LIMIT", "20/minute")


def group_search_rate_limit() -> str:
    """slowapi limit string for ``GET /v1/groups``'s flat-search mode (per actor).

    group-hierarchy Phase 6 security review: this endpoint (Phase 4 PR 4-A)
    had no rate limit at all before its search mode gained a new caller --
    the project-creation form's live-typing combobox (``TeamCombobox.tsx``),
    which fires the same per-keystroke pattern ``search_rate_limit`` exists to
    bound. Unlike global search, this endpoint's ``q`` match
    (``Group.name.ilike('%...%')``, ``services.group_directory_service.
    list_groups``) has no trigram index behind it -- the ``groups`` table is
    small enough at realistic scale that this is a bounded-request-rate
    concern, not a missing-index one, so this reuses ``search_rate_limit``'s
    exact budget (20/minute) rather than inventing a separate figure with no
    evidence behind it. Keyed per actor via ``_authenticated_user_key``.

    Only the search branch is expensive to bound this way -- the drill-down
    branch (``q`` unset) is a plain indexed ``parent_group_id`` lookup, the
    same cost shape ``GET /v1/admin/teams`` already runs unthrottled, so
    this limit applies to the whole endpoint rather than trying to split
    the two modes across two routes for one cost difference.
    """
    return os.getenv("GROUP_SEARCH_RATE_LIMIT", "20/minute")


def csv_export_rate_limit() -> str:
    """slowapi limit string for the table CSV exports (per actor).

    An export walks its list service a page at a time up to the 100k row cap,
    so one request is on the order of a couple of hundred list queries, each a
    large join, and it holds a pooled connection for the whole stream. Sharing
    the search or read bucket would misprice it by two orders of magnitude:
    twenty exports a minute is not twenty searches a minute, it is four
    thousand list queries and twenty held connections.

    The budget is per actor rather than per team, because the cost is paid by
    the database the whole deployment shares and a team is not a unit of
    restraint. Default 5/minute leaves interactive use untouched (a person
    clicks Export, waits for the file, maybe re-narrows and clicks again) while
    making a scripted walk pointless.
    """
    return os.getenv("CSV_EXPORT_RATE_LIMIT", "5/minute")


def ticket_status_refresh_rate_limit() -> str:
    """slowapi limit string for the ticket-status refresh button (per actor).

    A deliberate button click, like the package lookup, but each call also
    spends the organization's one shared tracker credential against a
    third-party host, so it gets the package lookup's conservative budget
    rather than a looser one. Keyed per actor via ``_authenticated_user_key``.
    """
    return os.getenv("TICKET_STATUS_REFRESH_RATE_LIMIT", "10/minute")


def scan_concurrency_cap_per_team() -> int:
    """Max concurrent (queued+running) scans allowed per team.

    When a trigger would push the team's active-scan count to this value or
    above, the service raises ``ConcurrentScanLimitExceeded`` (429). 0 or a
    negative value disables the cap entirely (treated as "unlimited") so an
    operator can opt out without code changes; this is intentional — the
    per-user rate limit and the per-project active-scan unique index still
    apply.
    """
    return _int_env("SCAN_CONCURRENCY_CAP_PER_TEAM", 10, minimum=0)


# Percent-used range within which the workspace disk guard is a guard at all.
# Below the floor it blocks every scan on a volume that is mostly empty, which
# reads as "nothing is scanning" rather than as a threshold; above 100 it can
# never trip. The admin dashboard warns at 80 and calls 90 critical, and the
# on-call runbook has operators raise this to 98 to drain a full volume, so the
# usable band sits well inside these bounds.
_MIN_DISK_HARD_LIMIT_PCT = 50.0
_MAX_DISK_HARD_LIMIT_PCT = 100.0


def disk_hard_limit_pct() -> float:
    """Workspace percent-used at or above which new scans are refused.

    Default 95: below the point where any single scan can exhaust the volume,
    above the dashboard's 90 critical mark so the operator sees the warning
    before the guard starts refusing work. Set it to 100 to leave the guard
    effectively off.

    Junk falls back to the default and an out-of-range value is clamped, both
    with a WARNING. Before this went through :func:`_float_env` a non-numeric
    value raised out of the guard, a 500 on the webhook receiver, which the
    Git host answers by retrying, and ``0`` made every delivery report
    ``skipped_disk_full`` without a word in the log.
    """
    return _float_env(
        "DISK_HARD_LIMIT_PCT",
        95.0,
        minimum=_MIN_DISK_HARD_LIMIT_PCT,
        maximum=_MAX_DISK_HARD_LIMIT_PCT,
    )


#: Filesystems the disk guard checks besides the workspace one. See
#: :func:`disk_guard_extra_paths` for why the workspace path alone is not
#: enough. ``/`` is the container's own root, which is where every toolchain
#: cache lands when nothing is mounted over the worker's ``HOME``.
_DEFAULT_DISK_GUARD_EXTRA_PATHS = "/"


def disk_guard_extra_paths() -> list[str]:
    """Extra filesystems the scan disk guard must check, beyond the workspace.

    The guard used to read ``WORKSPACE_HOST_PATH`` and nothing else, which is
    correct only while the workspace shares a filesystem with everything else
    a scan writes. It usually does not. Putting the workspace on network
    storage is the documented way to scan a corpus larger than one host's
    disk, and the moment an operator does that, ``statvfs`` on the workspace
    reports the *network* volume while the toolchain caches a scan fills
    (Maven, npm, Go, NuGet, the license index, all pinned under the worker's
    ``HOME``) keep growing on the container's own filesystem, which nothing
    was watching. A 26 GB root partition reached 100% that way with the guard
    reporting 12% and the dashboard agreeing; the Docker daemon went down with
    it, and no scan was ever refused.

    So the default is ``/``: the container root, which holds the writable
    layer unless a volume is mounted over it. Operators who split caches or
    Postgres onto their own mounts add them here, comma-separated. Blank
    entries are dropped, and a path that does not resolve is skipped by the
    guard with a warning rather than blocking every scan.

    Set to an empty string to check only the workspace (the old behaviour).
    """
    raw = os.getenv("DISK_GUARD_EXTRA_PATHS")
    if raw is None:
        raw = _DEFAULT_DISK_GUARD_EXTRA_PATHS
    return [part.strip() for part in raw.split(",") if part.strip()]


# The webhook receivers are the one unauthenticated surface that does real
# work before it knows who is calling: the HMAC (GitHub) or shared token
# (GitLab) can only be checked once the body has been read and the repository
# resolved, because the signature covers the body. Both knobs below bound what
# a single anonymous caller can make the process spend getting that far.
#
# The floor is generous enough for any real delivery; the ceiling is what
# GitHub itself refuses to deliver above, so nothing under it can be rejected
# here that the Git host would have sent.
_MIN_WEBHOOK_BODY_BYTES = 64 * 1024
_MAX_WEBHOOK_BODY_BYTES = 25 * 1024 * 1024


def webhook_max_body_bytes() -> int:
    """Largest webhook body the receivers will read. Past it they answer 413.

    Default 2 MiB. GitHub caps a push payload's commit list and refuses to
    deliver above 25 MB, so a real delivery is orders of magnitude smaller;
    the headroom is for a pull request with a very long body.
    """
    return _int_env(
        "WEBHOOK_MAX_BODY_BYTES",
        2 * 1024 * 1024,
        minimum=_MIN_WEBHOOK_BODY_BYTES,
        maximum=_MAX_WEBHOOK_BODY_BYTES,
    )


def webhook_rate_limit() -> str:
    """slowapi limit string for the webhook receivers, keyed on source IP.

    IP is the only identity available before the signature is checked, and a
    Git host delivers every repository's events from a shared address range,
    so the budget has to cover an organisation's whole push traffic. 120/minute
    is far above what a busy install sends and far below what makes the parse
    work worth attempting as a flood.

    A 429 here costs a delivery: GitHub does not retry on its own, it only
    offers manual redelivery. Raise this rather than lose events if a large
    install trips it.
    """
    return os.getenv("WEBHOOK_RATE_LIMIT", "120/minute")


def placeholder_secret_reason(value: str) -> str | None:
    """Why ``value`` is unusable as key material, or ``None`` if it is fine.

    Length alone does not separate a real key from one nobody generated: the
    placeholder this exists for was 47 characters.

    This recognises the shipped template and values written like it. It is not
    a general judgement about whether a key was generated, and it cannot be:
    a hand-typed `qwertyuiopasdfghjklzxcvbnm1234567890` carries no marker, is
    aperiodic and has 36 distinct characters. The defence against that one is
    that it was never published. Do not read a pass here as "this key is
    strong"; read it as "this is not the key we shipped".

    Deliberately NOT a character-class rule. The generator the installation
    guides tell operators to run is ``openssl rand -hex 32``, whose output is
    lowercase hex: two classes. Requiring three would reject every correctly
    generated key and teach people to weaken one until it was accepted.
    """
    lowered = value.lower()
    for marker in _PLACEHOLDER_SECRET_MARKERS:
        if marker in lowered:
            return f"it contains {marker!r}, so it is a template value, not a generated one"

    if len(set(value)) < _MIN_DISTINCT_SECRET_CHARS:
        return (
            f"it is built from only {len(set(value))} distinct characters "
            f"(at least {_MIN_DISTINCT_SECRET_CHARS} expected)"
        )

    # A repeated block is long without being random. The doubled-string trick
    # finds the shortest period: a non-periodic string only reappears in its own
    # double at the halfway point.
    if (value + value).find(value, 1) != len(value):
        return "it is one short block repeated, so its real length is much smaller"

    return None


def _require_generated_secret(name: str, value: str) -> None:
    """Raise unless ``value`` looks like key material somebody generated.

    Startup is the right place to fail. Accepting a published placeholder does
    not degrade anything visibly: the portal comes up, tokens verify, and the
    only sign of trouble is that someone else can mint them too.
    """
    reason = placeholder_secret_reason(value)
    if reason is not None:
        raise RuntimeError(
            f"{name} is not a usable secret: {reason}. "
            "Generate one with `openssl rand -hex 32` and set it in your .env."
        )


def secret_key() -> str:
    """
    Return the JWT signing key.

    C-1 (security review blocker): in non-dev environments SECRET_KEY MUST
    be set explicitly to a value of at least _MIN_SECRET_LEN characters. dev
    falls back to a clearly-marked placeholder so local bring-up still works.

    Raises:
        RuntimeError: when APP_ENV != 'dev' and SECRET_KEY is missing or too
            short. main.py's lifespan calls this once at startup so the
            process fails fast rather than booting with a weak key.
    """
    raw = os.getenv("SECRET_KEY")
    env = app_env()

    if raw is None or raw == "":
        if env == "dev":
            return _DEV_PLACEHOLDER_SECRET
        raise RuntimeError(
            "SECRET_KEY is required in non-dev environments " f"(set >={_MIN_SECRET_LEN} chars)"
        )

    if len(raw) < _MIN_SECRET_LEN:
        raise RuntimeError(
            f"SECRET_KEY must be at least {_MIN_SECRET_LEN} characters " f"(got {len(raw)})"
        )

    # dev is exempt on purpose: it is where the self-documenting placeholder is
    # meant to be used, and the branch above hands it out unprompted.
    if env != "dev":
        _require_generated_secret("SECRET_KEY", raw)
    return raw


_API_KEY_HMAC_SECRET_ENV = "API_KEY_HMAC_SECRET"  # noqa: S105 -- env var name, not a secret value

# Same floor as SECRET_KEY (_MIN_SECRET_LEN): both are HMAC/signing key
# material and there is no reason to accept a weaker one here.
_MIN_API_KEY_HMAC_SECRET_LEN = _MIN_SECRET_LEN


def api_key_hmac_secret() -> str:
    """Return the server-side key used to hash API-key secrets (A5).

    concurrency-scaling-plan-2026-08-22.md §1.5 / §3.3 (A5): API-key secrets
    are 192-bit random values (``secrets.token_urlsafe(24)``), not
    human-chosen passwords, so bcrypt's deliberate slowness defends nothing
    here (the only recovery path for a leaked hash is exhaustive search
    over the same 192 bits either way, an infeasible size regardless of hash
    speed). What it does cost is real CPU on every authenticated request
    (~213ms/call measured at cost 12; 3.6 cores at the plan's T3 target
    rate). A keyed hash (HMAC-SHA256) is the standard replacement for
    machine credentials of this shape: correctness now depends on knowing
    this server-side key, not on the hash function being slow. See
    ``core.security.hash_api_key_secret`` / ``verify_api_key_hmac``.

    Resolution order mirrors ``core.crypto``'s ``GITHUB_APP_ENCRYPTION_KEY``
    (a DEDICATED key, deliberately not a reuse of ``secret_key()``), with
    ONE deliberate difference in how strict the fail-closed check is (see
    point 3):

      1. ``API_KEY_HMAC_SECRET``, a dedicated, rotatable secret. This is the
         path every non-dev deployment must use. Reusing ``SECRET_KEY``
         (which signs every JWT) was considered and rejected: that key's
         blast radius is every session in the system, and binding the
         API-key hash to it means a leak of either secret compromises both
         credential families at once, and rotating one to contain a leak
         silently invalidates the other. A dedicated key keeps the two
         credential systems independently rotatable and independently
         contained.
      2. If unset, DERIVE one deterministically (dev/CI convenience) from
         ``secret_key()`` via a domain-separated SHA-256 digest, so local
         bring-up needs no extra configuration. Domain separation (a fixed
         label distinct from any other derivation in this codebase) keeps
         this derived value different from e.g. ``core.crypto``'s derived
         Fernet key even though both start from the same ``SECRET_KEY``.
      3. Fail-closed on ``app_env() != "dev"`` (NOT just ``"prod"``): a
         missing dedicated key RAISES rather than deriving, in staging as
         well as prod. This is stricter than ``core.crypto``'s
         ``GITHUB_APP_ENCRYPTION_KEY`` check, which only fails closed in
         ``"prod"`` and still derives in staging. The two intentionally
         differ: GitHub App credential storage is an opt-in feature (a
         deployment that never registers a GitHub App never calls
         ``encrypt_secret``), while API-key authentication is a default
         request path the moment any API key exists, so a staging
         environment that forgets to set this should fail loudly rather
         than silently share the JWT secret's blast radius.

    Raises:
        RuntimeError: an explicitly-set value shorter than
            ``_MIN_API_KEY_HMAC_SECRET_LEN`` characters, or a missing value
            in a non-dev environment (staging or prod).
    """
    # Literal string (not the _API_KEY_HMAC_SECRET_ENV constant below) so
    # tests/unit/test_config_key_contract.py's AST-based scan, which only
    # recognizes a string literal as the first os.getenv() argument, counts
    # this accessor as reading the key it documents.
    raw = os.getenv("API_KEY_HMAC_SECRET")
    if raw is not None and raw.strip() != "":
        value = raw.strip()
        if len(value) < _MIN_API_KEY_HMAC_SECRET_LEN:
            raise RuntimeError(
                f"{_API_KEY_HMAC_SECRET_ENV} must be at least "
                f"{_MIN_API_KEY_HMAC_SECRET_LEN} characters (got {len(value)})"
            )
        # Same reasoning as SECRET_KEY: this is signing key material read from
        # the same file, so a template value reaches it by the same route.
        if app_env() != "dev":
            _require_generated_secret(_API_KEY_HMAC_SECRET_ENV, value)
        return value

    env = app_env()
    if env != "dev":
        raise RuntimeError(
            f"{_API_KEY_HMAC_SECRET_ENV} is required in non-dev environments. "
            "Refusing to derive the API-key hashing key from SECRET_KEY (that "
            "would bind every stored API-key hash to the JWT secret's blast "
            f"radius). Set a dedicated, rotatable {_API_KEY_HMAC_SECRET_ENV} "
            f"(>={_MIN_API_KEY_HMAC_SECRET_LEN} chars)."
        )

    # Local import: keeps hashlib off the module's always-imported surface and
    # matches the existing local-import-for-logging convention in this file.
    import hashlib

    # Local import: structlog stays off config's always-imported surface.
    import structlog

    structlog.get_logger("config").warning(
        "config.api_key_hmac_secret_derived_from_secret_key",
        detail=(
            f"{_API_KEY_HMAC_SECRET_ENV} is unset; deriving the API-key "
            "hashing key from SECRET_KEY. Set a dedicated, rotatable "
            f"{_API_KEY_HMAC_SECRET_ENV} before deploying past dev (staging "
            "or prod) -- otherwise rotating SECRET_KEY silently changes "
            "every stored API-key hash's verification key too."
        ),
    )
    # Domain-separated so this derived value differs from any other secret
    # derived from the same SECRET_KEY elsewhere in the codebase (e.g.
    # core.crypto's Fernet key derivation).
    return hashlib.sha256(f"api-key-hmac-v1:{secret_key()}".encode()).hexdigest()


def api_key_verification_min_duration_seconds() -> float:
    """Wall-clock floor every API-key verification branch pads up to (A5).

    security-reviewer finding on A5 (concurrency-scaling-plan-2026-08-22.md
    §3.3): switching the default hash format from bcrypt to HMAC-SHA256
    made the fast branches (HMAC verify, and the A1/A5 timing-flattening
    dummy) MUCH faster than the branch that still checks a legacy
    bcrypt-format row's wrong secret (~213ms, unchanged). During the
    migration window that gap IS a timing oracle again: an attacker who
    learns a ``key_prefix`` through any side channel (a partially-redacted
    log, a support ticket, a screenshot) can now tell "this prefix still
    exists and is still on the legacy format" from response time alone,
    without ever presenting a valid secret. The 192-bit secret itself does
    not leak, but this reopens exactly the kind of timing asymmetry unit A1
    closed, and this migration is not allowed to reopen any part of it.

    The fix: ``services.api_key_service.authenticate_api_key`` measures the
    wall-clock time its verification call (real HMAC, real bcrypt, or the
    dummy, whichever ran) actually took, and sleeps off the remainder up to
    this floor before returning. A branch that was already at or above the
    floor (bcrypt) is unaffected; branches that finished early (HMAC, the
    dummy) get padded to match, so all four observable cases (unknown
    prefix, known prefix + wrong secret in EITHER format, and by
    construction the success path is at least as slow too) converge to
    approximately the same wall-clock time again.

    Default 0.220s (220ms): 213ms (the plan's §1.5 bcrypt measurement) plus
    a small margin so bcrypt's own branch, which needs no padding, is never
    the outlier on a slower core.

    THIS IS TEMPORARY. It exists only because bcrypt-format rows can still
    be matched during the A5 migration window. Once
    ``services.api_key_service.count_legacy_hash_api_keys`` reports zero
    active legacy-format keys in a real deployment (and the follow-up
    "contract" step that stops reading bcrypt hashes at all has shipped),
    this padding no longer has anything to hide and should be removed --
    track that removal in the same place the contract step itself is
    tracked (concurrency-scaling-tracker.md).

    Setting this to ``0`` disables the padding outright (useful for a
    fast local test run once the operator has independently confirmed
    the deployment has no legacy-format keys left). Read at call time
    per CLAUDE.md core rule #11.
    """
    return _float_env(
        "API_KEY_VERIFICATION_MIN_DURATION_SECONDS",
        default=0.220,
        minimum=0.0,
        maximum=5.0,
    )


def access_token_expire_minutes() -> int:
    return int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))


def refresh_token_expire_days() -> int:
    return int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))


def log_level() -> str:
    return os.getenv("LOG_LEVEL", "INFO").upper()


def cors_allowed_origins() -> list[str]:
    """
    Comma-separated origin list. Production must set this explicitly;
    dev defaults to the Vite dev server.
    """
    raw = os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:5173")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def app_env() -> str:
    """`dev`, `staging`, `prod` — informational, drives a few CORS/log defaults."""
    return os.getenv("APP_ENV", "dev").lower()


def intake_requests_enabled() -> bool:
    """Whether the ask-before-using surface exists at all (N3).

    Off by default, and off means the routes are not there rather than there
    and empty. Whether an organization reviews a package before it is pulled
    in or after a scan finds it is a decision about how they work, not one the
    portal should make for them, and a menu entry that 403s teaches people the
    feature is broken rather than that it is not for them.

    Read at call time (rule #11) so a deployment can turn it on without a code
    change, and so a test can flip it around a single request.
    """
    raw = os.getenv("INTAKE_REQUESTS_ENABLED", "false").strip().lower()
    return raw in ("1", "true", "yes", "on")


def demo_read_only() -> bool:
    """v2.1 Track B (B5) — live-demo read-only guard.

    When ``DEMO_READ_ONLY`` is truthy, the ``DemoReadOnlyMiddleware`` (core.middleware)
    rejects every state-changing HTTP request (POST/PUT/PATCH/DELETE) that is not on
    the auth allow-list, returning an RFC 7807 403. GET/HEAD/OPTIONS always pass.

    Resolved at call time per CLAUDE.md core rule #11 so a deploy can flip the flag
    via env without a code change. Accepts the same truthy spellings as the other
    boolean accessors (``1``/``true``/``yes``/``on``, case-insensitive)."""
    raw = os.getenv("DEMO_READ_ONLY", "false").lower()
    return raw in ("1", "true", "yes", "on")


def demo_allow_sandbox_scans() -> bool:
    """feat/demo-sandbox-scan — opt-in carve-out to the read-only demo lock.

    PUBLIC-EXPOSED SECURITY BOUNDARY. Default ``false``: when unset the
    ``DemoReadOnlyMiddleware`` (core.middleware) keeps the read-only demo locked
    exactly as before — only the auth allow-list (login / refresh / logout)
    passes and every scan / SBOM write is 403'd.

    When BOTH ``DEMO_READ_ONLY`` **and** this flag are truthy, the middleware
    additionally permits exactly two write path families against the seeded
    "Demo Sandbox" project so a visitor can drive a bounded (≤10 MiB) live scan
    / SBOM upload::

        POST /v1/projects/{id}/scans
        POST /v1/projects/{id}/sbom-ingest

    Nothing else is widened — every other mutation stays blocked.

    Fails CLOSED like :func:`scanoss_enabled`: only the exact truthy tokens
    ``true`` / ``1`` / ``yes`` (case-insensitive) enable it; any other value
    (typos, ``on``, ``enabled``, blank) reads as OFF so a mis-set variable keeps
    the demo fully locked rather than silently opening a public write surface.
    Read at call time (CLAUDE.md core rule #11) so a deploy flips it via env
    without a rebuild. security review target.
    """
    return os.getenv("DEMO_ALLOW_SANDBOX_SCANS", "false").strip().lower() in {
        "true",
        "1",
        "yes",
    }


# ---------------------------------------------------------------------------
# Phase 2 PR #8 — scan pipeline configuration accessors.
#
# Every accessor below resolves the environment at call time so the worker
# picks up changes without a rebuild (CLAUDE.md core rule #11). Defaults match
# `.env.example` — the docker-compose dev stack runs out of the box.
# ---------------------------------------------------------------------------


# W6-#43a (ADR-0001) — DT integration removed. The eight ``dt_*`` accessors
# that used to live here (dt_url / dt_api_key / dt_request_timeout_seconds /
# dt_breaker_{failure_threshold,cooldown_seconds} / dt_health_check_endpoint
# / dt_auto_restart_enabled) are deleted. CVE matching is now Trivy-only via
# ``run_trivy_sbom``; see the W6-#42 vulnerability rematch beat
# for the replacement data path.


def scan_backend_mode() -> str:
    """`real` (subprocess cdxgen/scancode/trivy) or `mock` (fixture JSON)."""
    return os.getenv("TRUSTEDOSS_SCAN_BACKEND", "real").lower()


def scan_load_test_delay_seconds() -> float:
    """M1 (concurrency-scaling plan): fixed delay a scan task should sleep
    before completing, for queue-depth load testing.

    The existing ``mock`` backend (``scan_backend_mode() == "mock"``) writes
    fixture output almost instantly, so a slot is freed before a second
    trigger can even land, which is fine for functional tests but useless for
    measuring queue wait, because there is never a queue. This accessor gives
    the scan pipeline a number of seconds to hold a worker slot busy (instead
    of running cdxgen/Trivy) so trigger-time vs. ``started_at`` and
    ``started_at`` vs. ``completed_at`` gaps are actually measurable under N
    concurrent triggers.

    This function only returns the *value*; it does not itself pause anything.
    The scan pipeline (``tasks/scan_source.py``, ``tasks/scan_container.py``)
    is responsible for checking this at task start and, when positive,
    sleeping for that many seconds and marking the scan succeeded instead of
    invoking the real toolchain, mirroring the existing ``mock`` branch shape
    without touching it. That wiring is scan-pipeline-specialist's file
    surface, not this module's; this accessor exists so the toggle and its
    safety gate live in one reviewable place.

    Returns ``0.0`` (disabled, indistinguishable from "no delay requested")
    unless ALL of the following hold, so a load-test knob left set in a real
    deployment cannot silently fake every scan result:

    - ``SCAN_LOAD_TEST_DELAY_ENABLED`` is truthy (default off; CLAUDE.md
      principle: new toggles start disabled).
    - ``app_env()`` is ``"dev"``. staging/prod are refused unconditionally,
      even if an operator sets the enable flag, because there is no legitimate
      production reason to fabricate scan results.
    - ``SCAN_LOAD_TEST_DELAY_SECONDS`` parses to a finite value in
      ``(0, 3600]`` (clamped otherwise, same convention as ``_float_env``).

    Resolved at call time (CLAUDE.md core rule #11) so a load-test run does
    not need a rebuild to dial the delay in.
    """
    raw_enabled = os.getenv("SCAN_LOAD_TEST_DELAY_ENABLED", "false").strip().lower()
    if raw_enabled not in ("1", "true", "yes", "on"):
        return 0.0
    if app_env() != "dev":
        # Local import keeps config import-time free of the logging stack.
        import structlog

        structlog.get_logger("config").warning(
            "config.scan_load_test_delay_refused_outside_dev",
            app_env=app_env(),
        )
        return 0.0
    return _float_env(
        "SCAN_LOAD_TEST_DELAY_SECONDS",
        default=5.0,
        minimum=0.1,
        maximum=3600.0,
    )


def cdxgen_spec_version() -> str:
    """CycloneDX spec version cdxgen emits (``--spec-version``).

    Default ``1.5`` (the historical output). Set ``CDXGEN_SPEC_VERSION=1.6`` to
    emit 1.6 (matches the BomLens sidecar default). Resolved at call time
    (CLAUDE.md core rule #11).
    """
    return os.getenv("CDXGEN_SPEC_VERSION", "1.5")


def cdxgen_fetch_license() -> bool:
    """Whether cdxgen resolves each component's license (``FETCH_LICENSE`` env).

    Off by default — license lookups add network round-trips. Set
    ``CDXGEN_FETCH_LICENSE=true`` to enable. Resolved at call time (rule #11).
    """
    return os.getenv("CDXGEN_FETCH_LICENSE", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def cdxgen_scanner_version() -> str:
    """The cdxgen version baked into this worker image (``CDXGEN_VERSION``).

    S8 (concurrency-scaling-plan-2026-08-22.md §3.2): the scan pipeline
    fingerprints its dependency set to decide whether a fresh commit can
    reuse a prior scan's SBOM instead of re-running cdxgen. Two trees with
    byte-identical manifests can still produce different SBOMs after a
    cdxgen upgrade, so the fingerprint must fold in the scanner version (an
    upgraded worker's first scan on an otherwise-unchanged tree must never
    read as "unchanged" against a fingerprint an older worker wrote).

    ``Dockerfile.worker`` sets ``ENV CDXGEN_VERSION=<pinned version>`` at
    image-build time (see the ``cdxgen`` install stage there); this accessor
    reads that at call time (rule #11) rather than caching it, so a value
    baked into one image build is never carried over by a stale in-process
    cache after a hot-swap. Returns ``"unknown"`` when unset, the same
    non-placeholder convention :func:`slsa_builder_version` uses for
    ``TRUSTEDOSS_VERSION``, which still participates in the fingerprint
    hash (an "unknown"-tagged scan's fingerprint is simply never treated as
    matching a version-tagged one unless both literally say "unknown").
    """
    raw = os.getenv("CDXGEN_VERSION")
    if raw is None or raw.strip() == "":
        return "unknown"
    return raw.strip()


def license_fetch_enabled() -> bool:
    """Whether the post-cdxgen license fetcher enriches unlicensed components.

    W8-#48. When cdxgen emits a component with NO SPDX license (the common
    case for a bare ``requirements.txt`` / ``go.mod`` with no installed
    packages), the pipeline falls back to
    :func:`integrations.license_fetcher.fetch_license`, which asks the
    component's PUBLIC registry (PyPI / Maven Central / crates.io /
    pkg.go.dev) for the declared license by purl and caches the answer. This
    is what pulls the self-scan's "unknown" ratio down from ~90%.

    Default ``true`` — the request carries only a package name+version (the
    same public registry the package manager already contacts), so it is far
    lower-sensitivity than the SCANOSS fingerprint egress (default off) and is
    kept on for the enrichment value. But it IS scan-time egress, so an
    air-gapped deployment sets ``LICENSE_FETCH_ENABLED=false`` to skip it
    cleanly (otherwise every unlicensed component pays a network timeout and
    poisons the fetch cache with negatives). Only the exact falsy tokens
    ``false`` / ``0`` / ``no`` disable; read at call time (rule #11).
    """
    return os.getenv("LICENSE_FETCH_ENABLED", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }


def license_fetch_scan_budget_seconds() -> float:
    """Seconds of registry lookups one scan may spend on licence enrichment.

    Read at call time (rule #11). Each lookup that misses the cache costs a
    network round trip (~0.34 s measured against the public gem and pypi
    registries), and there was no bound on how many a scan made: a document
    with ~10,000 unlicensed gem/pypi components used its whole 3,600 s scan
    limit here. Once the budget is spent the remaining components are left
    licence-unknown and the scan records how many, instead of failing.

    The default of 300 s is 8% of the default scan soft limit and pays for
    roughly 880 uncached lookups, which covers an ordinary first scan of a
    real project. The lookups a scan skips are not cached, so the next scan
    of the same components picks up where this one stopped. A non-numeric or
    non-positive value falls back to the default.
    """
    raw = os.getenv("LICENSE_FETCH_SCAN_BUDGET_SECONDS")
    if raw is None or not raw.strip():
        return 300.0
    try:
        value = float(raw)
    except ValueError:
        return 300.0
    return value if value > 0 else 300.0


def license_fetch_consecutive_failure_limit() -> int:
    """Consecutive unanswered lookups after which a scan stops looking up.

    Read at call time (rule #11). Counts only lookups whose request never got
    an answer (connection error, timeout, 429/5xx after every retry). A
    registry replying "not found" is answering and resets the count. The
    default of 30 rides out a short registry blip while ending a scan's
    dependence on a registry that is down after about 30 lookups. A
    non-integer or non-positive value falls back to the default.
    """
    raw = os.getenv("LICENSE_FETCH_CONSECUTIVE_FAILURE_LIMIT")
    if raw is None or not raw.strip():
        return 30
    try:
        value = int(raw)
    except ValueError:
        return 30
    return value if value > 0 else 30


def license_fetch_maven_parent_max_depth() -> int:
    """How many ``<parent>`` links a Maven licence lookup follows.

    Read at call time (rule #11). A POM that declares no ``<licenses>`` takes
    them from its parent, and the parent's from its own, so a component can
    need several POM reads for one answer. Real chains are short (a component,
    its project parent, sometimes a vendor parent above that), so the default
    of 3 reaches the ancestor that declares the licence for the common cases.
    Reaching the limit leaves the component licence-unknown; it is not an
    error. ``0`` turns inheritance off and reads only the component's own POM.
    A non-integer or negative value falls back to the default.
    """
    raw = os.getenv("LICENSE_FETCH_MAVEN_PARENT_MAX_DEPTH")
    if raw is None or not raw.strip():
        return 3
    try:
        value = int(raw)
    except ValueError:
        return 3
    return value if value >= 0 else 3


def external_package_lookup_enabled() -> bool:
    """Whether the deps.dev package/advisory lookup makes outbound calls.

    Same shape as :func:`license_fetch_enabled`: this is a real-time
    egress path (``integrations.depsdev``), triggered by a user typing a
    package name or a CVE-shaped search term, to a fixed public host
    (``api.deps.dev``). Default ``true`` since only a package name /
    ecosystem or an advisory id leaves the network, no scanned-artifact
    content. An air-gapped deployment sets this ``false`` to hide the
    lookup entry points and answer 404 rather than a per-call timeout.
    Gates both ``GET /v1/external-packages`` and
    ``GET /v1/external-advisories/{id}`` -- one switch, since both are the
    same "deps.dev outbound" risk axis. Only the exact falsy tokens
    ``false`` / ``0`` / ``no`` disable; read at call time (rule #11).
    """
    return os.getenv("EXTERNAL_PACKAGE_LOOKUP_ENABLED", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }


# ---------------------------------------------------------------------------
# Runtime-scope SBOM post-filter (Phase K — default ON).
#
# Drops test/provided/dev dependencies from the cdxgen SBOM before persist,
# signing and Trivy matching, so CVE counts and license obligations describe
# the deployable artifact (BomLens build-prep parity). Unlike SCANOSS this is
# a pure local transformation with no egress, so it defaults ON; the guards
# inside integrations/sbom_scope_filter.py make it a structural no-op wherever
# the data to filter safely is absent. Parsing is inverted vs scanoss_enabled:
# only the exact falsy tokens disable, so a typo fails OPEN to the
# correct-by-default behaviour rather than silently reverting to over-counting.
# ---------------------------------------------------------------------------


_SCOPE_FILTER_FALSY = {"false", "0", "no"}


def scan_scope_filter_enabled() -> bool:
    """Master switch for the runtime-scope post-filter stage.

    Default ``true``. Only ``false`` / ``0`` / ``no`` (case-insensitive)
    disable it. Read at call time (rule #11).
    """
    return os.getenv("SCAN_SCOPE_FILTER_ENABLED", "true").strip().lower() not in _SCOPE_FILTER_FALSY


def scan_scope_filter_maven_enabled() -> bool:
    """Maven scope-tag filter (drop ``optional``/``excluded`` maven nodes).

    Default ``true``; disable when a project relies on Maven
    ``<optional>true</optional>`` runtime deps (cdxgen tags those ``optional``
    like test scope — documented caveat). Read at call time (rule #11).
    """
    return (
        os.getenv("SCAN_SCOPE_FILTER_MAVEN_ENABLED", "true").strip().lower()
        not in _SCOPE_FILTER_FALSY
    )


def scan_scope_filter_node_enabled() -> bool:
    """npm dev-dependency filter (drop lockfile-classified ``dev`` nodes).

    Default ``true``. Read at call time (rule #11).
    """
    return (
        os.getenv("SCAN_SCOPE_FILTER_NODE_ENABLED", "true").strip().lower()
        not in _SCOPE_FILTER_FALSY
    )


def scan_scope_filter_non_deployable_enabled() -> bool:
    """Path filter (drop components found only in test/example/benchmark trees).

    Default ``true``. Disable when a repository keeps shipping code under a
    directory the filter treats as non-deployable. Read at call time
    (rule #11).
    """
    return (
        os.getenv("SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED", "true").strip().lower()
        not in _SCOPE_FILTER_FALSY
    )


def scan_executor_mode() -> str:
    """How the SBOM-generation stage (build-prep + cdxgen) is executed.

    - ``inprocess`` (default): run prep + cdxgen as worker-local subprocesses,
      exactly as the worker has always done. Fully backward compatible.
    - ``local_docker``: spin a per-environment cdxgen sidecar container via the
      host Docker socket (on-prem single-tenant — trust boundary internal).
    - ``k8s_job``: run the sidecar as a sandboxed Kubernetes Job (multi-tenant
      SaaS — model 2).

    Resolved at call time (CLAUDE.md core rule #11) so an operator can switch
    the executor without a rebuild. Unknown values fall back to ``inprocess``
    at the factory.
    """
    return os.getenv("SCAN_EXECUTOR", "inprocess").lower()


#: Values ``SCAN_ENGINE`` accepts. ``inprocess`` is the pipeline BomLens Portal runs
#: itself; ``bomlens`` is the BomLens image used as the scan engine (preview).
SCAN_ENGINE_VALUES: tuple[str, ...] = ("inprocess", "bomlens")


def scan_engine() -> str:
    """Which engine produces a source scan's SBOM and vulnerability report.

    - ``inprocess`` (default): the worker's own pipeline (build-prep, cdxgen,
      scancode, Trivy), as before.
    - ``bomlens`` (preview): the BomLens image produces the SBOM and the Trivy
      report and BomLens Portal reads its result manifest
      (``integrations.bomlens``). The worker runs the image's execution plan
      through the Docker API (``integrations.bomlens.engine``), so it needs a
      Docker endpoint (the socket proxy in the compose files).

    Resolved at call time (CLAUDE.md core rule #11). An unknown value reads as
    ``inprocess``, the same safe fallback ``SCAN_EXECUTOR`` uses.
    """
    value = os.getenv("SCAN_ENGINE", "inprocess").strip().lower()
    return value if value in SCAN_ENGINE_VALUES else "inprocess"


def scan_container_engine() -> str:
    """Which engine runs a container image scan; the same values as ``SCAN_ENGINE``.

    - ``inprocess`` (default): the worker runs ``trivy image`` itself, as before.
    - ``bomlens`` (preview): the BomLens image in ``MODE=IMAGE`` reads the
      image from its registry (syft), matches it with Trivy and BomLens Portal reads
      its result manifest (``tasks.scan_container_bomlens``). It runs on the
      engine worker, like a BomLens source scan.

    Separate from ``SCAN_ENGINE`` so the two scan kinds can be switched and
    compared one at a time. Resolved at call time (CLAUDE.md core rule #11);
    an unknown value reads as ``inprocess``.
    """
    value = os.getenv("SCAN_CONTAINER_ENGINE", "inprocess").strip().lower()
    return value if value in SCAN_ENGINE_VALUES else "inprocess"


def bomlens_engine_in_use() -> bool:
    """Whether either scan kind is set to the BomLens engine (the reaper's schedule)."""
    return scan_engine() == "bomlens" or scan_container_engine() == "bomlens"


# ---------------------------------------------------------------------------
# BomLens engine images and container limits (SCAN_ENGINE=bomlens).
#
# The two images are pinned here and nowhere else: a tag for people and a
# digest for Docker. Upgrading BomLens is a pull request that changes these two
# lines (scan-engine-bomlens-replacement-plan-2026-10.md, stage 5). An operator
# override must be pinned the same way; the ``bomlens-runner`` package refuses one
# without a digest or tagged ``latest``.
# ---------------------------------------------------------------------------

#: The BomLens image: execution plan (MODE=PLAN) and stage 2 (POSTPROCESS).
BOMLENS_IMAGE_DEFAULT: str = (
    "ghcr.io/sktelecom/bomlens:1.15.7"
    "@sha256:f5fd2d0ec129b9b8d0d02b777f1efc0db035d499f6fbcf63de8b40cfb73b8290"
)

#: The published variant with scancode, used for stage 2 when the installation
#: turns on first-party licence detection (SCANCODE_ENABLED).
BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT: str = (
    "ghcr.io/sktelecom/bomlens-deep-license:1.15.7"
    "@sha256:dbd0ae41530c514d720a2aa5c5ab2716a5f0e3c5a110023ff9a72f8f870ccc15"
)

#: Registries and repositories a plan's stage 1 image may come from.
BOMLENS_STAGE1_REPOSITORIES_DEFAULT: str = "ghcr.io/cdxgen/"


def bomlens_image() -> str:
    """The BomLens image reference (``repo:tag@sha256:...``), read per call."""
    return os.getenv("SCAN_BOMLENS_IMAGE", "").strip() or BOMLENS_IMAGE_DEFAULT


def bomlens_deep_license_image() -> str:
    """The scancode variant of the BomLens image, read per call."""
    return (
        os.getenv("SCAN_BOMLENS_DEEP_LICENSE_IMAGE", "").strip()
        or BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT
    )


def _repository_prefixes(raw: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in raw.split(",") if p.strip().endswith("/"))


def bomlens_stage1_repositories(image_prefix: str | None = None) -> tuple[str, ...]:
    """Repository prefixes a plan's stage 1 image must start with.

    A prefix is matched against the image name before its tag, so
    ``ghcr.io/cdxgen/`` admits ``ghcr.io/cdxgen/cdxgen-alpine-node24:13.3.0``
    and nothing outside that namespace. A prefix that does not end in ``/`` is
    ignored: ``ghcr.io/cdxgen`` would also admit ``ghcr.io/cdxgen-evil/...``.

    ``image_prefix`` is the checked ``SCAN_BOMLENS_STAGE1_IMAGE_PREFIX``
    (``integrations.bomlens.engine_util.stage1_image_prefix``), ending in ``/``.
    The plan then names its stage 1 image under that prefix, so the prefix is
    allowed without being listed here. With the list left empty it replaces
    the default instead of joining it: a plan that names ``ghcr.io/cdxgen/``
    while a mirror is configured is refused.
    """
    raw = os.getenv("SCAN_BOMLENS_STAGE1_REPOSITORIES", "").strip()
    if not image_prefix:
        return _repository_prefixes(raw or BOMLENS_STAGE1_REPOSITORIES_DEFAULT)
    listed = _repository_prefixes(raw)
    return listed if image_prefix in listed else (*listed, image_prefix)


def bomlens_stage1_image_prefix() -> str:
    """Where the stage 1 cdxgen images are pulled from (raw, read per call).

    Passed to ``MODE=PLAN`` as BomLens's ``CDXGEN_IMAGE_PREFIX``: everything
    before the image name, for example ``registry.example/mirror/cdxgen/`` in
    place of ``ghcr.io/cdxgen/``. Empty (the default) leaves BomLens's own
    default. The runner checks the value before any container starts.
    """
    return os.getenv("SCAN_BOMLENS_STAGE1_IMAGE_PREFIX", "").strip()


def bomlens_network() -> str:
    """Docker network for an engine stage that needs the package registries.

    Empty (the default) means none is configured, and a stage that needs the
    network is refused rather than put on a network BomLens Portal did not choose.
    The compose files set it; see the BomLens engine section of the
    administrator guide.
    """
    return os.getenv("SCAN_BOMLENS_NETWORK", "").strip()


def bomlens_stage1_timeout_seconds() -> int:
    """How long stage 1 (dependency resolution) may run before it is killed."""
    return _int_env("SCAN_BOMLENS_STAGE1_TIMEOUT_SECONDS", 1800, minimum=60, maximum=6 * 3600)


def bomlens_stage2_timeout_seconds() -> int:
    """How long stage 2 (BomLens post-processing) may run before it is killed."""
    return _int_env("SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS", 1800, minimum=60, maximum=6 * 3600)


def bomlens_image_scan_timeout_seconds() -> int:
    """How long a BomLens container image scan (``MODE=IMAGE``) may run."""
    return _int_env("SCAN_BOMLENS_IMAGE_TIMEOUT_SECONDS", 1800, minimum=60, maximum=6 * 3600)


def bomlens_stage1_read_only_root() -> bool:
    """Whether stage 1 runs with a read-only root filesystem (default ``true``).

    Stage 1 writes only to the source tree, its output folder and a scratch
    ``/tmp`` from the workspace. A build-prep step that installs packages into
    the language image itself (Python's ``pip install`` into the system
    site-packages) cannot run then and the SBOM loses those transitive
    dependencies; an operator who needs them sets this to ``false``. Only the
    exact falsy tokens ``false`` / ``0`` / ``no`` turn it off.
    """
    raw = os.getenv("SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT", "true").strip().lower()
    return raw not in {"false", "0", "no"}


def celery_worker_remote_control() -> bool:
    """Whether this Celery worker answers broadcast control commands (default on).

    ``docker-compose.yml`` turns it off on worker-engine, the worker that can
    reach the Docker API, so a broadcast on the broker cannot drive it
    (security review on #522, N-L1). A revoke then does not reach an engine
    scan; the engine pipeline checks the scan's status between stages and the
    engine-container reaper removes its containers instead. Only the exact
    falsy tokens ``false`` / ``0`` / ``no`` turn it off.
    """
    raw = os.getenv("CELERY_WORKER_REMOTE_CONTROL", "true").strip().lower()
    return raw not in {"false", "0", "no"}


def renamed_env(name: str, old_name: str) -> str | None:
    """Read ``name``, or ``old_name`` when ``name`` is unset or empty.

    For a variable renamed in 0.27.0 (the product rename): a deployment's
    ``.env`` or Helm values still carrying the old name keep working for one
    release, and every read through the old name logs a WARNING naming both,
    so the operator learns to rename it before the fallback is removed. The
    new name wins whenever it holds a value. Read per call (rule #11).
    """
    value = os.getenv(name)
    if value is not None and value.strip():
        return value
    old = os.getenv(old_name)
    if old is None or not old.strip():
        return value
    # Local import keeps config import-time free of the logging stack.
    import structlog

    structlog.get_logger("config").warning(
        "config.env_var_deprecated", env_var=old_name, replacement=name
    )
    return old


def portal_instance_id() -> str:
    """Which installation this is, on a Docker host several may share.

    Engine containers carry it as the ``bomlens_portal.instance`` label, and
    the engine-container reaper only ever looks at containers with its own
    value, so one installation never removes another's running scan. Empty
    reads as ``default``; set ``BOMLENS_PORTAL_INSTANCE_ID`` to something
    unique per installation when two share a Docker daemon. The name before
    0.27.0, ``TRUSCA_INSTANCE_ID``, is still read when the new one is unset.
    """
    raw = renamed_env("BOMLENS_PORTAL_INSTANCE_ID", "TRUSCA_INSTANCE_ID")
    return (raw or "").strip() or "default"


# ---------------------------------------------------------------------------
# Where the BomLens engine's containers run (SCAN_ENGINE_BACKEND).
#
# ``docker`` (the default) runs them through the Docker API behind the
# docker-socket-proxy (compose). ``kubernetes`` runs each one as a Job in the
# engine worker's namespace (Helm). The Kubernetes settings below name the
# claims and the objects the chart creates; they are read per call.
# ---------------------------------------------------------------------------


def scan_engine_backend() -> str:
    """``docker`` or ``kubernetes``; anything else reads as ``docker``."""
    value = os.getenv("SCAN_ENGINE_BACKEND", "").strip().lower()
    return value if value in ("docker", "kubernetes") else "docker"


def engine_k8s_namespace() -> str:
    """Namespace of the engine Jobs; empty reads the pod's own (service account file)."""
    return os.getenv("SCAN_ENGINE_K8S_NAMESPACE", "").strip()


def engine_k8s_workspace_claim() -> str:
    """The PersistentVolumeClaim holding the scan workspaces, mounted by the worker."""
    return os.getenv("SCAN_ENGINE_K8S_WORKSPACE_CLAIM", "").strip()


def engine_k8s_trivy_claim() -> str:
    """The PersistentVolumeClaim holding the worker's Trivy database (its cache root)."""
    return os.getenv("SCAN_ENGINE_K8S_TRIVY_CLAIM", "").strip()


def engine_k8s_service_account() -> str:
    """Service account of the engine Pods. Empty is the namespace default.

    It needs no permission: the package gives the Pods no token, and the chart
    creates one without a Role.
    """
    return os.getenv("SCAN_ENGINE_K8S_SERVICE_ACCOUNT", "").strip()


def engine_k8s_image_pull_secrets() -> tuple[str, ...]:
    """Names of the Secrets the engine Pods pull images with (comma separated)."""
    raw = os.getenv("SCAN_ENGINE_K8S_IMAGE_PULL_SECRETS", "")
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def engine_k8s_node_selector() -> dict[str, str]:
    """``key=value`` pairs (comma separated) the engine Pods must match on a node."""
    found: dict[str, str] = {}
    for part in os.getenv("SCAN_ENGINE_K8S_NODE_SELECTOR", "").split(","):
        key, sep, value = part.partition("=")
        if sep and key.strip():
            found[key.strip()] = value.strip()
    return found


def engine_k8s_priority_class() -> str:
    return os.getenv("SCAN_ENGINE_K8S_PRIORITY_CLASS", "").strip()


def engine_k8s_fs_group() -> int | None:
    """``fsGroup`` of the engine Pods, so they can write the worker's volume.

    Unset: the worker's group.
    """
    raw = os.getenv("SCAN_ENGINE_K8S_FS_GROUP", "").strip()
    return int(raw) if raw.isdigit() else None


def engine_k8s_secret_name() -> str:
    """The Secret whose keys hold the engine's credentials (a proxy address with a login).

    A key is named after the variable it fills (``HTTPS_PROXY``). Empty means
    there is none, and a proxy address with a login is then refused rather than
    handed to a Pod as a reference to a Secret that does not exist.
    """
    return os.getenv("SCAN_ENGINE_K8S_SECRET_NAME", "").strip()


def bomlens_trivy_cache_volume() -> str:
    """Named volume holding the worker's Trivy database (``named`` strategy).

    Stage 2 runs without network, so it reads the database the worker already
    keeps fresh, mounted read-only. Under the ``bind`` strategy the worker's
    ``TRIVY_CACHE_DIR`` path is mounted instead.
    """
    return os.getenv("SCAN_TRIVY_CACHE_VOLUME", "").strip()


# ---------------------------------------------------------------------------
# scancode first-party license detection (PR-A2 — replaces ORT).
#
# scancode runs over the cloned first-party source tree only (third-party
# dependency licenses stay declared, sourced from cdxgen). Every accessor
# resolves the env at call time (CLAUDE.md core rule #11) so an operator can
# retune the worker without a rebuild. The three guards below bound the stage
# so a hostile / pathological repo cannot starve the scan budget or the DB.
# ---------------------------------------------------------------------------


def scancode_enabled() -> bool:
    """Master switch for the scancode first-party license-detection stage.

    Default ``false``. Only the exact truthy tokens ``true`` / ``1`` / ``yes``
    (case-insensitive) enable it; anything else, typos included, reads as OFF.
    This is the same fail-closed shape as :func:`scanoss_enabled`, and it is a
    reversal: the stage used to default ON and fail OPEN.

    What changed the default is what the stage costs against what most scans
    ask of it. scancode reads first-party source to *detect* licences in code
    the organisation wrote. Dependency licences come *declared* from cdxgen and
    do not go through here, and neither path feeds vulnerability matching. So a
    deployment scanning for CVEs pays for the stage on every scan and reads
    none of its output.

    The cost is per-scan wall clock: scancode reads every eligible file in the
    tree, which is why the stage carries its own timeout (default 600s), its
    own file ceiling, and its own detection cap. The public demo has always run
    with it off for exactly that reason.

    Turning it OFF is a supported, non-fatal skip that predates this change:
    :func:`integrations.scancode.run_scancode` short-circuits with
    ``ScancodeDisabled`` and the pipeline continues on declared licences, which
    is how the public demo has always been configured.

    UPGRADE NOTE: ``docker-compose.yml`` passes ``SCANCODE_ENABLED=true``
    unless ``.env`` sets it, so compose deployments keep running the stage.
    A deployment without compose, including a Helm install (the chart does not
    set the key; use ``env.extraEnv``), that relies on detected first-party
    licences must set ``SCANCODE_ENABLED=true`` explicitly. Detected licences
    are how vendored or pasted third-party code is found, and dependency
    metadata never shows it, so licence-compliance deployments should turn
    this on.

    Read at call time (CLAUDE.md core rule #11).
    """
    return os.getenv("SCANCODE_ENABLED", "false").strip().lower() in {
        "true",
        "1",
        "yes",
    }


def scancode_timeout_seconds() -> int:
    """Hard wall-clock limit (seconds) for one scancode invocation.

    scancode does a per-file license/copyright detection pass; on a large
    first-party tree it can take several minutes. Default 600s (10 min) sits
    comfortably inside the scan soft limit (SCAN_SOFT_TIME_LIMIT_SECONDS,
    default 3600s) alongside cdxgen + DT polling. Read at call time (rule #11).
    """
    return int(os.getenv("SCANCODE_TIMEOUT_SECONDS", "600"))


def scancode_max_files() -> int:
    """Maximum first-party files scancode is allowed to scan in one run.

    A pre-scan walk counts eligible files (after the exclude filter); when the
    count exceeds this ceiling we skip the detection stage with a clear WARNING
    rather than letting scancode spin for the whole budget on a giant monorepo.
    Default 20000 — enough for typical first-party trees, a guard for outliers.
    Read at call time (rule #11).
    """
    return int(os.getenv("SCANCODE_MAX_FILES", "20000"))


def scancode_max_detections() -> int:
    """Maximum number of detected license findings persisted from one scan.

    Bounds the row count written to ``license_findings`` (kind='detected') so a
    pathological tree (every file a distinct LicenseRef) cannot balloon the
    table. Excess detections beyond this cap are dropped with a WARNING; the
    scan still succeeds. Default 5000. Read at call time (rule #11).
    """
    return int(os.getenv("SCANCODE_MAX_DETECTIONS", "5000"))


def scancode_max_result_bytes() -> int:
    """Maximum size (bytes) of the scancode JSON result we will deserialize.

    scancode's result file is keyed off the (attacker-controlled) first-party
    tree: a pathological clone with millions of tiny files, or files seeded with
    huge embedded license texts, can produce a multi-GiB JSON. ``json.load``
    fully materialises the document in memory, so an unbounded result is an OOM
    vector for the worker. Before deserializing we ``stat()`` the file and skip
    parsing (returning zero detections, a degraded-but-non-fatal outcome) when
    it exceeds this ceiling. Default 256 MiB. Read at call time (rule #11).
    """
    return int(os.getenv("SCANCODE_MAX_RESULT_BYTES", str(256 * 1024 * 1024)))


# ---------------------------------------------------------------------------
# SCANOSS vendored-OSS identification (Phase J / P3-11 — opt-in, default OFF).
#
# SCANOSS fingerprints first-party files and sends those fingerprints (a
# Winnowing hash, NOT the source itself) to an external matching API
# (``api.osskb.org`` by default) to identify open-source code that was copied
# into the tree without a package manifest ("vendored" OSS). Because BomLens Portal is
# an on-prem PERSISTENT portal — unlike BomLens, which is a local CLI where the
# operator already owns the network boundary — this MUST be explicit opt-in.
# When ``SCANOSS_ENABLED`` is false (the default) the pipeline stage is a
# complete no-op: no scanner runs, no fingerprints are computed, and NOTHING
# leaves the worker. Every accessor resolves env at call time (CLAUDE.md core
# rule #11) so an operator can flip the toggle without a rebuild.
# ---------------------------------------------------------------------------


def scanoss_enabled() -> bool:
    """Whether the SCANOSS vendored-OSS stage runs at all.

    Default ``false`` — this feature sends file fingerprints to an EXTERNAL API,
    so it is disabled unless an operator explicitly turns it on. Only the exact
    truthy tokens ``true`` / ``1`` / ``yes`` (case-insensitive) enable it; any
    other value (including typos, ``on``, ``enabled``) reads as OFF, so a
    mis-set variable fails closed to "no egress" rather than open. Read at call
    time (rule #11).
    """
    return os.getenv("SCANOSS_ENABLED", "false").strip().lower() in {
        "true",
        "1",
        "yes",
    }


def scanoss_api_url() -> str:
    """SCANOSS matching API endpoint (``--apiurl``).

    Default ``https://api.osskb.org`` (the free Open Source Knowledge Base
    endpoint). An operator can point this at a self-hosted SCANOSS server to
    keep fingerprints on-premises. Read at call time (rule #11).
    """
    return os.getenv("SCANOSS_API_URL", "https://api.osskb.org")


def scanoss_api_key() -> str:
    """SCANOSS API key (``--key``), empty when unset.

    The public osskb.org endpoint needs no key; a commercial / self-hosted
    SCANOSS deployment may require one. Empty string means "send no ``--key``
    flag". Read at call time (rule #11). NEVER log this value.
    """
    return os.getenv("SCANOSS_API_KEY", "")


def scanoss_timeout_seconds() -> int:
    """Hard wall-clock limit (seconds) for one ``scanoss-py scan`` invocation.

    SCANOSS walks the first-party tree, fingerprints files, and round-trips
    them to the matching API; on a large tree this can take a few minutes.
    Default 300s (5 min). A non-integer / non-positive value falls back to the
    default so a mis-set variable cannot make the stage hang forever or abort
    on a parse error. Read at call time (rule #11).
    """
    raw = os.getenv("SCANOSS_TIMEOUT_SECONDS")
    if raw is None or raw.strip() == "":
        return 300
    try:
        value = int(raw)
    except ValueError:
        return 300
    return value if value > 0 else 300


# ---------------------------------------------------------------------------
# v2.3 r1 — govulncheck reachability analysis (Go call-graph, best-effort).
#
# A follow-up Celery task (``tasks.scan_reachability``) runs Go ``govulncheck``
# over a scanned project's preserved source and marks which vulnerability
# findings sit on a real call path. Every guard resolves env at call time
# (CLAUDE.md core rule #11) so an operator retunes the worker without a rebuild.
# Reachability is enrichment, never a primary stage — the defaults bound the run
# so a hostile / pathological module cannot starve the budget or OOM the worker.
# ---------------------------------------------------------------------------


def reachability_enabled() -> bool:
    """Whether the reachability follow-up task is dispatched after a source scan.

    Default ``True`` — reachability is a best-effort enrichment that no-ops
    gracefully when govulncheck is absent / the project isn't Go, so it is safe
    to leave on. An operator can disable the dispatch entirely with
    ``REACHABILITY_ENABLED=false`` (e.g. to shed worker load). Read at call time
    (rule #11). Accepts the usual truthy spellings.
    """
    return os.getenv("REACHABILITY_ENABLED", "true").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def govulncheck_timeout_seconds() -> int:
    """Hard wall-clock limit (seconds) for one ``govulncheck`` invocation.

    govulncheck does a whole-module build + call-graph analysis; on a large Go
    module it can take a few minutes. Default 600s (10 min) sits comfortably
    inside the scan soft limit. On timeout the adapter returns an empty result
    and the findings stay NULL ("not analysed"). Read at call time (rule #11).
    """
    return int(os.getenv("GOVULNCHECK_TIMEOUT_SECONDS", "600"))


def govulncheck_max_output_bytes() -> int:
    """Maximum size (bytes) of govulncheck stdout we will parse.

    The ``-json`` stream is keyed off the (attacker-controlled) module graph; a
    pathological module could in principle emit an unbounded report. The
    streaming parser materialises the text before decoding, so we cap stdout
    before parsing (parsing only the prefix that fits — the parser tolerates a
    truncated final object). Default 64 MiB. Read at call time (rule #11).
    """
    return int(os.getenv("GOVULNCHECK_MAX_OUTPUT_BYTES", str(64 * 1024 * 1024)))


def reachability_soft_time_limit_seconds() -> int:
    """Celery ``soft_time_limit`` for ``scan_reachability_task`` (S2).

    concurrency-scaling-plan-2026-08-22.md §1.1 / §3.2 (S2): the reachability
    follow-up was dispatched with no per-task time limit at all, so a hung
    step (extraction, a DB stall) outside the already-bounded govulncheck
    subprocess call could pin a worker slot indefinitely.

    This is a SEPARATE limit from ``scan_soft_time_limit_seconds()``
    (3600s), not a reuse of it. Reachability is a best-effort enrichment
    layered onto an ALREADY-succeeded scan, and its dominant real cost (the
    govulncheck subprocess) already self-bounds at
    ``govulncheck_timeout_seconds()`` (default 600s). Reusing the scan's
    65-minute ceiling would let a hung non-govulncheck step occupy a slot far
    longer than this task ever legitimately needs. Default 900s leaves 300s
    of headroom above the 600s subprocess bound for extraction + DB writes.

    Read at call time per CLAUDE.md core rule #11.
    """
    return int(os.getenv("REACHABILITY_SOFT_TIME_LIMIT_SECONDS", "900"))


def reachability_hard_time_limit_seconds() -> int:
    """Celery ``time_limit`` (hard, SIGKILL) for ``scan_reachability_task`` (S2).

    Same clamp pattern as ``scan_hard_time_limit_seconds()``: must be
    strictly greater than the soft limit so the soft-limit handler (which
    logs a WARNING and lets the task's ``finally`` reclaim the workspace,
    WITHOUT touching the parent scan's status; see
    ``tasks/scan_reachability.py``'s module docstring) always gets a window
    before SIGKILL lands. Default 1200s (20 min). Read at call time (rule
    #11).
    """
    soft = reachability_soft_time_limit_seconds()
    raw_hard = int(os.getenv("REACHABILITY_HARD_TIME_LIMIT_SECONDS", "1200"))
    return max(raw_hard, soft + SCAN_TIMEOUT_MIN_GRACE_SECONDS)


# ---------------------------------------------------------------------------
# G3.1 — source preservation (Protex-style source-tree view).
#
# After a successful source scan we preserve a gzip tarball of the scanned
# tree PLUS the scancode result JSON (folded in as ``.trustedoss/scancode.json``)
# so a later UI can render a file tree + per-line license matches. The scancode
# JSON is the ONLY place per-line match data survives — the adapter discards
# line numbers and ``license_findings`` keeps only spdx + source_path. The
# tarball would otherwise die with the workspace in the task's ``finally`` rmtree.
#
# All four accessors read env at call time (rule #11). Defaults are deliberately
# conservative: preservation is best-effort and must never threaten the volume.
# ---------------------------------------------------------------------------


def scan_source_retention() -> str:
    """Retention policy for preserved scan-source tarballs.

    Three values, in decreasing order of what is kept:

    ``latest`` (default)
        A new succeeded scan supersedes the project's prior tarball, and the
        retention beat keeps exactly the tarball matching
        ``Project.latest_scan_id`` (plus any referenced by a non-terminal
        scan). The tarball holds the source tree, the scancode result and the
        cdxgen SBOM, so both the file-tree viewer and the vulnerability rematch
        beat have what they read.

    ``sbom-only``
        The same one-per-project retention, but the tarball holds only the
        cdxgen SBOM. Rematch still works; the file tree is not kept. The source
        tree is essentially all of the bytes, so this is the setting for a
        deployment whose corpus does not fit: measured at 13.8 MB per project
        against tens of KB for the SBOM, which is the difference between 830 GB
        and a few GB across 60,000 projects.

    ``none``
        Nothing is preserved and the beat reclaims what earlier policies left.
        This also turns the rematch beat off in practice: with no preserved
        SBOM every scan is ineligible, so newly published vulnerabilities reach
        an already-scanned project only when it is scanned again from source.
        Pick it only if that is the intent.

    An unrecognised value falls back to ``latest`` rather than raising: this is
    read on the scan path, and a typo in an env var must not fail scans. It
    loses disk, never data. Read at call time (rule #11).
    """
    raw = os.getenv("SCAN_SOURCE_RETENTION", "latest").strip().lower()
    return raw if raw in {"latest", "sbom-only", "none"} else "latest"


def scan_source_project_quota_bytes() -> int:
    """Per-project ceiling on total preserved-tarball bytes (default 1 GiB).

    Mirrors ``SOURCE_ARCHIVE_PROJECT_QUOTA_BYTES``: a project that scans a huge
    tree repeatedly must not fill the workspace volume. With retention=latest a
    project normally holds a single tarball, but a re-run that has not yet
    superseded the prior one, or a sweep that lost a race, can transiently leave
    two — the quota bounds that. On exceed the preservation stage skips + logs;
    it NEVER raises into the scan. Read at call time (rule #11).
    """
    return int(os.getenv("SCAN_SOURCE_PROJECT_QUOTA_BYTES", str(1024**3)))


def scan_source_max_tarball_bytes() -> int:
    """Hard ceiling on a single preserved tarball's *written* size (default 512 MiB).

    We count the actual gzip bytes as we stream members into the tar and abort
    (deleting the partial temp file, skipping preservation) the instant the total
    crosses this cap — a large monorepo source tree must not produce a multi-GiB
    artifact that defeats the per-project quota in one shot. Best-effort: an
    over-cap tree degrades to "no tarball", never a failed scan. Read at call
    time (rule #11).
    """
    return int(os.getenv("SCAN_SOURCE_MAX_TARBALL_BYTES", str(512 * 1024 * 1024)))


def scan_source_viewer_max_file_bytes() -> int:
    """Max bytes of a single preserved file the source-tree viewer will return.

    Defined now for G3.2 (the viewer endpoint): a tarball can hold an arbitrarily
    large individual file, and the viewer must bound how much it reads back into
    a response so a single huge member cannot OOM the API process. Default 2 MiB.
    Read at call time (rule #11).
    """
    return int(os.getenv("SCAN_SOURCE_VIEWER_MAX_FILE_BYTES", str(2 * 1024 * 1024)))


def scan_source_raw_download_max_bytes() -> int:
    """Max bytes of a single preserved file the RAW download endpoint will stream.

    G3.3 raw download: the in-app viewer caps content at
    ``scan_source_viewer_max_file_bytes()`` (default 2 MiB) for the rendered
    line-by-line preview. A truncated / binary file's "download" button needs the
    WHOLE member, not the capped viewer bytes, so it streams through
    ``source-file?raw=true`` bounded by this much larger ceiling instead. It is
    still a hard cap (a single preserved member cannot exceed
    ``scan_source_max_tarball_bytes()`` anyway) so a pathological member can never
    stream an unbounded body into the request. Default 512 MiB — large enough to
    cover any preserved member while still bounded. Read at call time (rule #11).
    """
    return int(os.getenv("SCAN_SOURCE_RAW_DOWNLOAD_MAX_BYTES", str(512 * 1024 * 1024)))


# ---------------------------------------------------------------------------
# v2.3-s1 — cosign SBOM signing.
#
# After a source scan generates the CycloneDX SBOM we sign it with cosign so a
# downstream consumer can verify the artifact's integrity + provenance. D2
# decision: KEY-BASED signing is the DEFAULT (self-hosted / on-prem / air-gapped
# is the first-class target); KEYLESS (OIDC, sigstore Fulcio/Rekor) is an opt-in
# alternative enabled via COSIGN_KEYLESS=true.
#
# Signing is BEST-EFFORT: a missing cosign binary, an unconfigured key, or a
# cosign failure logs a structured WARNING and the scan still succeeds — an
# unsigned SBOM is a degraded-but-non-fatal outcome, never a scan-breaking one
# (same philosophy as the scancode / preserve stages). Every accessor reads env
# at call time (CLAUDE.md core rule #11) so an operator can flip the toggle /
# rotate the key path without rebuilding the image.
# ---------------------------------------------------------------------------


def cosign_keyless() -> bool:
    """Whether to use cosign KEYLESS (OIDC) signing instead of key-based.

    Default ``false`` → key-based (the D2 default for self-hosted / air-gapped).
    When truthy the adapter signs with ``cosign sign-blob --yes`` and lets cosign
    drive its keyless OIDC flow (ambient identity token in CI, or the configured
    OIDC provider). Read at call time (rule #11). Accepts the same truthy
    spellings as the other boolean accessors.
    """
    raw = os.getenv("COSIGN_KEYLESS", "false").lower()
    return raw in ("1", "true", "yes", "on")


def cosign_key_path() -> str | None:
    """Filesystem path to the cosign PRIVATE key (key-based signing).

    The key file itself lives on a mounted volume (NOT encrypted at rest — it is
    a file, and a passwordless key is meaningless); the key's PASSWORD is what we
    encrypt via ``core.crypto`` (Fernet) and store / pass through env. Returns
    ``None`` when unset/blank so the adapter can skip signing (best-effort).
    Read at call time (rule #11).
    """
    raw = os.getenv("COSIGN_KEY_PATH")
    if raw is None or raw.strip() == "":
        return None
    return raw.strip()


def cosign_key_password_encrypted() -> str | None:
    """Fernet-encrypted ciphertext of the cosign private-key password.

    The plaintext password NEVER lives in env / config in cleartext: an operator
    encrypts it once (``core.crypto.encrypt_secret``) and stores the token here.
    The adapter decrypts it at signing time and feeds it to cosign via the
    ``COSIGN_PASSWORD`` subprocess env (never on the command line / argv, never
    logged). Returns ``None`` when unset/blank — a passwordless key is then
    assumed (cosign reads an empty ``COSIGN_PASSWORD``). Read at call time
    (rule #11).
    """
    raw = os.getenv("COSIGN_KEY_PASSWORD_ENCRYPTED")
    if raw is None or raw.strip() == "":
        return None
    return raw.strip()


def cosign_timeout_seconds() -> int:
    """Hard wall-clock limit (seconds) for one cosign invocation.

    Signing a blob is fast (sub-second for key-based; keyless adds an OIDC +
    Rekor round-trip). Default 120s is generous headroom that still bounds a
    hung keyless network call so it cannot eat the scan budget. Read at call
    time (rule #11).
    """
    return int(os.getenv("COSIGN_TIMEOUT_SECONDS", "120"))


# ---------------------------------------------------------------------------
# v2.3-s2 — in-toto attestation + SLSA provenance.
#
# After the SBOM is signed (v2.3-s1) we additionally generate a SLSA provenance
# attestation (an in-toto Statement signed with ``cosign attest-blob``) so a
# downstream consumer can verify HOW + WHERE the SBOM was produced, not just
# that the bytes are intact. The predicate carries only the scan/project ids and
# the build context (timestamps, tool name/version) — NEVER secrets or PII.
#
# Attestation is BEST-EFFORT: it reuses the same cosign key / keyless config as
# signing, and a missing binary / unconfigured key / cosign failure logs a
# structured WARNING and the scan still succeeds (an un-attested SBOM is a
# degraded-but-non-fatal outcome). Both accessors read env at call time
# (CLAUDE.md core rule #11) so an operator can rebrand the builder id without a
# rebuild.
# ---------------------------------------------------------------------------


def slsa_builder_id() -> str:
    """Stable identifier for the TrustedOSS worker as a SLSA build platform.

    Goes into the SLSA provenance predicate's ``runDetails.builder.id`` — a URI
    naming the build platform that produced the SBOM. The default is a
    vendor-neutral URN; an operator can override it with ``SLSA_BUILDER_ID`` to
    name their own deployment (e.g. ``https://ci.example.com/trustedoss-worker``)
    so a verifier can pin provenance to a known builder. Read at call time
    (rule #11). It is build-platform identity, NOT a secret — safe in the
    predicate and logs.
    """
    raw = os.getenv("SLSA_BUILDER_ID")
    if raw is None or raw.strip() == "":
        return "https://github.com/bomlens/bomlens-portal/worker"
    return raw.strip()


def slsa_builder_version() -> str:
    """Version string recorded for the TrustedOSS build platform in provenance.

    Goes into the predicate's ``runDetails.builder.version`` (and the SBOM
    generation context's tool version) so a CISA-2025 / NTIA "tool name +
    version" element is satisfiable from the attestation alone. Defaults to the
    bundled portal version; override with ``TRUSTEDOSS_VERSION`` to stamp the
    exact release. Read at call time (rule #11). Not a secret.
    """
    raw = os.getenv("TRUSTEDOSS_VERSION")
    if raw is None or raw.strip() == "":
        # Not a placeholder version. This value is stated in three places (SLSA
        # provenance, the About surface, and every SBOM BomLens Portal emits), and a
        # plausible-looking default made all three assert a release that does
        # not exist. "unknown" is also what the 2026 SBOM minimum elements ask
        # for when no version identifier is available. The release build injects
        # the real tag (see Dockerfile.prod ARG TRUSTEDOSS_VERSION).
        return "unknown"
    return raw.strip()


def trustedoss_commit() -> str:
    """Short git commit this image was built from, for the build-info surface.

    O11 (observability gap plan): the release build injects it via
    ``--build-arg TRUSTEDOSS_COMMIT`` (see Dockerfile.prod), same mechanism as
    ``slsa_builder_version()`` above. "unknown" for a local/dev build with no
    build-arg, not a guessed value: this is read on the About screen and the
    ``bomlens_portal_build_info`` metric, and a plausible-looking default would state
    a commit the running image was not actually built from.
    """
    raw = os.getenv("TRUSTEDOSS_COMMIT")
    if raw is None or raw.strip() == "":
        return "unknown"
    return raw.strip()


def trustedoss_built_at() -> str:
    """UTC build timestamp (ISO 8601) this image was built at, for the
    build-info surface.

    Same O11 mechanism as ``trustedoss_commit()`` above: injected via
    ``--build-arg TRUSTEDOSS_BUILT_AT`` at image build time, since there is no
    other way for a running container to learn when its own image was built.
    "unknown" when unset, not the process start time or the current clock,
    either of which would silently answer a different question than the one
    this exists to answer.
    """
    raw = os.getenv("TRUSTEDOSS_BUILT_AT")
    if raw is None or raw.strip() == "":
        return "unknown"
    return raw.strip()


def cosign_public_key_path() -> str | None:
    """Filesystem path to the cosign PUBLIC key (key-based verification).

    v2.3-s3 — the SBOM signature download surface exposes the cosign PUBLIC key
    so a downstream consumer can run ``cosign verify-blob --key cosign.pub``
    *without* contacting the portal's private key. This accessor resolves, in
    order:

    1. ``COSIGN_PUBLIC_KEY_PATH`` when explicitly set (an operator who keeps the
       public key somewhere other than next to the private key), else
    2. the cosign convention: the private key path with a ``.key`` suffix
       swapped for ``.pub`` (``cosign generate-key-pair`` emits ``cosign.key`` +
       ``cosign.pub`` side by side), else
    3. ``<private-key-path>.pub`` as a last resort.

    Returns ``None`` when neither an explicit public key nor a private key path
    is configured (keyless mode, or signing not configured) — the download
    surface then advises certificate-based verification instead. NEVER returns
    the private key path. Read at call time (CLAUDE.md core rule #11).
    """
    explicit = os.getenv("COSIGN_PUBLIC_KEY_PATH")
    if explicit is not None and explicit.strip() != "":
        return explicit.strip()

    # Derive from the private key path using the cosign generate-key-pair
    # naming convention (cosign.key -> cosign.pub). We only ever return a
    # ``.pub`` path here; the private key bytes are never read or exposed.
    private = cosign_key_path()
    if private is None:
        return None
    if private.endswith(".key"):
        return private[: -len(".key")] + ".pub"
    return private + ".pub"


def sbom_download_max_bytes() -> int:
    """Max bytes of a single SBOM signing artifact (or bundle total) we will serve.

    v2.3-s3 (security hardening): the signature download surface reads each
    artifact fully into memory and buffers the bundle zip in a ``BytesIO``. With
    no ceiling, a pathological / tampered ``ScanArtifact`` (e.g. a multi-GiB SBOM,
    or a ``storage_path`` swapped to a huge file inside the workspace) could OOM
    the API process — a denial-of-service. We gate the read on the persisted
    ``ScanArtifact.byte_size`` BEFORE touching disk, and re-check the actual byte
    length after reading (defense in depth, since ``byte_size`` is itself a row we
    treat as untrusted), and cap the bundle's running total. An over-cap artifact
    surfaces as a 413 (RFC 7807), never an OOM.

    Default 64 MiB comfortably covers any realistic SBOM + signature + cert +
    attestation while still bounding the request. Read at call time
    (CLAUDE.md core rule #11) so an operator can retune without a rebuild.
    """
    return int(os.getenv("SBOM_DOWNLOAD_MAX_BYTES", str(64 * 1024 * 1024)))


def sbom_author() -> str:
    """The entity that creates the SBOM data, for the SBOM author element.

    The 2026 SBOM minimum elements ask an SBOM to name its author — the entity
    operating the tool, which nothing here can discover. So it is declared, not
    guessed, and left unset means the field is omitted from the export rather
    than filled with a placeholder. A placeholder would satisfy the element
    while telling a recipient nothing, which is worse than an honest gap.

    Read at call time (CLAUDE.md core rule #11). Not a secret.
    """
    return (os.getenv("SBOM_AUTHOR") or "").strip()


def sbom_ingest_max_bytes() -> int:
    """Hard ceiling on an externally-ingested CycloneDX SBOM upload.

    The SBOM-ingest endpoint (``POST /v1/projects/{id}/sbom-ingest``) accepts an
    attacker-controllable JSON document. We read the upload through a bounded,
    chunked loop and abort the instant the running total crosses this cap — the
    body is NEVER buffered in full first, so an oversized upload cannot exhaust
    memory before the size check fires. Over-cap surfaces as a 413 (RFC 7807).

    Default 32 MiB comfortably covers a large real-world CycloneDX SBOM (tens of
    thousands of components) while still bounding the request. Read at call time
    (CLAUDE.md core rule #11) so an operator can retune without a rebuild.
    """
    return int(os.getenv("SBOM_INGEST_MAX_BYTES", str(32 * 1024 * 1024)))


def sbom_ingest_max_components() -> int:
    """Max number of ``components`` entries an ingested CycloneDX SBOM may carry.

    A second, structural DoS guard layered on top of ``sbom_ingest_max_bytes``:
    even a within-size document could declare a pathological component count that
    the downstream Celery persister would loop over. The synchronous validation
    only checks ``len(components)`` (it never deep-traverses the elements), so the
    check is O(1) on the already-parsed list. Over-cap surfaces as a 422.

    Default 50,000 mirrors the source-archive member ceiling. Read at call time
    (CLAUDE.md core rule #11).
    """
    return int(os.getenv("SBOM_INGEST_MAX_COMPONENTS", "50000"))


# ---------------------------------------------------------------------------
# security_check SARIF upload limits (upload contract version 1, section 2.4)
#
# Contract defaults. The reverse proxy has its own body limit, which has to
# stay above the upload limit. The API and the security check worker must be
# given the same values. Callers go through these functions.
# ---------------------------------------------------------------------------


def security_check_upload_max_bytes() -> int:
    """``SECURITY_CHECK_UPLOAD_MAX_BYTES``: ceiling on the upload request body,
    declared and actually read.

    10 MiB is the gzip file limit of GitHub Code scanning, so a document that
    fits there fits here. Held to 1 MiB .. 32 MiB: the per-process slot cap
    bounds memory only while one upload stays small.
    """
    value = _int_env("SECURITY_CHECK_UPLOAD_MAX_BYTES", 10 * 1024 * 1024, minimum=1024 * 1024)
    return min(value, 32 * 1024 * 1024)


def security_check_storage_root() -> str:
    """``SECURITY_CHECK_STORAGE_PATH``: root of the uploaded security check files.

    Separate from the scan workspace. The API and the workers processing uploads
    must share it. The default is not writable by the image's user unless
    something is mounted there, so a deployment without the volume refuses
    uploads instead of keeping them in a container layer.
    """
    return os.getenv("SECURITY_CHECK_STORAGE_PATH") or "/var/lib/trustedoss/security-checks"


def security_check_document_max_bytes() -> int:
    """Ceiling on the decompressed SARIF document (decompression bomb guard).

    ``SECURITY_CHECK_DOCUMENT_MAX_BYTES``. 64 MiB is about 37 times the largest
    real output measured when the contract was frozen (1.74 MB). The API only
    counts these bytes; it never parses the document. The worker does, and its
    memory grows with this value, so raising it means raising the memory limit
    of the workers that consume ``trustedoss.security_check``.
    """
    return _int_env(
        "SECURITY_CHECK_DOCUMENT_MAX_BYTES",
        67108864,
        minimum=1024,
        maximum=268435456,
    )


def security_check_rules_max() -> int:
    """``SECURITY_CHECK_RULES_MAX``: rule ids kept per run (contract 6.9).

    A longer list is cut, and a ``full`` listing is lowered to ``fired_only``.
    """
    return _int_env("SECURITY_CHECK_RULES_MAX", 20_000, minimum=1, maximum=200_000)


def security_check_ingest_max_attempts() -> int:
    """``SECURITY_CHECK_INGEST_MAX_ATTEMPTS``: times a run may be picked up.

    Counted and committed before the work starts, so a worker that dies still
    leaves the attempt behind and redelivery cannot loop for ever.
    """
    return _int_env("SECURITY_CHECK_INGEST_MAX_ATTEMPTS", 3, minimum=1, maximum=100)


def security_check_ingest_stale_minutes() -> int:
    """``SECURITY_CHECK_INGEST_STALE_MINUTES``: how long a ``queued`` run may
    sit before the reclaim task asks the broker whether its message survives."""
    return _int_env("SECURITY_CHECK_INGEST_STALE_MINUTES", 30, minimum=1, maximum=24 * 60)


def security_check_ingest_soft_time_limit_seconds() -> int:
    """Soft Celery limit of the processing task. Passing it fails the run as
    ``processing_time_limit``.

    The largest document the limits allow is processed in well under a tenth of
    this on a developer machine; the rest is headroom for a slow disk or
    database.
    """
    return 600


def security_check_ingest_hard_time_limit_seconds() -> int:
    """SIGKILL ceiling, above the soft limit so the failure can be recorded."""
    return 660


def security_check_ingest_lock_timeout_seconds() -> int:
    """Longest wait for the per-project, per-gate lock. Kept well under the soft
    limit: waiting for another upload must not read as a slow document."""
    return 120


def security_check_orphan_min_age_seconds() -> int:
    """Age below which a file in ``incoming/`` is left alone.

    An upload writes its file before its row is committed, so a young file with
    no visible row may belong to a request still in flight. An hour is far
    longer than any request can run after the write.
    """
    return 3600


def security_check_cleaned_orphan_min_age_seconds() -> int:
    """The same for cleaned copies, which are kept evidence: a day."""
    return 24 * 3600


def security_check_upload_rate_limit() -> str:
    """Uploads per API key, or per user for a JWT (limits-library syntax).

    Six gates times about ten concurrent pipelines. A bucket of its own,
    separate from the scan-trigger budget.
    """
    return "60/minute"


# The values below bound what a caller can make the upload route hold or write.
# They are not part of the contract's size table and have no environment
# variable; like the ones above, callers read them through the function so a
# later override stays here.


def security_check_upload_deadline_seconds() -> float:
    """Longest time the whole request body may take to arrive.

    10 MiB in two minutes is under 90 KB/s, far below any CI runner.
    """
    return 120.0


def security_check_upload_idle_timeout_seconds() -> float:
    """Longest silence between two body chunks."""
    return 30.0


def security_check_max_inflight_per_principal() -> int:
    """Uploads one API key or user may have in progress, per API process.

    One pipeline sends at most one document per gate at a time. Must stay
    below the process-wide cap so one principal cannot take every slot.
    """
    return 6


def security_check_max_inflight_per_process() -> int:
    """Uploads in progress per API process.

    Each holds at most one recompressed document (bounded by the request
    limit, about 15 MiB at worst), so this bounds that memory near 360 MiB.
    """
    return 24


def security_check_evidence_reserve(cap: int) -> int:
    """How much of an upload cap only baseline keys may use: a quarter.

    Applies to the in-progress slots and to the pending runs of a project, so
    other uploads cannot keep a gate's evidence out.
    """
    return cap // 4


def security_check_parser_threads() -> int:
    """Threads of the pool that decompresses, hashes and checks upload bodies.

    A pool of its own, so uploads cannot occupy the shared one that API key
    verification runs on.
    """
    return 4


def security_check_dispatch_wait_seconds() -> float:
    """Longest an upload waits for its processing task to be published.

    A publish to a broker host that drops packets was measured at 78 seconds.
    Past this wait the upload is answered; the run is stored, and a message
    that never arrives is sent again by the reclaim task.
    """
    return 10.0


def security_check_dispatch_threads() -> int:
    """Threads that publish processing tasks, per API process."""
    return 2


def security_check_max_pending_runs_per_project() -> int:
    """Uploaded runs of one project that may wait for processing at once.

    Each keeps an unprocessed document on disk. Six gates times about ten
    concurrent pipelines is 60, so 200 is reached only when processing stalls.
    """
    return 200


def security_check_rejection_record_rate_limit() -> str:
    """How often one principal's 401, 403 and 404 refusals reach the database.

    They are answered before the upload rate limit, so without a budget of
    their own each such request is a database write. Over the budget the
    response is unchanged and the counter stops being exact.
    """
    return "20/minute"


def _deletion_env(name: str, default: int, *, minimum: int, maximum: int) -> int:
    """A setting that decides what is deleted. Clamping a value below the minimum
    (0 included, which does not mean "keep for ever") up to the minimum would
    delete as much as the setting allows, so the default is used instead."""
    value = _int_env(name, default, minimum=-(2**31), maximum=maximum)
    if value >= minimum:
        return value
    import structlog

    structlog.get_logger("config").warning(
        "config.int_env_below_minimum_default_used",
        env_var=name,
        requested=value,
        minimum=minimum,
        used=default,
    )
    return default


def security_check_run_retention_days() -> int:
    """``SECURITY_CHECK_RUN_RETENTION_DAYS``: age past which a finished run row
    and its results are removed (D1-12). 400 days covers a yearly review with
    some margin. Rows a current judgement or a check's state is read from are
    kept whatever their age."""
    return _deletion_env("SECURITY_CHECK_RUN_RETENTION_DAYS", 400, minimum=30, maximum=3650)


def security_check_result_retention_days() -> int:
    """``SECURITY_CHECK_RESULT_RETENTION_DAYS``: age past which a run's results
    and cleaned copy are removed, unless it is among the newest of its kind. It
    is also how long a finding no baseline run has seen is kept."""
    return _deletion_env("SECURITY_CHECK_RESULT_RETENTION_DAYS", 90, minimum=7, maximum=3650)


def security_check_result_keep_runs() -> int:
    """``SECURITY_CHECK_RESULT_KEEP_RUNS``: newest completed runs, per verdict
    unit and ref, that keep their results past the result window. The run
    retention above still ends them."""
    return _deletion_env("SECURITY_CHECK_RESULT_KEEP_RUNS", 5, minimum=1, maximum=1000)


def security_check_target_retire_days() -> int:
    """``SECURITY_CHECK_TARGET_RETIRE_DAYS``: a verdict unit that has had no
    baseline run for this long is retired and no longer protected."""
    return _deletion_env("SECURITY_CHECK_TARGET_RETIRE_DAYS", 90, minimum=7, maximum=3650)


def security_check_targets_warn() -> int:
    """``SECURITY_CHECK_TARGETS_WARN``: active verdict units of one project and
    check above which the portal warns that ``scan_target`` is unstable."""
    return _int_env("SECURITY_CHECK_TARGETS_WARN", 20, minimum=1, maximum=100_000)


def devsecops_applied_window_days() -> int:
    """``DEVSECOPS_APPLIED_WINDOW_DAYS``: how recent a successful run must be
    for a security check to count as applied (plan, "적용 상태 어휘").

    A gate whose last success is older reads ``stale``, which still counts for
    the maturity level but is shown as a warning. 30 days keeps a repository
    that nobody touched for a month from reading as unprotected without
    hiding that the pipeline stopped.
    """
    return _int_env("DEVSECOPS_APPLIED_WINDOW_DAYS", 30, minimum=1, maximum=3650)


def devsecops_maturity_max_age_days() -> int:
    """``DEVSECOPS_MATURITY_MAX_AGE_DAYS``: age past which the last success no
    longer counts toward the maturity level at all, ``stale`` or not.

    A year: the level then measures whether a gate runs, not how often the
    repository changes, and a gate that has been silent for a year does not
    count as applied.
    """
    return _int_env("DEVSECOPS_MATURITY_MAX_AGE_DAYS", 365, minimum=1, maximum=3650)


def workspace_root() -> str:
    """Root directory under which per-scan workspaces live."""
    return os.getenv("WORKSPACE_HOST_PATH", "/tmp/trustedoss")  # noqa: S108


def scan_soft_time_limit_seconds() -> int:
    """Celery ``soft_time_limit`` for scan tasks (PR-A1 scan stability).

    When a scan task runs longer than this, Celery raises
    :class:`celery.exceptions.SoftTimeLimitExceeded` inside the worker. The
    task catches it, cleans up the workspace, and marks the scan ``failed``
    with a clear ``error_message`` — this is the *primary* timeout mechanism.

    Default 3600s (1 hour) covers cdxgen + ORT + DT polling on the pilot repos
    with comfortable headroom. The hard limit (SIGKILL) sits above this as a
    safety net for a task that ignores or deadlocks past the soft signal.

    Read at call time per CLAUDE.md core rule #11 so an operator can retune
    the worker via env without a rebuild.
    """
    return int(os.getenv("SCAN_SOFT_TIME_LIMIT_SECONDS", "3600"))


# Minimum grace window the hard (SIGKILL) limit must sit ABOVE the soft limit,
# in seconds. The soft-limit handler needs time to rmtree the workspace and
# mark the scan ``failed`` before SIGKILL lands; 60s is comfortable for that
# bookkeeping even on a loaded worker.
SCAN_TIMEOUT_MIN_GRACE_SECONDS = 60


def scan_hard_time_limit_seconds() -> int:
    """Celery ``time_limit`` (hard, SIGKILL) for scan tasks (PR-A1).

    The hard limit is the last-resort backstop: if the worker thread does not
    surface ``SoftTimeLimitExceeded`` (e.g. a C-extension or subprocess stuck
    in an uninterruptible syscall), Celery sends SIGKILL at this boundary so
    the worker slot is reclaimed. It must be strictly greater than the soft
    limit; the default leaves a 5-minute window for graceful soft-limit
    cleanup before the kill.

    Default 3900s (65 minutes). Read at call time (rule #11).

    M2 (security review): we *enforce* the ``hard > soft`` invariant at read
    time by clamping, rather than trusting the operator. If someone sets
    ``SCAN_HARD_TIME_LIMIT_SECONDS <= SCAN_SOFT_TIME_LIMIT_SECONDS`` (e.g. a
    typo, or swapping the two env vars), SIGKILL would fire at or before the
    soft-limit handler — killing the worker mid-cleanup, leaking the workspace,
    and leaving the scan stuck in ``running`` forever. We clamp the effective
    hard limit to ``soft + SCAN_TIMEOUT_MIN_GRACE_SECONDS`` so the soft handler
    always gets a window. Clamp (not raise) is deliberate: a single mis-set env
    var must not break *every* scan dispatch — it degrades to a safe default
    instead. Both inputs are read via ``os.getenv`` at call time (rule #11).
    """
    soft = scan_soft_time_limit_seconds()
    raw_hard = int(os.getenv("SCAN_HARD_TIME_LIMIT_SECONDS", "3900"))
    return max(raw_hard, soft + SCAN_TIMEOUT_MIN_GRACE_SECONDS)


# Fixed grace window the Redis broker's visibility timeout must sit ABOVE the
# scan hard time limit, in seconds. Not operator-configurable (unlike the
# scan time limits themselves); it exists only so
# ``broker_visibility_timeout_seconds()`` never lands exactly on the hard
# limit boundary, mirroring ``SCAN_TIMEOUT_MIN_GRACE_SECONDS`` above. 300s
# covers the time between the hard-limit SIGKILL landing and the worker
# actually acking (or the task-supervisor process observing the kill and
# letting Celery's own bookkeeping settle) before the broker would otherwise
# consider the message due for redelivery.
BROKER_VISIBILITY_TIMEOUT_MARGIN_SECONDS = 300


def broker_visibility_timeout_seconds() -> int:
    """Redis transport ``visibility_timeout`` (seconds) for the Celery broker.

    concurrency-scaling-plan-2026-08-22.md §1.1 / §3.2 (S1): Redis' own
    transport default is 3600s, but this deployment's scan hard time limit
    defaults to 3900s (``scan_hard_time_limit_seconds()``); the timeout was
    never set explicitly, so the shorter Redis default silently won.
    Combined with ``task_acks_late=True`` (celery_app.py), a task that runs
    past the visibility timeout gets redelivered to a second worker while the
    first worker is still running it. For a scan that means the same scan
    occupies two slots; for ``trustedoss.backup.restore`` (#436) it is worse
    than a wasted slot, since two workers would then run a second ``psql``
    restore transaction against the same database while the first is still
    live.

    Derived from the LARGER of the scan and backup hard limits plus a fixed
    margin (never a hard-coded literal here), so retuning either
    ``SCAN_HARD_TIME_LIMIT_SECONDS`` or ``BACKUP_SUBPROCESS_TIMEOUT`` moves
    this value automatically and the invariant (visibility timeout exceeds
    every task's own hard limit) cannot drift out of sync no matter which
    side an operator raises. ``backup_task_time_limit_seconds()`` already
    exceeds ``scan_hard_time_limit_seconds()`` at both defaults (8100s vs
    3900s), but an operator who raises only ``SCAN_HARD_TIME_LIMIT_SECONDS``
    high enough must not silently fall back to a smaller margin over the
    backup ceiling than the one this function has always guaranteed scans.

    Read at call time (CLAUDE.md core rule #11); every value this derives
    from re-reads the environment on every call.
    """
    return (
        max(scan_hard_time_limit_seconds(), backup_task_time_limit_seconds())
        + BROKER_VISIBILITY_TIMEOUT_MARGIN_SECONDS
    )


# Same purpose as SCAN_TIMEOUT_MIN_GRACE_SECONDS above, kept as a separate
# constant so retuning the scan pair never silently moves this one: the
# soft-limit handler for a default-queue task needs its own window to finish
# whatever cleanup it does before the hard limit's SIGKILL lands.
DEFAULT_TASK_TIMEOUT_MIN_GRACE_SECONDS = 300


def default_task_soft_time_limit_seconds() -> int:
    """Celery ``soft_time_limit`` for the ~40 non-scan tasks on the default
    queue (#436): everything ``tasks/celery_app.py``'s ``task_annotations``
    ``"*"`` entry covers, i.e. every task name without its own explicit
    override there (the four scan task names, and ``trustedoss.backup.run`` /
    ``.restore``, are the exceptions and read their own accessors instead).

    Before this, none of these ~40 tasks had ANY Celery-level time limit: a
    stuck notification delivery, a catalog refresh wedged on a slow feed, or
    any other hang on this queue occupied a worker slot forever, with nothing
    to reclaim it. ``tasks/vulnerability_catalog_refresh.py`` already assumed
    a Celery soft limit existed as its own backstop (see its
    ``_MAX_DURATION_SECONDS`` docstring, written against a 3600s figure that
    was never actually wired to anything) - this accessor is what makes that
    assumption true. 2400s (40 minutes) sits comfortably above that task's own
    30-minute internal abort so the internal, resumable abort gets to run
    first; the Celery signal is the backstop for a hang the internal check
    itself cannot reach (e.g. stuck inside a single blocking call).

    Read at call time per CLAUDE.md core rule #11.
    """
    return int(os.getenv("DEFAULT_TASK_SOFT_TIME_LIMIT_SECONDS", "2400"))


def default_task_time_limit_seconds() -> int:
    """Hard (SIGKILL) limit paired with :func:`default_task_soft_time_limit_seconds`.

    Same clamp pattern as :func:`scan_hard_time_limit_seconds`: the effective
    hard limit cannot land at or before the soft limit (which would SIGKILL a
    task before its soft-limit handler, if any, gets a chance to run), so an
    operator's misconfigured pair degrades to a safe default instead of a
    worker crash-looping on the affected task.
    """
    soft = default_task_soft_time_limit_seconds()
    raw_hard = int(os.getenv("DEFAULT_TASK_TIME_LIMIT_SECONDS", "2700"))
    return max(raw_hard, soft + DEFAULT_TASK_TIMEOUT_MIN_GRACE_SECONDS)


def backup_subprocess_timeout_seconds() -> int:
    """Timeout for each ``pg_dump`` / ``psql`` / workspace-tar step inside a
    backup or restore (``tasks/backup.py``).

    Single accessor for a value three call sites in that module each used to
    read via their own ``int(os.getenv(...))`` - kept in ``core.config``
    (rather than only in ``tasks.backup``) so :func:`backup_task_time_limit_seconds`
    below can derive from the same source without importing the task module.

    Read at call time (rule #11). Default 3600s (1 hour); mirrored by the
    Helm chart's ``worker.default.terminationGracePeriodSeconds`` (see that
    value's own comment for why raising this must be paired with raising it).
    """
    return int(os.getenv("BACKUP_SUBPROCESS_TIMEOUT", "3600"))


# Margin above 2x backup_subprocess_timeout_seconds() covering the
# bookkeeping a backup/restore task also does (manifest write, checksum
# verification, audit row) that is not itself subprocess-timed. Not
# operator-configurable: raising BACKUP_SUBPROCESS_TIMEOUT already moves the
# derived limit with it, the same derived-only pattern
# broker_visibility_timeout_seconds() uses.
BACKUP_TASK_TIME_LIMIT_MARGIN_SECONDS = 600

# Same role as DEFAULT_TASK_TIMEOUT_MIN_GRACE_SECONDS, independent constant so
# retuning either pair never silently moves the other.
BACKUP_TASK_TIMEOUT_MIN_GRACE_SECONDS = 300


def backup_task_soft_time_limit_seconds() -> int:
    """Celery ``soft_time_limit`` for ``trustedoss.backup.run`` / ``.restore`` (#436).

    A single backup (``pg_dump`` then the workspace tar) or restore (``psql``
    restore then the workspace tar) runs up to TWO sequential steps each
    independently bounded by :func:`backup_subprocess_timeout_seconds`, per
    ``tasks.backup._create_workspace_archive``'s own docstring - so the
    budget here covers both rather than one, which is why this is not simply
    :func:`default_task_soft_time_limit_seconds`. Deliberately excluded from
    that generic default for the same reason ``tasks/celery_app.py`` never
    set a single global limit: a large database's dump legitimately needs
    more time than a webhook delivery does.
    """
    return 2 * backup_subprocess_timeout_seconds() + BACKUP_TASK_TIME_LIMIT_MARGIN_SECONDS


def backup_task_time_limit_seconds() -> int:
    """Hard (SIGKILL) limit paired with :func:`backup_task_soft_time_limit_seconds`."""
    return backup_task_soft_time_limit_seconds() + BACKUP_TASK_TIMEOUT_MIN_GRACE_SECONDS


def workspace_orphan_max_age_seconds() -> int:
    """Minimum age before a terminal-scan workspace is eligible for reclaim.

    The workspace orphan cleaner only deletes a per-scan workspace directory
    when (a) the scan row is in a terminal state (succeeded / failed /
    cancelled) and (b) the directory's mtime is older than this grace period.
    The grace window avoids racing a worker that is still inside its
    ``finally: shutil.rmtree(...)`` block right after the row flipped terminal.

    Default 900s (15 minutes). Read at call time (rule #11).
    """
    return int(os.getenv("WORKSPACE_ORPHAN_MAX_AGE_SECONDS", "900"))


#: Toolchain cache directories, relative to the worker's ``HOME``. These are
#: the paths ``Dockerfile.worker`` pins its ``MAVEN_OPTS`` /
#: ``npm_config_cache`` / ``GRADLE_USER_HOME`` / ``GOPATH`` / ``XDG_CACHE_HOME``
#: / ``NUGET_PACKAGES`` env vars at, so that a deployment can cover every one
#: of them by mounting a single volume at ``HOME``. Anything a scan downloads
#: to resolve a dependency graph lands under one of these.
_DEFAULT_TOOLCHAIN_CACHE_ROOTS = (
    ".m2/repository",
    ".npm",
    ".cache",
    ".gradle",
    ".nuget/packages",
    "go/pkg/mod",
    ".bundle",
    ".composer",
)


def toolchain_cache_roots() -> list[str]:
    """Absolute paths of the caches the toolchain cache cleaner may reclaim.

    Relative entries resolve against ``HOME``, which is where the worker image
    pins every tool's cache. Override with ``TOOLCHAIN_CACHE_ROOTS``
    (comma-separated; absolute paths allowed) when a deployment moves them.

    Every path here must hold nothing but regenerable data: the cleaner
    removes whole subtrees, and each tool is expected to re-download what it
    needs. Do not add a directory that also holds state worth keeping.
    """
    raw = os.getenv("TOOLCHAIN_CACHE_ROOTS")
    parts = (
        [p.strip() for p in raw.split(",") if p.strip()]
        if raw is not None
        else list(_DEFAULT_TOOLCHAIN_CACHE_ROOTS)
    )
    # ``expanduser`` rather than ``os.getenv("HOME")``: it falls back to the
    # password database when HOME is unset, which is the case for a container
    # started without one, and it is not an operator-facing setting.
    home = os.path.expanduser("~")
    return [p if os.path.isabs(p) else os.path.join(home, p) for p in parts]


def toolchain_cache_max_bytes() -> int:
    """Total size the toolchain caches may reach before the cleaner reclaims.

    A scan resolves its dependency graph for real (cdxgen shells out to mvn,
    gradle, npm, go and dotnet), and every artifact those fetch is cached
    under the worker's ``HOME`` so the next scan does not re-download it. That
    is the right trade for a handful of projects and the wrong one for a
    corpus: the caches grow with the number of *distinct dependencies* seen,
    which has no bound short of the ecosystem itself. Measured on a real
    corpus: 4.3 GB across two workers in 48 hours, still climbing, on a 26 GB
    root partition it shares with Postgres.

    Nothing in the product bounded it before this, on any deployment. Default
    8 GiB. ``0`` disables the cleaner, which is the right setting only where
    the caches have a volume of their own that nothing else competes for.
    """
    return _int_env("TOOLCHAIN_CACHE_MAX_BYTES", 8 * 1024**3, minimum=0)


def toolchain_cache_idle_seconds() -> int:
    """How long a cache must go untouched before the cleaner may reclaim it.

    The cleaner removes whole cache subtrees, so it must never take one out
    from under a scan that is mid-resolve. A cache whose newest file has not
    changed for this long is not in use by anything running: dependency
    resolution writes continuously while it works.

    Default 900s, the same grace the workspace orphan cleaner uses for the
    same reason. Read at call time (rule #11).
    """
    return _int_env("TOOLCHAIN_CACHE_IDLE_SECONDS", 900, minimum=0)


def stale_running_scan_grace_seconds() -> int:
    """Extra grace on top of the hard time limit before a scan is reaped.

    ``tasks.stale_scan_reaper`` marks a scan failed once it has said
    ``running`` for longer than a live task could possibly still be running,
    which is ``scan_hard_time_limit_seconds()`` (Celery SIGKILLs there). This
    is the margin on top, so the reaper cannot race the soft-limit handler
    that is at that moment writing its own ``mark_failed``.

    Default 900s, matching the workspace orphan cleaner's grace, which exists
    for the same reason against the same handler. Read at call time (rule #11).
    """
    return _int_env("STALE_RUNNING_SCAN_GRACE_SECONDS", 900, minimum=0)


def stale_queued_scan_grace_seconds() -> int:
    """How long a scan may sit ``queued`` before the reaper may reclaim it.

    ER11: a ``queued`` row whose broker message is gone (a Redis restart, an
    eviction) waits forever, holding the project's active-scan slot so every
    retry gets a 409, and one slot of the team's concurrency cap. The reaper
    only reclaims a row once the broker confirms it is holding no message for
    it, so this is NOT the test for whether the scan is dead. It only keeps
    the reaper away from the window between the row being committed and its
    task being published, where the broker legitimately knows nothing yet.

    Default 900s, the same grace the running reaper uses. It can be generous
    precisely because it is not doing the deciding. Read at call time
    (rule #11).
    """
    return _int_env("STALE_QUEUED_SCAN_GRACE_SECONDS", 900, minimum=0)


def jsonb_row_size_limit_bytes() -> int:
    """Per-row JSON byte ceiling before truncate (I-1 guard)."""
    return int(os.getenv("JSONB_ROW_SIZE_LIMIT_BYTES", str(256 * 1024)))


def dependency_graph_max_nodes() -> int:
    """Max nodes the dependency-graph endpoint will serialize (BomLens H-1).

    ``GET /v1/projects/{id}/dependency-graph`` ships a scan's whole node/edge
    adjacency to the browser for an interactive render. A pathological scan
    (tens of thousands of components) would freeze that render, so when a scan's
    node count exceeds this ceiling the endpoint returns ``truncated=true`` with
    EMPTY nodes/edges (the frontend then renders its tree fallback). The exact
    counts are always returned regardless.

    Default 5000 comfortably covers real-world graphs while bounding the payload.
    A non-numeric or non-positive value falls back to 5000 so a fat-finger cannot
    disable the guard or ship an empty graph for every scan. Read at call time
    per CLAUDE.md core rule #11 so an operator can retune without a rebuild.
    """
    raw = os.getenv("DEPENDENCY_GRAPH_MAX_NODES", "5000")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 5000
    return value if value > 0 else 5000


# ---------------------------------------------------------------------------
# W6-#42 — vulnerability rematch beat tuning.
#
# Two knobs the operator can retune at runtime per CLAUDE.md core rule #11:
#   - interval: how stale a scan's ``last_rematched_at`` must be before the
#     beat re-enqueues it (default 6h — Trivy DB refreshes weekly, but a 6h
#     cadence keeps the per-scan latency between an upstream NVD publish and
#     a new finding under a day for the typical scan corpus).
#   - batch size: cap on how many scans one beat tick fans out so a sudden
#     deploy onto a corpus of thousands of succeeded scans does not flood the
#     worker pool. The next tick picks up the remainder.
# ---------------------------------------------------------------------------


def vuln_rematch_interval_hours() -> int:
    """Minimum hours between rematch runs for a given scan. Default 6h.

    A scan's ``last_rematched_at`` must be NULL or older than ``now - this``
    for the beat to consider it due. Floor 1h to keep the beat from
    degenerating into a continuous Trivy re-run loop in dev; ceiling 168h
    (one week) — anything longer makes the feature pointless given Trivy's
    weekly DB refresh cadence.
    """
    return _int_env(
        "VULN_REMATCH_INTERVAL_HOURS",
        default=6,
        minimum=1,
        maximum=168,
    )


def vuln_rematch_batch_size() -> int:
    """Max scans the rematch beat enqueues in one tick. Default 50.

    Bounded ``[1, 5000]``. The beat enumerates due scans ORDER BY
    last_rematched_at NULLS FIRST so the never-rematched cohort drains first;
    the next 6h tick picks up wherever this one stopped. The default is sized
    so a worker can clear the batch (~50 × ≤5 min Trivy run = ≤4h) before the
    next tick would otherwise overlap.
    """
    return _int_env(
        "VULN_REMATCH_BATCH_SIZE",
        default=50,
        minimum=1,
        maximum=5000,
    )


def vuln_rematch_lock_skew_seconds() -> int:
    """Slack between the beat's "due" cutoff and the per-scan SKIP LOCKED ts.

    The beat selects due rows with ``last_rematched_at < now - interval``; the
    individual rematch task uses ``SELECT FOR UPDATE SKIP LOCKED`` to avoid two
    workers double-processing the same scan. This skew (default 30s) is the
    cushion subtracted from the cutoff so a scan that was JUST written by
    another worker is not immediately re-enqueued by the next beat tick.

    Bounded ``[0, 600]``. Read at call time (rule #11).
    """
    return _int_env(
        "VULN_REMATCH_LOCK_SKEW_SECONDS",
        default=30,
        minimum=0,
        maximum=600,
    )


# ---------------------------------------------------------------------------
# X1 — vulnerability SLA/aging tracking.
#
# Per-severity remediation windows measured from a finding's PROJECT-level
# first detection (``vulnerability_findings.first_detected_at``, carried
# forward across re-scans / re-matches by
# ``services.vulnerability_matching.persist_trivy_findings``). The list API
# computes ``sla_due_date`` / ``sla_status`` from these windows in SQL so
# sort / filter run in the database.
# ---------------------------------------------------------------------------


def vuln_sla_days(severity: str) -> int | None:
    """Remediation SLA window (days) for a finding severity (X1 SLA/aging).

    The window starts at the finding's project-level first detection
    (``vulnerability_findings.first_detected_at``, COALESCEd to ``created_at``
    for pre-0041 rows) and the due date is ``first_detected + this many days``.
    Severity → env var → default:

      - critical → ``VULN_SLA_DAYS_CRITICAL`` (default 7)
      - high     → ``VULN_SLA_DAYS_HIGH``     (default 30)
      - medium   → ``VULN_SLA_DAYS_MEDIUM``   (default 90)
      - low      → ``VULN_SLA_DAYS_LOW``      (default 180)

    ``info`` / ``unknown`` (and any unrecognised value) return ``None`` —
    those findings carry NO SLA: informational rows are not remediation work,
    and an unknown severity must not be silently assigned a deadline.

    A non-numeric or non-positive override falls back to the severity's
    default so a fat-fingered env value cannot disable (0) or invert (-N) the
    SLA clock. Read at call time per CLAUDE.md core rule #11 so operators can
    retune per-severity windows without a rebuild.
    """
    defaults = {"critical": 7, "high": 30, "medium": 90, "low": 180}
    sev = str(severity or "").strip().lower()
    default = defaults.get(sev)
    if default is None:
        return None
    raw = os.getenv(f"VULN_SLA_DAYS_{sev.upper()}")
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def vuln_sla_alerts_enabled() -> bool:
    """Master switch for the daily SLA-breach notification sweep (X1 step 2).

    Default ``true`` — the sweep is a pure internal computation over rows we
    already hold (no egress, no scanner run) and its output is in-app rows
    the per-user notification preferences already gate, so correct-by-default
    is ON. Only the exact falsy tokens ``false`` / ``0`` / ``no`` disable
    (LICENSE_FETCH_ENABLED parsing rule: a typo fails OPEN to the default
    behaviour instead of silently muting SLA alerts). Read at call time
    (rule #11) so operators can mute without a rebuild.
    """
    return os.getenv("VULN_SLA_ALERTS_ENABLED", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }


# ---------------------------------------------------------------------------
# W6-#44 — Trivy DB lifecycle (worker bootstrap + weekly refresh beat).
#
# The W6-#43e admin/health panel reads the on-disk Trivy DB metadata; this
# section owns the WRITE path that puts the DB there in the first place and
# refreshes it on a Celery Beat schedule. ``integrations.trivy`` already
# exposes ``trivy_db_repository()`` / ``trivy_db_refresh_interval_hours()`` /
# ``trivy_cache_dir()`` — they stay there so the panel and the
# lifecycle code share a single resolution path. The accessors below cover
# only the lifecycle-specific knobs the panel does not need.
#
# Every accessor reads the env at call time per CLAUDE.md core rule #11 so
# operators can flip the toggle without rebuilding the worker image.
# ---------------------------------------------------------------------------


def trivy_db_bootstrap_on_start() -> bool:
    """Whether the worker downloads / refreshes the Trivy DB on boot.

    Default ``true``. The bootstrap hook (registered on Celery's
    ``worker_ready`` signal) runs ``trivy --download-db-only`` once shortly
    after the worker starts accepting tasks. Set to ``false`` on air-gapped
    deployments where the DB is mirrored to a host volume by a separate
    process and the worker should never attempt a network pull, or in tests
    that drive the lifecycle hook directly.

    Truthy: ``1`` / ``true`` / ``yes`` / ``on`` (case-insensitive).
    Anything else → ``false``.
    """
    raw = os.getenv("TRIVY_DB_BOOTSTRAP_ON_START", "true").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def trivy_db_bootstrap_timeout_seconds() -> int:
    """Per-invocation timeout for the worker-boot ``trivy --download-db-only`` call.

    The first download is ~500 MiB and typically completes in 1-3 minutes on
    a fast link. We bound at 15 minutes by default to absorb a slow corporate
    proxy without blocking the worker forever (the call is dispatched on a
    background thread so a hung subprocess never stalls Celery task
    consumption, but we still cap the subprocess itself so a zombie ``trivy``
    cannot retain a file lock on the cache dir indefinitely).
    """
    return _int_env(
        "TRIVY_DB_BOOTSTRAP_TIMEOUT_SECONDS",
        default=15 * 60,
        minimum=30,
        maximum=60 * 60,
    )


def trivy_db_refresh_timeout_seconds() -> int:
    """Per-invocation timeout for the weekly Celery beat refresh call.

    Refreshes are incremental (Trivy only fetches the delta layers since the
    last manifest) so they typically finish well under the bootstrap cap, but
    we keep a 15-minute ceiling for symmetry with the bootstrap path. A
    timeout becomes a WARNING log + notification — the prior DB stays in
    place because Trivy swaps the manifest only after a successful download.
    """
    return _int_env(
        "TRIVY_DB_REFRESH_TIMEOUT_SECONDS",
        default=15 * 60,
        minimum=30,
        maximum=60 * 60,
    )


# Margin above trivy_db_refresh_timeout_seconds() for the Celery soft limit
# (#436, security review on that PR): TRIVY_DB_REFRESH_TIMEOUT_SECONDS is
# operator-configurable up to 3600s, which already exceeds
# default_task_soft_time_limit_seconds() (2400s) - the #436 fallback every
# other default-queue task gets. Falling through to that fallback would let
# the Celery soft limit fire BEFORE download_db_only()'s own timeout, so this
# task gets its own accessor pair instead, the same way backup does.
TRIVY_DB_REFRESH_TASK_TIME_LIMIT_MARGIN_SECONDS = 300


def trivy_db_refresh_task_soft_time_limit_seconds() -> int:
    """Celery ``soft_time_limit`` for ``trustedoss.trivy_db_refresh`` (#436).

    Set above :func:`trivy_db_refresh_timeout_seconds` so that accessor's own
    internal timeout (a bounded ``trivy --download-db-only`` call that
    degrades to a WARNING + notification, per its own docstring) always gets
    to run to completion first; this is the backstop for the case that
    internal timeout itself cannot reach, not the primary mechanism.
    """
    return trivy_db_refresh_timeout_seconds() + TRIVY_DB_REFRESH_TASK_TIME_LIMIT_MARGIN_SECONDS


def trivy_db_refresh_task_time_limit_seconds() -> int:
    """Hard (SIGKILL) limit paired with
    :func:`trivy_db_refresh_task_soft_time_limit_seconds`."""
    return (
        trivy_db_refresh_task_soft_time_limit_seconds()
        + DEFAULT_TASK_TIMEOUT_MIN_GRACE_SECONDS
    )


# ---------------------------------------------------------------------------
# CISA KEV (Known Exploited Vulnerabilities) catalog refresh.
#
# A daily Celery beat (``tasks.kev_catalog_refresh``) pulls the public CISA
# KEV JSON feed and flags catalog ``vulnerabilities`` rows that appear in it
# (``kev`` / ``kev_date_added`` / ``kev_due_date`` — migration 0034). The KEV
# signal feeds the Vulnerabilities tab's ``sort=priority`` ranking (KEV →
# severity → EPSS, BomLens parity).
#
# Every accessor reads the env at call time per CLAUDE.md core rule #11 —
# style mirrors the ``VULN_REMATCH_*`` block above.
# ---------------------------------------------------------------------------


def kev_feed_url() -> str:
    """URL of the CISA KEV catalog JSON feed.

    Default is CISA's public feed. Override for an air-gapped mirror the same
    way ``TRIVY_DB_REPOSITORY`` points Trivy at an internal registry. The
    value is operator-controlled env configuration only — there is NO user
    write path to it, so it is not routed through ``core.url_guard`` (same
    trust model as the env-only notification webhook URLs).
    """
    return os.getenv(
        "KEV_FEED_URL",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    )


def kev_refresh_enabled() -> bool:
    """Whether the daily KEV catalog refresh beat actually fetches the feed.

    Default ``true``. Set ``false`` on air-gapped deployments with no mirror —
    the beat then logs a skip and exits without any network attempt (existing
    ``kev`` flags stay as-is; they are never cleared by a disabled refresh).

    Truthy: ``1`` / ``true`` / ``yes`` / ``on`` (case-insensitive).
    Anything else → ``false``.
    """
    raw = os.getenv("KEV_REFRESH_ENABLED", "true").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def kev_refresh_timeout_seconds() -> int:
    """HTTP timeout (seconds) for the KEV feed download. Default 30s.

    The feed is a single ~10 MiB JSON document from a CDN; 30 seconds absorbs
    a slow corporate proxy. Bounded ``[1, 600]``. Read at call time (rule #11).
    """
    return _int_env(
        "KEV_REFRESH_TIMEOUT_SECONDS",
        default=30,
        minimum=1,
        maximum=600,
    )


# ---------------------------------------------------------------------------
# EPSS (Exploit Prediction Scoring System) daily score sync.
#
# The vulnerability catalog has carried ``epss_score`` / ``epss_percentile``
# columns since v2.4, and the Vulnerabilities tab, the ``sort=priority``
# ranking and the optional ``GATE_EPSS_THRESHOLD`` build gate all read them,
# but nothing ever wrote them: the scanner's own output does not carry EPSS on
# either the SBOM or the image path (measured across 88 and 107 findings, zero
# EPSS keys), so every one of those surfaces was empty. This sync is what fills
# them.
# ---------------------------------------------------------------------------


def epss_feed_url() -> str:
    """URL of the daily EPSS score CSV (gzipped).

    Default is the published daily file; ``-current`` redirects to that day's
    dated file. Override for an air-gapped mirror, the same way
    ``KEV_FEED_URL`` and ``TRIVY_DB_REPOSITORY`` are overridden.

    Deliberately NOT an ``api.first.org`` endpoint: FIRST's own guidance is
    that the lookup API must not be used for bulk downloads or to keep a local
    copy in sync, and the bulk CSV is the mechanism they name for that. See
    ``integrations/epss_feed.py`` for the full reasoning and the attribution.

    Operator-controlled env configuration only, with no user write path, so it
    is not routed through ``core.url_guard`` (same trust model as
    ``kev_feed_url``).
    """
    return os.getenv(
        "EPSS_FEED_URL",
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    )


def epss_refresh_enabled() -> bool:
    """Whether the daily EPSS sync beat actually fetches the feed.

    Default ``false``, following the ``EOL_REFRESH_ENABLED`` /
    ``MALICIOUS_REFRESH_ENABLED`` convention rather than KEV's default-on: a
    deployment should not reach the public internet because it was installed,
    and an air-gapped install is the case this product is built for. Turning
    it on is one env var; leaving it off leaves ``epss_score`` NULL and every
    EPSS surface empty, which the documentation says plainly.

    Truthy: ``1`` / ``true`` / ``yes`` / ``on`` (case-insensitive).
    Anything else → ``false``.
    """
    raw = os.getenv("EPSS_REFRESH_ENABLED", "false").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def epss_refresh_timeout_seconds() -> int:
    """HTTP timeout (seconds) for the EPSS CSV download. Default 60s.

    The file is ~2.6 MiB gzipped; 60 seconds absorbs a slow corporate proxy
    with room to spare. Bounded ``[1, 600]``. Read at call time (rule #11).
    """
    return _int_env(
        "EPSS_REFRESH_TIMEOUT_SECONDS",
        default=60,
        minimum=1,
        maximum=600,
    )


# ---------------------------------------------------------------------------
# Phase M — end-of-life (EOL) component flagging (endoflife.date).
#
# The default path is FULLY offline: verdicts come from a snapshot vendored
# into the repo (services/eol/eol_snapshot.json, refreshed per release by
# scripts/refresh_eol_snapshot.py), so EOL_ENABLED defaults ON — reading a
# local file has zero egress (contrast SCANOSS). The optional live-refresh
# beat (PR M-3) is a SEPARATE, default-OFF toggle because that one does
# introduce new egress. Accessors resolve env at call time (rule #11).
# ---------------------------------------------------------------------------


def malicious_enabled() -> bool:
    """Whether components are stamped with known-malicious verdicts (#26).

    Default ``true`` — the check is offline (a vendored OSV snapshot), additive
    and never fatal, exactly like EOL. It stays on by default because a
    malicious package is an active attack rather than a schedulable defect;
    an operator who turns it off gets NULL columns, which the surfaces render
    as "not assessed" rather than as a clean bill.

    Only the exact falsy tokens ``false`` / ``0`` / ``no`` disable. Read at
    call time (rule #11).
    """
    return os.getenv("MALICIOUS_ENABLED", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }


def malicious_refresh_enabled() -> bool:
    """Whether the weekly beat may rebuild the malicious snapshot from OSV.

    Default OFF, like every other new egress target in this codebase. The
    re-stamp half of that beat always runs — it is local — so leaving this
    alone still lets an image upgrade reach existing rows. An air-gapped
    install never turns it on and works from the snapshot in the release.

    Read at call time (rule #11).
    """
    return os.getenv("MALICIOUS_REFRESH_ENABLED", "").strip().lower() in {
        "true",
        "1",
        "yes",
    }


def malicious_snapshot_stale_days() -> int:
    """Age at which the admin panel calls the malicious snapshot stale.

    60 days, shorter than the EOL panel's 180. End-of-life dates move on a
    product's release calendar; malicious advisories are published daily, so
    a snapshot two months old has stopped answering the question it is asked.
    """
    raw = os.getenv("MALICIOUS_SNAPSHOT_STALE_DAYS", "").strip()
    if not raw:
        return 60
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return 60
    return value if value > 0 else 60


def eol_enabled() -> bool:
    """Whether components are stamped with endoflife.date EOL verdicts.

    Default ``true`` — offline, additive, never fatal (a missing/corrupt
    dataset just skips stamping with one WARNING per scan). Only the exact
    falsy tokens ``false`` / ``0`` / ``no`` disable. Read at call time
    (rule #11).
    """
    return os.getenv("EOL_ENABLED", "true").strip().lower() not in {
        "false",
        "0",
        "no",
    }


def eol_snapshot_path() -> str:
    """Operator override for the endoflife.date snapshot file.

    Empty (default) → the vendored ``services/eol/eol_snapshot.json``.
    Air-gapped installs can mount a fresher snapshot (built with
    ``scripts/refresh_eol_snapshot.py`` on a connected host) and point this
    at it. Read at call time (rule #11).
    """
    return os.getenv("EOL_SNAPSHOT_PATH", "").strip()


def eol_refresh_enabled() -> bool:
    """Whether the weekly beat FETCHES fresh data from endoflife.date.

    Default ``false`` — this is NEW egress to a third-party host the product
    has never contacted, so it follows the SCANOSS fail-closed posture (only
    the exact truthy tokens enable), NOT the KEV default-on one: unlike KEV
    — where a stale catalog misses actively-exploited CVEs daily — EOL dates
    churn quarterly and the per-release vendored snapshot already bounds
    staleness. The beat's RE-STAMP pass runs regardless of this toggle (it
    is pure-local). Read at call time (rule #11).
    """
    return os.getenv("EOL_REFRESH_ENABLED", "false").strip().lower() in {
        "true",
        "1",
        "yes",
    }


def eol_feed_url_template() -> str:
    """URL template for the endoflife.date per-product API.

    ``{product}`` is substituted with each mapped product slug. Env-only
    trust model (same as ``KEV_FEED_URL`` — no user write path, so no
    ``core.url_guard``); point it at an internal mirror to keep the egress
    inside your network. Read at call time (rule #11).
    """
    return os.getenv("EOL_FEED_URL_TEMPLATE", "https://endoflife.date/api/{product}.json").strip()


def eol_refresh_timeout_seconds() -> int:
    """HTTP timeout (seconds) per product request. Default 15s.

    Each product document is a few KB; 15 seconds absorbs a slow corporate
    proxy. Bounded ``[1, 120]``. Read at call time (rule #11).
    """
    return _int_env(
        "EOL_REFRESH_TIMEOUT_SECONDS",
        default=15,
        minimum=1,
        maximum=120,
    )


# ---------------------------------------------------------------------------
# Phase 2 PR #9 — WebSocket gateway configuration accessors.
#
# The WebSocket scan-progress channel name is shared between the FastAPI
# router (`api/v1/ws.py`) and any future publisher (Celery `_set_stage()` will
# publish here in a follow-up). Keeping it as a function rather than a module
# constant is intentional — CLAUDE.md core rule #11 forbids module-level
# environment caching, and even though this particular value is not env-driven
# today, the helper signature lets us layer in `WS_CHANNEL_PREFIX` later
# without changing call sites.
# ---------------------------------------------------------------------------


def scan_progress_channel(scan_id: str) -> str:
    """Redis pub/sub channel for one scan's progress events.

    Worker side publishes `{"percent": int, "step": str, "ts": iso8601}` JSON
    payloads here; the WebSocket gateway subscribes per-connection. Both ends
    must use this helper so a future prefix/namespace change is centralized.
    """
    return f"scan:{scan_id}:progress"


def websocket_max_connections_per_user() -> int:
    """Per-user concurrent WebSocket connection ceiling (DoS guard).

    Enforced against a Redis-backed counter shared by every backend process
    (W4, see `api/v1/ws.py` module docstring), so the cap is exact regardless
    of how many uvicorn workers or pods the deployment runs, and regardless
    of which one a given connection lands on.

    Default 8. The scan detail page opens two sockets per open tab (progress
    + tool log, `apps/frontend/src/features/scan/ScanDetailPage.tsx`), so 8
    comfortably covers four tabs open at once. The over-the-cap connection
    evicts the oldest with close code 1001 (going_away,
    reason="newer_connection"). Tune via WEBSOCKET_MAX_CONNECTIONS_PER_USER.
    """
    return int(os.getenv("WEBSOCKET_MAX_CONNECTIONS_PER_USER", "8"))


def websocket_max_connections_global() -> int:
    """System-wide concurrent WebSocket connection ceiling (abuse guard).

    W4, the per-user cap alone does not bound how many *distinct* users can
    hold sockets open at once, so a large enough sign-up flood (or a script
    cycling through accounts) could still hold the gateway open indefinitely.
    A connection that would push the global total over this ceiling is
    refused outright (close code 4429, reason="capacity_at_limit"; NOT 1008,
    which the frontend treats as an expired session and signs the reader
    out) rather than evicting an unrelated user's live connection: unlike
    the per-user cap, evicting someone else's socket to make room for a
    stranger would be a worse surprise than just saying "not now".

    Default 500. `docs/concurrency-scaling-plan-2026-08-22.md` §1.7 estimates
    ~100 concurrent sockets at the largest documented deployment tier (T3,
    250 concurrent users); 500 leaves 5x headroom above that estimate while
    still bounding an unbounded flood. Tune via
    WEBSOCKET_MAX_CONNECTIONS_GLOBAL.
    """
    return int(os.getenv("WEBSOCKET_MAX_CONNECTIONS_GLOBAL", "500"))


# A scan detail tab can sit open, connected, and silent for a long time after
# the scan finishes (no more progress frames to forward), so the Redis-backed
# liveness key backing the caps above (``core.ws_registry.alive_key``) cannot
# rely on message traffic to stay fresh. Each open connection refreshes its
# own liveness key on this interval, with a TTL a few multiples longer so a
# missed heartbeat or two (GC pause, brief Redis hiccup) does not prune a
# connection that is still there. A key that expires anyway means the
# connection is gone for real (crashed worker, killed pod) and the entry is
# pruned before the next cap check. Not env-tunable, same reasoning as
# ``SCAN_TIMEOUT_MIN_GRACE_SECONDS`` above: this is an internal safety
# margin, not an operator-facing policy value.
WEBSOCKET_PRESENCE_HEARTBEAT_SECONDS = 30
WEBSOCKET_PRESENCE_TTL_SECONDS = 90


def websocket_auth_timeout_seconds() -> float:
    """How long the gateway waits for the first `{"type":"auth"}` frame.

    Connections that do not deliver an auth message within this window are
    closed with code 1008 (policy violation) and reason="auth_timeout".
    Default 1.0 second — generous for healthy clients, hostile to silent
    handshake-only attempts.
    """
    return float(os.getenv("WEBSOCKET_AUTH_TIMEOUT_SECONDS", "1.0"))


# ---------------------------------------------------------------------------
# P2 #8c — tool stdout/stderr streaming over the scan WebSocket.
#
# The cdxgen / scancode subprocesses emit per-line progress to stdout/stderr.
# We stream those lines over the scan WebSocket as separate "log" frames so the
# scan drawer can render a live tool trace. Each line is capped (memory guard)
# and we cap total lines per scan (broker volume guard) — both are env-tunable
# so an operator can dial up the verbosity without a rebuild.
# ---------------------------------------------------------------------------


def scan_log_line_max_len() -> int:
    """Maximum length (chars) of a single streamed log line.

    A subprocess that emits a pathological multi-MB single line (e.g. a hung
    progress bar that never sends \\n) would otherwise sit in RAM until the
    process exits AND flood the Redis pubsub channel as one giant payload. We
    truncate at this cap with a trailing ``…(truncated)`` marker so the
    consumer can see a line happened without it bloating wire size. Default
    2000 — typical tool lines are < 200 chars. Read at call time (rule #11).
    """
    return int(os.getenv("SCAN_LOG_LINE_MAX_LEN", "2000"))


def scan_log_max_lines_per_scan() -> int:
    """Cap on the number of log lines we publish for a single scan.

    A pathological subprocess (infinite progress bar, runaway warning) could
    flood the WS channel and the Redis pubsub backlog. Past this many lines we
    silently drop further publishes for that scan (the subprocess still runs;
    we just stop forwarding). 0 disables streaming entirely (kill switch).
    Default 20000 — generous for normal scans AND verbose (``--debug`` /
    ``--verbose``) runs that the per-scan verbosity toggle can request, while
    still hostile to runaways. Read at call time (rule #11).
    """
    return int(os.getenv("SCAN_LOG_MAX_LINES_PER_SCAN", "20000"))


def scan_log_persist_enabled() -> bool:
    """Whether to also append every published log line to a per-scan disk file.

    When True (the default) ``tasks._progress.publish_log`` mirrors every line
    onto ``{WORKSPACE_HOST_PATH}/{scan_id}/scan.log`` so users can come back to
    a 30-60 minute scan (or a CI-triggered scan from days ago) and re-read the
    tool trace via ``GET /v1/scans/{scan_id}/log``. The file rides along with
    the workspace and is reclaimed by ``workspace_cleaner`` once the parent
    scan reaches a terminal status (same lifecycle as cdxgen/scancode/trivy
    artifacts on disk).

    Disable (``SCAN_LOG_PERSIST_ENABLED=false``) in a degraded-disk or
    air-gapped operator scenario, or in unit tests that do not want disk-IO
    side effects. Read at call time per CLAUDE.md core rule #11.
    """
    raw = os.getenv("SCAN_LOG_PERSIST_ENABLED", "true").strip().lower()
    return raw in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Phase 6 PR #18 — notification channel configuration.
#
# Every accessor reads the env at call time (CLAUDE.md core rule #11). When
# the relevant env var is unset / empty we return ``None`` so callers can
# raise :class:`notifications.NotificationDisabled` and fall through cleanly
# instead of attempting a connection to a phantom host.
# ---------------------------------------------------------------------------


def smtp_host() -> str | None:
    raw = os.getenv("SMTP_HOST", "").strip()
    return raw or None


def smtp_port() -> int:
    return int(os.getenv("SMTP_PORT", "587"))


def smtp_user() -> str | None:
    raw = os.getenv("SMTP_USER", "").strip()
    return raw or None


def smtp_password() -> str | None:
    raw = os.getenv("SMTP_PASSWORD", "")
    return raw or None


def smtp_use_starttls() -> bool:
    raw = os.getenv("SMTP_USE_STARTTLS", "true").lower()
    return raw in ("1", "true", "yes", "on")


def smtp_from_address() -> str:
    """``From:`` header for outgoing notifications.

    Defaults to ``no-reply@trustedoss.local`` so dev bring-up works without
    extra config; production deployments override via ``SMTP_FROM``.
    """
    return os.getenv("SMTP_FROM", "no-reply@trustedoss.local")


def smtp_request_timeout_seconds() -> float:
    return float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))


def slack_webhook_url() -> str | None:
    raw = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    return raw or None


def teams_webhook_url() -> str | None:
    raw = os.getenv("TEAMS_WEBHOOK_URL", "").strip()
    return raw or None


def notification_http_timeout_seconds() -> float:
    return float(os.getenv("NOTIFICATION_HTTP_TIMEOUT_SECONDS", "10"))


def password_reset_base_url() -> str:
    """Frontend base URL embedded in password-reset emails.

    The reset link template is ``{base}/reset-password?token={token}``. Defaults
    to ``http://localhost:5173`` for the Vite dev server.
    """
    return os.getenv("PASSWORD_RESET_BASE_URL", "http://localhost:5173").rstrip("/")


def login_throttle_enabled() -> bool:
    """Whether failed sign-ins are counted per address as well as per IP."""
    return os.getenv("LOGIN_THROTTLE_ENABLED", "true").strip().lower() not in (
        "0",
        "false",
        "no",
    )


def login_throttle_failures() -> int:
    """Consecutive failures for one address before it is refused (default 10).

    Above the per-IP budget on purpose, not merely larger than three. That
    budget is 5/minute, so a threshold of 5 would fire on the fifth attempt
    from one machine and the per-IP limiter would never be reached from a
    single address at all: its documented sixth-attempt 429 would become
    unreachable, and a person mistyping their password would meet the harsher
    of the two controls instead of the forgiving one that resets every minute.

    Ten leaves the per-IP limiter in front for anyone signing in from one
    place, and reserves this one for what it is for: failures accumulating
    against a single address from many sources, which no per-IP budget sees.

    A value below 1 would refuse an address that had never failed, and a
    non-numeric one would raise from inside the sign-in path and turn every
    failed login into a 500. Both fall back to the default with a warning
    rather than being obeyed or crashing, because a throttle that is silently
    off looks exactly like a throttle that is working.
    """
    return _positive_int_setting(
        "LOGIN_THROTTLE_FAILURES", default=10, maximum=_MAX_THROTTLE_FAILURES
    )


def login_throttle_windows() -> tuple[int, ...]:
    """How long each successive refusal lasts, in seconds.

    Growing rather than fixed, so somebody who has forgotten which password
    they used loses a minute while somebody working through a list loses half
    an hour per round. The last entry is the ceiling and repeats: a window
    nobody would wait out is a permanent lockout under another name.

    ``LOGIN_THROTTLE_WINDOWS=0`` used to disable the feature outright and
    silently -- zero is a valid int, so it passed the parse, and a zero-second
    expiry deletes the key it is applied to. Values below 1 are rejected.
    """
    raw = os.getenv("LOGIN_THROTTLE_WINDOWS", "").strip()
    default = (60, 300, 900, 1800)
    if not raw:
        return default
    try:
        parsed = tuple(int(part) for part in raw.split(",") if part.strip())
    except ValueError:
        _warn_invalid("LOGIN_THROTTLE_WINDOWS", raw)
        return default
    if not parsed or any(seconds < 1 for seconds in parsed):
        _warn_invalid("LOGIN_THROTTLE_WINDOWS", raw)
        return default
    if any(seconds > _MAX_THROTTLE_WINDOW_SECONDS for seconds in parsed):
        # Bounded at both ends on purpose. Rejecting values below 1 stops the
        # control being switched off silently; rejecting enormous ones stops it
        # becoming the thing it exists to avoid. An operator who reads "the last
        # value is the ceiling" and sets a day, or adds a zero by accident, has
        # locked out everybody whose address anyone chooses to guess at, and the
        # only ways back are an administrator or a password reset.
        _warn_invalid("LOGIN_THROTTLE_WINDOWS", raw)
        return default
    return parsed


#: An hour. Past this a refusal is not a slowdown, it is a lockout, and every
#: recovery path other than an administrator or a password reset is gone.
_MAX_THROTTLE_WINDOW_SECONDS = 3600

#: A threshold this high is the control switched off in the other direction:
#: nobody reaches it, so nothing is ever refused.
_MAX_THROTTLE_FAILURES = 100


def _positive_int_setting(name: str, *, default: int, maximum: int | None = None) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        _warn_invalid(name, raw)
        return default
    if value < 1 or (maximum is not None and value > maximum):
        _warn_invalid(name, raw)
        return default
    return value


def _warn_invalid(name: str, raw: str) -> None:
    """Say that a setting was ignored. Silence here reads as "it is working"."""
    # Local import keeps config import-time free of the logging stack, matching
    # the other helpers in this module.
    import structlog

    structlog.get_logger("config").warning("config.invalid_setting", env_var=name, value=raw)


def refresh_rate_limit() -> str:
    """Rate limit for ``POST /auth/refresh``.

    It was the only credential-bearing endpoint on the auth router with no
    limit, and it mints an access token on every call. That made it a token
    oracle: somebody holding a stolen refresh cookie could poll it to keep a
    freshly-minted access token in hand at all times, which is what let them
    land one inside the same second as a password change and outlive the reset
    that revoked their refresh chain.

    Higher than the login limit on purpose. Refresh is a legitimate background
    action every open tab performs on a schedule, so the ceiling has to clear
    a person with several tabs open without leaving room to poll.
    """
    return os.getenv("REFRESH_RATE_LIMIT", "30/minute")


def registration_rate_limit() -> str:
    """Per-IP slowapi limit for ``POST /auth/register``.

    Registration hashes a password with bcrypt, so the public endpoint needs
    the same default budget as login to keep unauthenticated callers from
    occupying a worker with unbounded CPU work.
    """
    return os.getenv("REGISTRATION_RATE_LIMIT", "5/minute")


def client_error_report_rate_limit() -> str:
    """Per-IP slowapi limit for ``POST /v1/client-errors`` (#423).

    Unauthenticated (a crash can happen on the login screen, before there is
    a token to attach), so IP is the only key available. Looser than the
    auth endpoints above: a broken render path can legitimately re-throw on
    every re-render for one visitor, and the cost per call here is a single
    log line, not a bcrypt hash.
    """
    return os.getenv("CLIENT_ERROR_REPORT_RATE_LIMIT", "30/minute")


def password_reset_request_rate_limit() -> str:
    """Per-IP slowapi limit for ``POST /auth/forgot-password``.

    Defaults to 5/minute (matches the login policy from CLAUDE.md §3). The
    email-level cooldown is enforced separately in the service so a single
    address cannot be spammed even if the limiter quota is shared across IPs.
    """
    return os.getenv("PASSWORD_RESET_RATE_LIMIT", "5/minute")


def password_reset_confirm_rate_limit() -> str:
    """Per-IP slowapi limit for ``POST /auth/reset-password``.

    Defaults to 5/minute, matching ``password_reset_request_rate_limit`` and
    the login policy (CLAUDE.md §3). The presented token IS the credential
    on this endpoint, so it is a guessing surface exactly like login and a
    bcrypt-per-candidate verification loop besides (F1,
    concurrency-scaling-plan-2026-08-22.md); there is no basis for a looser
    default than login.
    """
    return os.getenv("PASSWORD_RESET_CONFIRM_RATE_LIMIT", "5/minute")


def password_reset_email_cooldown_seconds() -> int:
    """Minimum seconds between two reset emails to the same address.

    Returned to the client as ``Retry-After`` only when the cooldown trips.
    """
    return int(os.getenv("PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS", "300"))


# ---------------------------------------------------------------------------
# Phase 8 PR #23 — OAuth (GitHub + Google) demo SaaS configuration.
#
# Per CLAUDE.md core rule #11 every accessor reads ``os.getenv`` at call
# time. When the relevant client id / secret pair is unset (production
# self-hosted deployments without OAuth) the helpers return ``None`` so the
# service can raise a 503 Problem Details with extension
# ``oauth_provider_disabled = true``.
# ---------------------------------------------------------------------------


def github_oauth_client_id() -> str | None:
    raw = os.getenv("GITHUB_CLIENT_ID", "").strip()
    return raw or None


def github_oauth_client_secret() -> str | None:
    raw = os.getenv("GITHUB_CLIENT_SECRET", "")
    return raw or None


def google_oauth_client_id() -> str | None:
    raw = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    return raw or None


def google_oauth_client_secret() -> str | None:
    raw = os.getenv("GOOGLE_CLIENT_SECRET", "")
    return raw or None


def oidc_issuer() -> str | None:
    """Issuer URL of the deployment's own identity provider.

    One generic provider, not a list. An organisation runs one identity
    provider, and every endpoint is discovered from this URL, so naming the
    issuer is the whole of the wiring. Read at call time (rule #11).
    """
    raw = os.getenv("OIDC_ISSUER", "").strip()
    return raw.rstrip("/") or None


def oidc_client_id() -> str | None:
    raw = os.getenv("OIDC_CLIENT_ID", "").strip()
    return raw or None


def oidc_client_secret() -> str | None:
    # Stripped, unlike the other two provider secrets: this one is typically
    # mounted from a file, and a trailing newline reaches the provider as part
    # of the credential and comes back as an opaque invalid_client.
    raw = os.getenv("OIDC_CLIENT_SECRET", "").strip()
    return raw or None


def oidc_scopes() -> str:
    """Scopes requested at the authorisation endpoint.

    ``openid`` is mandatory and is added back if an operator drops it, since
    without it the provider is not doing OpenID Connect and the userinfo
    endpoint has no subject to return.
    """
    raw = os.getenv("OIDC_SCOPES", "").strip()
    scopes = raw.split() if raw else ["openid", "email", "profile"]
    if "openid" not in scopes:
        scopes.insert(0, "openid")
    return " ".join(scopes)


def oidc_groups_claim() -> str:
    """Userinfo claim listing the groups the person belongs to.

    Providers disagree on the name (``groups`` is common, some send ``roles``),
    and unlike the address there is no standard claim to insist on: nothing
    vouches for a group list, so reading a different name changes only which
    unvouched list is read. Empty disables mapping entirely.
    """
    raw = os.getenv("OIDC_GROUPS_CLAIM", "").strip()
    return raw or "groups"


def default_member_role() -> str | None:
    """The grade a deployment has chosen for people nobody graded, or None.

    Bulk registration rows that name no role, and auto-registration through
    the deployment's own identity provider, both consult this. One setting
    rather than one per surface, because a deployment that has decided what a
    new person may do has decided it once.

    ``None`` means no choice was made, and each caller keeps the grade it
    granted before this setting existed: ``developer`` for an account an
    administrator adds, and the personal-team ``team_admin`` for a first
    sign-in through a hosted provider. Collapsing those two into one fallback
    here would move somebody's grade on a deployment that never asked, which
    is the change this setting exists to let them make deliberately.

    ``super_admin`` is refused even if written. That grade administers the
    deployment, and a setting that hands it out on arrival would make the
    first person through the door an administrator of everybody else.
    """
    raw = os.getenv("DEFAULT_MEMBER_ROLE", "").strip().lower()
    if not raw:
        return None
    if raw in {"viewer", "developer", "group_admin"}:
        return raw
    # Set to something this does not recognise. Answering None here would send
    # both callers to their historical fallback, which is a higher grade than
    # whatever the operator was reaching for by writing the setting at all, and
    # nothing would say so. The floor is the safe reading of an unreadable
    # instruction.
    import structlog

    structlog.get_logger("config").warning(
        "config.default_member_role_unrecognised",
        env_var="DEFAULT_MEMBER_ROLE",
        value=raw,
        fell_back_to="viewer",
    )
    return "viewer"


def ticket_webhook_url() -> str | None:
    """Where to post an event worth raising a ticket for, or None.

    Unset, and off. Off means nothing is called: no request, no queued task,
    no log line saying a delivery was skipped. A deployment that has not
    written a URL should be indistinguishable from one built before this
    existed.

    Generic on purpose. The portal posts a structured event and the
    organisation's own adapter turns it into a ticket in whatever tracker they
    run, because the mapping from an event to a ticket is where organisations
    differ most: which project, which issue type, which fields are mandatory,
    who it is assigned to. Shipping an adapter for one tracker would serve one
    organisation and mislead the rest.
    """
    raw = os.getenv("TICKET_WEBHOOK_URL", "").strip()
    return raw or None


def ticket_webhook_token() -> str | None:
    """A bearer token sent with the post, or None.

    Separate from the URL so a token can be rotated without touching the
    endpoint, and so a URL that already carries a secret in its path (the
    shape most trackers hand out) needs no second one.
    """
    raw = os.getenv("TICKET_WEBHOOK_TOKEN", "").strip()
    return raw or None


def ticket_webhook_events() -> frozenset[str]:
    """Which event kinds are worth a ticket. Empty means all of them.

    A ticket is raised for work somebody has to do, and not everything the
    portal announces is that: a finished scan is worth a line in a channel and
    is not worth a ticket anybody will close. Deployments disagree about where
    that line sits, so the list is theirs to write.

    Empty meaning "all" matches the notification routing rules, where an
    absent condition matches everything. One convention across the settings
    that filter by kind is worth more than each one being separately
    defensible.
    """
    raw = os.getenv("TICKET_WEBHOOK_EVENTS", "").strip()
    if not raw:
        return frozenset()
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def audit_export_url() -> str | None:
    """Where to hand the audit trail as it accumulates, or None.

    Unset, and off. The audit API is unchanged either way: this adds a way to
    push the trail somewhere, and takes nothing away from the way an
    administrator reads it in the portal.

    The receiver is whatever the organisation collects logs with. The portal
    posts batches of the same rows the audit screen shows, with the same
    columns masked, and does not care what happens next.
    """
    raw = os.getenv("AUDIT_EXPORT_URL", "").strip()
    return raw or None


def audit_export_token() -> str | None:
    """A bearer token sent with each batch, or None."""
    raw = os.getenv("AUDIT_EXPORT_TOKEN", "").strip()
    return raw or None


def audit_export_batch_size() -> int:
    """Rows per post. Bounded so one run cannot build an unbounded body.

    Five hundred is the same order as the other paged reads in this codebase,
    and a deployment that has fallen a day behind catches up over several runs
    rather than in one request the receiver may refuse.
    """
    return _int_env("AUDIT_EXPORT_BATCH_SIZE", 500, minimum=1, maximum=5000)


def audit_export_lag_seconds() -> int:
    """How far behind now the export stays, in seconds, at the least.

    Not a throttle, and not the guarantee on its own. An audit row is
    stamped with ``now()``, the moment its transaction began, so a transaction
    that commits later can place a row behind a position the export has
    already passed. The export guards against that by never reading past the
    oldest transaction still open on the database, and by reading nothing
    while a transaction is open whose start it cannot see
    (``services.audit_export_service.collect_batch``). This margin keeps
    the collector's copy that far behind the present. Raising it costs a
    slightly older trail at the collector and nothing else.

    At least one second. A transaction's start time is taken before it is
    published to ``pg_stat_activity``, so for a moment a transaction can be
    open, dated, and not yet listed; a horizon a second behind the database
    clock cannot reach a transaction that was not yet listed at the read.
    """
    return _int_env("AUDIT_EXPORT_LAG_SECONDS", 30, minimum=1, maximum=3600)


def audit_log_retention_days() -> int:
    """Age (days) past which an already-exported audit row is purge-ready.

    W9 (concurrency-scaling-plan-2026-08-22.md §3.5). Ninety is the figure
    ``models.auth.AuditLog``'s own docstring has quoted since Phase 5
    ("Retention is 90 days"); this is the first code to read it.

    This value does NOT drive an automated DELETE. ``audit_logs`` is
    append-only at the database layer (migration 0012's BEFORE UPDATE/DELETE/
    TRUNCATE triggers) and the admin guide documents the only sanctioned purge
    as a manual, two-operator SQL session (a deliberate compliance control,
    not a gap). ``tasks.audit_log_retention`` uses this figure only to report
    how many rows are already exported (past the ``AUDIT_EXPORT_URL`` cursor)
    AND older than this window, so an operator knows when that session is
    due. See docs-site/docs/admin-guide/audit-log.md#retention.
    """
    return _int_env("AUDIT_LOG_RETENTION_DAYS", 90, minimum=0, maximum=3650)


def metrics_enabled() -> bool:
    """Whether the deployment publishes an operational metrics endpoint.

    Off by default, and off means the route does not exist rather than
    answering 403. A monitoring endpoint that announces itself to everybody
    who asks tells an outsider what this host is and who runs it, and a
    deployment that has not asked for a scrape target should not have one.

    What it publishes is a fixed list of aggregate counts, held to a shared
    fixture so a metric cannot be added without somebody deciding it is safe
    to publish. There is no free-form label carrying a project or a person's
    name in it, which is the way this kind of endpoint usually leaks.
    """
    return os.getenv("METRICS_ENABLED", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def metrics_token() -> str | None:
    """A bearer token a scraper must present, or None for an open endpoint.

    Optional because the usual deployment keeps the endpoint off the public
    ingress and lets the monitoring system reach it on the internal network,
    where a shared token adds a secret to rotate and nothing else. Set it when
    the endpoint is reachable from somewhere you do not control.

    Compared in constant time, so a wrong token cannot be found one character
    at a time by timing the refusals.
    """
    raw = os.getenv("METRICS_TOKEN", "").strip()
    return raw or None


def queue_backlog_metrics_enabled() -> bool:
    """Whether ``/metrics`` also publishes the broker-backlog series (M2).

    Off by default and independent of :func:`metrics_enabled`: turning the
    operational endpoint on does not by itself turn this series on too. The
    other series in that document read Postgres, which every request already
    pays for; this one opens a second connection to the broker and reads a
    live queue length from it, which is a different cost and a different
    failure mode (a broker hiccup should not be able to take a scrape down).
    A deployment opts into that trade explicitly.

    Concurrency plan 2026-08-22 §3.1 M2: with this off, the endpoint's
    behaviour is exactly what it was before this series existed.
    """
    return os.getenv("QUEUE_BACKLOG_METRICS_ENABLED", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def queue_backlog_alert_enabled() -> bool:
    """Whether the beat sweep that turns a stuck queue into an alert runs (S6).

    concurrency-scaling-plan-2026-08-22.md §3.2/§4 (S6): principle 4 says a
    Compose deployment gets no autoscaler, only a capacity formula and a
    signal that it has been exceeded. This is that signal's on/off switch,
    off by default like every new toggle this plan opens (principle 5).

    HARD dependency on :func:`queue_backlog_metrics_enabled` (M2): the sweep
    reads the same broker LLEN this flag's sibling publishes to ``/metrics``,
    just without going through the HTTP endpoint. Turning this on while M2's
    switch is off does not raise - the beat task logs a WARNING and skips,
    every tick, until the operator turns M2's switch on too (see
    ``tasks.queue_backlog_alert``'s module docstring for the full contract).
    That "never crash a beat task" convention is the same one
    ``tasks.vuln_sla_sweep`` and ``tasks.trivy_db_refresh`` already use.
    """
    return os.getenv("QUEUE_BACKLOG_ALERT_ENABLED", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def queue_backlog_alert_scan_queue_threshold() -> int:
    """Messages waiting on ``trustedoss.scan`` before it counts as backlogged.

    S3 split the single Celery queue into a scan queue and a default queue
    (concurrency-scaling-plan-2026-08-22.md §3.2 S3), and §3.2's own S6 row
    says the two need different thresholds because their normal wait time is
    a different order of magnitude: a scan slot is busy for tens of minutes
    (``scan_hard_time_limit_seconds()`` defaults to 3900s), so a handful of
    messages queued behind it is ordinary, not an incident.

    Default 10. At the smallest documented shape (prod compose defaults:
    ``WORKER_REPLICAS=1`` x ``CELERY_CONCURRENCY=2`` = 2 scan slots, §1.1's
    ``S x 60 / M`` at a 20-minute average scan), 10 queued scans is already
    ~100 minutes of backlog ahead of the newest arrival - worth paging on,
    not a normal Tuesday.

    Read at call time (CLAUDE.md core rule #11). Clamped to a non-negative
    integer; junk or a negative value falls back to the default.
    """
    return _int_env("QUEUE_BACKLOG_ALERT_SCAN_QUEUE_THRESHOLD", 10, minimum=0)


def queue_backlog_alert_default_queue_threshold() -> int:
    """Messages waiting on ``trustedoss.default`` before it counts as backlogged.

    The default queue carries short, frequent work (notifications, backups,
    audit export, catalog-refresh beats - see S3's queue split) that a
    healthy deployment clears in seconds, so its normal backlog runs much
    higher than the scan queue's before it means anything: dozens of
    beat-fired tasks can land in the same second and drain just as fast.

    Default 100 - an order of magnitude above the scan queue's default,
    reflecting that difference in scale rather than a shared number picked
    once and reused. Read at call time (CLAUDE.md core rule #11). Clamped to
    a non-negative integer.
    """
    return _int_env("QUEUE_BACKLOG_ALERT_DEFAULT_QUEUE_THRESHOLD", 100, minimum=0)


def queue_backlog_alert_security_check_queue_threshold() -> int:
    """Messages waiting on ``trustedoss.security_check`` before it counts as
    backlogged. One worker process takes them one at a time. Clamped to a
    non-negative integer.
    """
    return _int_env("QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD", 50, minimum=0)


def queue_backlog_alert_sustain_seconds() -> int:
    """How long a queue must stay over its threshold before it pages anybody.

    A momentary spike (a burst of webhook-triggered scans landing on the same
    beat tick) is not an incident; a queue that is STILL over threshold this
    many seconds after it first crossed is. This is the "지속" (sustained) half
    of the plan's S6 row - the beat sweep tracks a per-queue breach-start
    timestamp in Redis and only alerts once the gap between that timestamp and
    now reaches this value (``tasks.queue_backlog_alert._evaluate``).

    Default 600 (10 minutes) - long enough that the sweep's own 5-minute beat
    cadence (``tasks.celery_app``) samples the breach at least twice before
    alerting, so a single missed tick cannot manufacture a false page. Read at
    call time (CLAUDE.md core rule #11). Clamped to a positive integer.
    """
    return _int_env("QUEUE_BACKLOG_ALERT_SUSTAIN_SECONDS", 600, minimum=1)


def queue_backlog_alert_cooldown_seconds() -> int:
    """Minimum gap between two alerts for the SAME queue while still breached.

    Without this, a queue stuck over threshold for three hours re-alerts
    every 5-minute beat tick - 36 pages for one incident. The sweep records
    when it last alerted (Redis, same per-queue state as the sustain window)
    and skips a queue that is still within this cooldown of its last alert,
    even if it never dropped below threshold in between. Once the cooldown
    elapses, a still-breached queue alerts again - this is a repeat reminder,
    not a one-shot notice, because an incident that outlives the cooldown is
    exactly the kind an operator wants re-paged about.

    Default 3600 (1 hour). Read at call time (CLAUDE.md core rule #11).
    Clamped to a positive integer.
    """
    return _int_env("QUEUE_BACKLOG_ALERT_COOLDOWN_SECONDS", 3600, minimum=1)


def scan_queue_slot_count() -> int:
    """How many scan-queue Celery slots this deployment runs (S7 wait estimate).

    concurrency-scaling-plan-2026-08-22.md S7: the 429 a caller gets from the
    per-team concurrency cap (``ConcurrentScanLimitExceeded``) may carry an
    ``estimated_wait_seconds`` extension, computed from S1.1's formula
    ``floor(backlog / S) x M``. ``S`` is this value.

    The backend process cannot observe the live worker count itself - workers
    are separate Celery processes/containers started by Compose's
    ``--scale worker-scan=N`` or Helm's ``worker.scan.replicaCount``, neither
    of which this process can introspect (the same gap W1/W2 already noted
    for uvicorn worker counts). So this is an operator-set hint, the same
    shape as ``conn_budget_worker_replicas()`` (W2): a deployment's install
    docs must set it to ``WORKER_REPLICAS x CELERY_CONCURRENCY`` (Compose) or
    ``worker.scan.replicaCount x worker.scan.concurrency`` (Helm) for the
    estimate to be accurate.

    A wrong value only produces a wrong ESTIMATE - it never changes the 429
    decision itself (the concurrency cap check does not read this at all) and
    it never appears in a log a security reviewer would read as an
    authorization signal.

    Default 2, matching the Compose prod default (``WORKER_REPLICAS=1`` x
    ``CELERY_CONCURRENCY=2``, the same default S1.1's own example computation
    and ``queue_backlog_alert_scan_queue_threshold()`` use). Read at call time
    (CLAUDE.md core rule #11). Clamped to at least 1 - zero slots can never
    produce a finite estimate.
    """
    return _int_env("SCAN_QUEUE_SLOT_COUNT", 2, minimum=1)


def scan_average_duration_seconds() -> int:
    """Average scan-slot occupancy time, used only for the S7 wait estimate.

    This is deliberately NOT the same value as ``scan_soft_time_limit_seconds()``
    / ``scan_hard_time_limit_seconds()`` - those are worst-case ceilings a
    pathological scan may reach, while this is the typical case S1.1's
    ``S x 60 / M`` throughput formula needs to turn a queue backlog into a wait
    estimate. Using the hard limit here would make every estimate report
    "up to 65 minutes", which is technically not wrong and practically
    useless.

    Default 1200 (20 minutes) - the same M value S1.1 uses throughout the
    plan document's own worked examples. Read at call time (CLAUDE.md core
    rule #11). Clamped to at least 60 seconds.
    """
    return _int_env("SCAN_AVERAGE_DURATION_SECONDS", 1200, minimum=60)


def webhook_capacity_retry_enabled() -> bool:
    """Whether a webhook skipped for team-capacity/disk-full gets an automatic
    retry (S7, concurrency-scaling-plan-2026-08-22.md S3.2/S4).

    Before S7, ``services.scan_service.capacity_guard_reason`` turning away a
    webhook-triggered scan was permanent until an operator noticed and
    manually resent the delivery from the Git host's UI (S1.1: "재시도 큐가
    없어 운영자가 훅을 다시 보내야 복구된다" - the plan's own words for the
    most painful of the three capacity-exhaustion branches). This toggle
    turns that silent, permanent drop into a bounded, backed-off retry
    (``tasks.webhook_capacity_retry``) that gives up and stamps
    ``capacity_retry_exhausted`` (still superseded by a later manual
    redelivery, same as today) if capacity never frees up.

    Unlike every OTHER toggle this plan opens (principle 5: "새로 여는 토글은
    꺼짐으로 시작한다"), this one defaults to TRUE. Principle 5 protects
    against a new toggle silently changing behaviour or adding cost a
    deployment did not ask for - M2's broker round trip, S6's alert traffic,
    W6's cache. This toggle's OFF state is not "unchanged": it is the
    defect S1.1 names outright, a delivery that never recovers without a
    human noticing and resending it. Turning it on only ever improves the
    outcome for a delivery that was already being dropped; there is no
    "preserve current behaviour" argument for a behaviour this plan
    identifies as the bug. The retry itself is bounded (a fixed attempt
    count with an exponential backoff, see ``tasks.webhook_capacity_retry``)
    so leaving it on adds no unbounded cost. Operators who run their own
    webhook redelivery tooling and do not want the two to race can still
    turn it off.

    Read at call time (CLAUDE.md core rule #11).
    """
    return os.getenv("WEBHOOK_CAPACITY_RETRY_ENABLED", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def permission_cache_ttl_seconds() -> int:
    """How long a resolved principal may be reused before it is read again.

    Zero, and off, unless a deployment says otherwise. Since A3
    (concurrency-scaling-plan-2026-08-22.md §3.3) folded the user query and
    the memberships query into one (``joinedload`` on
    ``_load_current_user``), an authenticated read costs 5 statements
    measured, of which principal resolution is 1. Caching that principal
    removes at most that 1 statement, roughly 20% of the request's SQL,
    which is the ceiling on what this setting can save. What makes it
    dangerous is that the answer is somebody's permissions, and a stale one
    keeps a demoted person at their old grade or a deactivated one signed in.

    So the number is the contract: whatever is written here is the longest a
    revocation can take to be felt, and the tests pin exactly that. An
    operator choosing a value is choosing how long they are willing to wait
    for "you are no longer an administrator" to be true.

    Off rather than a small positive default, because a deployment that has
    not thought about that trade has not agreed to it, and the cost this saves
    is one an installation only feels at a scale it can measure. Turn it on
    only when three things hold together: the authenticated-read p95 is over
    target, the connection pool (``DB_POOL_SIZE``, ``DB_MAX_OVERFLOW``) is
    already sized to the deployment, and the organisation has accepted a
    revocation-delay ceiling as policy. If any one of the three is not true,
    this stays at 0.
    """
    raw = os.getenv("PERMISSION_CACHE_TTL_SECONDS", "").strip()
    if not raw:
        return 0
    try:
        seconds = int(raw)
    except ValueError:
        import structlog

        structlog.get_logger("config").warning(
            "config.permission_cache_ttl_invalid",
            env_var="PERMISSION_CACHE_TTL_SECONDS",
            value=raw,
            fell_back_to=0,
        )
        return 0
    if seconds <= 0:
        return 0
    # An upper bound as well as a lower one. A cache measured in hours is not
    # a cache, it is a second copy of the permission model that nobody
    # updates, and the operator who wrote it will not remember it when they
    # deactivate somebody.
    return min(seconds, _PERMISSION_CACHE_TTL_MAX)


#: The longest lifetime this accepts, in seconds. Five minutes: long enough
#: that a busy deployment stops re-reading the same rows, short enough that a
#: revocation is felt inside the window an operator will sit and watch.
_PERMISSION_CACHE_TTL_MAX = 300


def self_registration_enabled() -> bool:
    """Whether anybody may create their own account at the sign-up form.

    On by default, because that form is how the hosted signup works and
    turning it off would break it.

    It exists next to ``auto_register_enabled`` because the two are one
    question asked at two doors, and closing one alone closes nothing: with
    auto-registration off but this on, somebody signs up under their work
    address, then signs in through the company provider, and the callback
    links the identity to the account they just made for themselves. They end
    up holding exactly the account the other setting was withholding. An
    enterprise deployment turns both off.
    """
    return os.getenv("AUTH_SELF_REGISTRATION", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def auto_register_enabled() -> bool:
    """Whether an unknown person who authenticates becomes a user.

    Off by default, and scoped to the deployment's own identity provider. The
    hosted providers keep creating accounts on first sign-in because that is
    what a demo signup is; an enterprise that points the portal at its own
    directory is in the opposite position, where everybody in the company can
    authenticate and only some of them are meant to have a portal account.

    Off means an unknown person is refused rather than silently created, and
    an administrator adds them (one at a time or in bulk). It is not a
    security boundary on its own: whoever can authenticate could be added by
    an administrator anyway. It is the difference between a roster somebody
    maintains and one that grows by itself.

    Closing the roster takes this and ``AUTH_SELF_REGISTRATION`` together. See
    that setting for why one alone closes nothing.
    """
    return os.getenv("AUTH_AUTO_REGISTER", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def oidc_group_role_map() -> dict[str, str]:
    """Group to grade, as ``group:grade`` pairs separated by commas.

    Unset means every arriving person gets the floor, which is the safe
    reading: a deployment that has not said what a group means has not said
    that it means privilege.

    ``super_admin`` is refused here even if written. That grade administers the
    whole deployment, and honouring it would mean anyone who can create a group
    in the identity provider can mint a portal administrator. It stays a
    decision an existing administrator makes in the portal.
    """
    raw = os.getenv("OIDC_GROUP_ROLE_MAP", "").strip()
    if not raw:
        return {}
    mapping: dict[str, str] = {}
    for pair in raw.split(","):
        group, _, grade = pair.partition(":")
        group = group.strip()
        grade = grade.strip()
        if not group:
            continue
        if grade not in {"viewer", "developer", "group_admin"}:
            # Same reasoning as default_member_role()'s unrecognised branch:
            # dropping the pair silently would demote whoever is in this
            # group to the floor on their next sign-in with nothing in the
            # log to say why. A stale pre-rename value (e.g. "team_admin",
            # from before the group_admin role rename) is exactly the case
            # this is for.
            import structlog

            structlog.get_logger("config").warning(
                "config.oidc_group_role_map_unrecognised",
                env_var="OIDC_GROUP_ROLE_MAP",
                group=group,
                value=grade,
            )
            continue
        mapping[group] = grade
    return mapping


def oauth_state_ttl_seconds() -> int:
    """Lifetime of the signed OAuth ``state`` JWT (CSRF guard).

    Five minutes is the OAuth 2.0 RFC 6749 §10.12 recommendation and is
    plenty for a normal browser round-trip from /authorize → consent →
    /callback. Tighter than the access-token TTL because the only
    legitimate consumer is the redirect within the same browser session.
    """
    return int(os.getenv("OAUTH_STATE_TTL_SECONDS", "300"))


def oauth_http_timeout_seconds() -> float:
    """HTTP timeout for outbound calls to OAuth provider APIs.

    GitHub and Google are normally <500ms; we use a 10s timeout so a
    transient slow-DNS / slow-TLS situation does not crash the callback.
    The user already paid the consent step, so retrying via "click sign
    in again" is acceptable on timeout.
    """
    return float(os.getenv("OAUTH_HTTP_TIMEOUT_SECONDS", "10"))


def oauth_login_redirect_default() -> str:
    """Where the SPA lands after a successful OAuth callback.

    Used as the fallback when the caller does not supply ``redirect_after``.
    Mirrors :func:`password_reset_base_url` for the dev Vite server default.
    """
    return (
        os.getenv("OAUTH_LOGIN_REDIRECT_DEFAULT", "http://localhost:5173/").rstrip("/")
        or "http://localhost:5173"
    )


def oauth_login_redirect_failure() -> str:
    """Where the SPA lands when the OAuth callback fails.

    Receives ``?error=oauth_failed`` (or a more specific error code) so the
    UI can render an actionable message. Defaults to the SPA's /login route.
    """
    return os.getenv(
        "OAUTH_LOGIN_REDIRECT_FAILURE",
        "http://localhost:5173/login",
    ).rstrip("/")


# ---------------------------------------------------------------------------
# v2.2-b1 — GitHub App credential storage + token minting.
#
# Every accessor reads ``os.getenv`` at call time (CLAUDE.md core rule #11) so
# an operator (or GitHub Enterprise Server deployment) can point the App-token
# exchange at a non-public API host without a rebuild.
# ---------------------------------------------------------------------------


class GitHubAppConfigError(RuntimeError):
    """Raised when a GitHub-App-related config value is unsafe / malformed.

    Surfaced at the call boundary (e.g. :func:`github_api_url`) rather than at
    import time so CLAUDE.md core rule #11 (runtime ``os.getenv``) still holds:
    a misconfigured deployment fails the first time it tries to reach GitHub,
    with a clear operator-actionable message and NO secret material echoed.
    """


def _is_internal_host(host: str) -> bool:
    """Return True if ``host`` resolves to an obviously-internal target.

    SSRF guard for the prod App-token exchange: blocks loopback, link-local
    (incl. the cloud metadata IP ``169.254.169.254``), and RFC-1918 private
    ranges when the value is an IP literal, plus the literal ``localhost`` and
    bare single-label hostnames. We do NOT perform DNS resolution here (that
    would be a TOCTOU + a network call at config time); this is a cheap,
    fail-fast literal screen, not a substitute for egress network policy.
    """
    host = host.strip().lower()
    if host == "" or host == "localhost" or host.endswith(".localhost"):
        return True
    # Strip IPv6 brackets if present (urlparse leaves them on for [::1]).
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        # Not an IP literal. Block obvious single-label internal names ("vault",
        # "metadata") — anything without a dot is not a public FQDN.
        return "." not in host
    # IP literal: block loopback (127/8, ::1), link-local (169.254/16, fe80::/10
    # — covers the cloud metadata endpoint), and RFC-1918 private ranges.
    return ip.is_loopback or ip.is_link_local or ip.is_private


def github_api_url() -> str:
    """Base URL for the GitHub REST API (no trailing slash).

    Defaults to the public ``https://api.github.com``. GitHub Enterprise Server
    deployments override this with ``https://<host>/api/v3``. Used by
    ``services.github_app_service.mint_installation_token`` to exchange the
    short-lived App JWT for an installation access token.

    SSRF / cleartext guard (prod only): when ``app_env() == "prod"`` the value
    MUST be ``https://`` and MUST NOT point at an internal host (loopback,
    link-local incl. the ``169.254.169.254`` metadata IP, or RFC-1918 private
    ranges). A violation raises :class:`GitHubAppConfigError` so a misconfigured
    prod deployment cannot silently send the App JWT over cleartext or to an
    attacker-controlled / metadata host. In non-prod (dev / CI / local GHES)
    any scheme and host is allowed so tests and on-box GitHub Enterprise work.
    """
    value = os.getenv("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    if app_env() != "prod":
        return value

    parsed = urlparse(value)
    if parsed.scheme != "https":
        raise GitHubAppConfigError(
            "GITHUB_API_URL must use the https:// scheme in production "
            "(the App JWT must never traverse cleartext)"
        )
    host = parsed.hostname or ""
    if _is_internal_host(host):
        raise GitHubAppConfigError(
            "GITHUB_API_URL must not point at an internal host (loopback, "
            "link-local/metadata, or RFC-1918 private range) in production"
        )
    return value


def github_app_token_http_timeout_seconds() -> float:
    """HTTP timeout (seconds) for the App-token exchange call.

    The installation-token exchange is a single small POST; GitHub normally
    answers in <1s. 10s tolerates a transient slow-TLS / slow-DNS hop without
    hanging the request indefinitely.
    """
    return float(os.getenv("GITHUB_APP_TOKEN_HTTP_TIMEOUT_SECONDS", "10"))


def validate_cors_origins(origins: list[str], *, env: str) -> None:
    """
    H-3 (security review blocker): CORS bootstrap guard.

    - `*` is incompatible with `allow_credentials=True` (browsers reject the
      combination), so we reject it outright before the middleware sees it.
    - Production must use https:// — plain http:// origins in prod are a
      configuration mistake worth failing fast on.

    Called from main.py during app construction so a misconfiguration crashes
    boot instead of silently exposing a permissive policy.
    """
    if "*" in origins:
        raise RuntimeError("CORS allow_origins='*' is incompatible with allow_credentials=True")
    if env == "prod":
        bad = [o for o in origins if o.startswith("http://")]
        if bad:
            raise RuntimeError(f"Production CORS origins must use https:// (offenders: {bad})")


# ---------------------------------------------------------------------------
# feat/demo-sandbox-scan (security review finding) — boot-time safe-limit guard.
#
# The public-demo sandbox carve-out (DEMO_ALLOW_SANDBOX_SCANS) opens a public
# write surface: an anonymous visitor can run a live source scan and ingest an
# SBOM against the seeded "Demo Sandbox" project. What keeps that surface small
# and safe is a SET OF SEPARATE env knobs (input size, per-team concurrency,
# scancode off) applied by the docker-compose.demo.yml overlay / the demo env —
# NOT the carve-out flag itself. M-1: because the flag and the bounds are
# decoupled, an operator who sets DEMO_ALLOW_SANDBOX_SCANS=true WITHOUT layering
# the overlay would silently run the sandbox with PRODUCTION defaults (512 MiB
# source download, per-team concurrency 10, scancode on, 32 MiB / 50k-component
# SBOM ingest) — a much larger public surface than intended.
#
# We refuse to couple the flag to the knobs implicitly (that would surprise an
# operator who deliberately retuned one value); instead we FAIL THE BOOT when the
# flag is on but any safe ceiling is not actually in effect. Production (flag off)
# and the plain read-only demo (flag off) are unaffected — the check is a no-op.
# ---------------------------------------------------------------------------

_DEMO_SANDBOX_MAX_SOURCE_DOWNLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB
_DEMO_SANDBOX_MAX_CONCURRENCY = 2
_DEMO_SANDBOX_MAX_SBOM_INGEST_BYTES = 10 * 1024 * 1024  # 10 MiB
_DEMO_SANDBOX_MAX_SBOM_COMPONENTS = 5000


def validate_demo_sandbox_limits() -> None:
    """Fail-fast when the demo sandbox carve-out is on without its safe bounds.

    security review finding. No-op unless ``demo_allow_sandbox_scans()`` is true;
    then every safe ceiling below MUST already be in effect (via the demo env /
    docker-compose.demo.yml overlay) or the process refuses to start with a
    ``RuntimeError``. Every value is read at call time through the existing
    accessors (CLAUDE.md core rule #11) so it reflects the LIVE env, not an
    import-time snapshot. Called from ``main.py``'s lifespan startup alongside
    ``secret_key()``.

    Ceilings (overlay values):
      * ``scan_source_raw_download_max_bytes()`` ≤ 10 MiB
      * ``scan_concurrency_cap_per_team()`` in ``[1, 2]`` — note a value ≤ 0 is
        the "unlimited" sentinel (:func:`scan_concurrency_cap_per_team` disables
        the cap on 0/negative), which is the OPPOSITE of a bound, so it is a
        violation here even though it is numerically ≤ 2.
      * ``scancode_enabled()`` is ``False``
      * ``sbom_ingest_max_bytes()`` ≤ 10 MiB
      * ``sbom_ingest_max_components()`` ≤ 5000
    """
    if not demo_allow_sandbox_scans():
        return

    violations: list[str] = []

    raw_dl = scan_source_raw_download_max_bytes()
    if raw_dl > _DEMO_SANDBOX_MAX_SOURCE_DOWNLOAD_BYTES:
        violations.append(
            f"SCAN_SOURCE_RAW_DOWNLOAD_MAX_BYTES={raw_dl} > "
            f"{_DEMO_SANDBOX_MAX_SOURCE_DOWNLOAD_BYTES}"
        )

    cap = scan_concurrency_cap_per_team()
    # A cap ≤ 0 disables the per-team limit entirely (unlimited concurrency) —
    # unsafe for a public sandbox, so reject it alongside an over-ceiling value.
    if cap < 1 or cap > _DEMO_SANDBOX_MAX_CONCURRENCY:
        violations.append(
            f"SCAN_CONCURRENCY_CAP_PER_TEAM={cap} not in "
            f"[1, {_DEMO_SANDBOX_MAX_CONCURRENCY}] "
            "(≤0 means unlimited — set 1 for the demo)"
        )

    if scancode_enabled():
        violations.append("SCANCODE_ENABLED must be false (scancode disabled) in the demo sandbox")

    ingest_bytes = sbom_ingest_max_bytes()
    if ingest_bytes > _DEMO_SANDBOX_MAX_SBOM_INGEST_BYTES:
        violations.append(
            f"SBOM_INGEST_MAX_BYTES={ingest_bytes} > {_DEMO_SANDBOX_MAX_SBOM_INGEST_BYTES}"
        )

    ingest_components = sbom_ingest_max_components()
    if ingest_components > _DEMO_SANDBOX_MAX_SBOM_COMPONENTS:
        violations.append(
            f"SBOM_INGEST_MAX_COMPONENTS={ingest_components} > "
            f"{_DEMO_SANDBOX_MAX_SBOM_COMPONENTS}"
        )

    if violations:
        raise RuntimeError(
            "DEMO_ALLOW_SANDBOX_SCANS is on but safe limits are not applied — "
            "layer docker-compose.demo.yml / set the demo env. Violations: " + "; ".join(violations)
        )


# ---------------------------------------------------------------------------
# Group-hierarchy rollout, Phase 2 PR 2-A: cascade feature flag
# ---------------------------------------------------------------------------


def group_cascade_enabled() -> bool:
    """The single switch for the whole group-hierarchy permission cascade.

    On (default as of Phase 5): a group's effective role inherits from its
    nearest ancestor with a direct membership (a demotion at a child
    overrides a promotion at a parent, sibling groups are never consulted),
    and the accessible set widens to each membership group's whole subtree.
    ``services.group_service`` walks ``path`` (migrations 0090/0091) to do
    both. PR 2-C wired this into ``core/authz.py``'s ``team_scope_filter``
    (every list/fan-out read: dashboard, search, inventory, scan/project/
    license-policy/component-approval lists, and more) and into
    ``can_access_group``. PR 2-D wired ``assert_team_access`` (the async
    wrapper around ``can_access_group`` that roughly 22 service/API modules
    use for their single-resource gate) in too, closing the list/detail
    parity gap the PR 2-C security review flagged as High (a
    cascade-visible list item that still 403'd on open).

    Off: every permission check stays exactly as flat as it was before
    ``parent_group_id`` / ``path`` existed. A group's effective role is its
    own direct membership only, and the accessible set is direct
    memberships only, regardless of any ``parent_group_id`` a group carries.

    This defaulted to ``false`` through Phase 4: turning it on required a
    way to fix a group placed under the wrong parent, and nothing could yet
    move a group or create one nested under another. Phase 5's
    ``reparent`` / ``create_subgroup`` and their admin UI close that gap, so
    the default flips to ``true`` here. An operator who wants the flat,
    pre-Phase-5 behaviour sets ``GROUP_CASCADE_ENABLED=false`` explicitly.
    ``tests/integration/test_group_cascade_wiring.py`` and the list-vs-detail
    parity guard alongside it are what a future change to this flag's
    rollout plan should re-run first.

    Read at call time (CLAUDE.md core rule #11), not cached at import: an
    operator can flip it without a rebuild, and every accessor in this
    module already follows that rule.
    """
    return os.getenv("GROUP_CASCADE_ENABLED", "true").lower() == "true"
