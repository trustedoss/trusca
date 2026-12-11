# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Request-scoped middlewares.

RequestIDMiddleware:
- Reads inbound `X-Request-ID` header (any client/proxy can supply one) or
  generates a new UUIDv4 when absent.
- Binds the id into structlog contextvars so every log line emitted while
  handling the request carries it automatically.
- Echoes the id back via `X-Request-ID` response header so log correlation
  works end-to-end.

AuditContextMiddleware:
- Captures request_id, ip, and user_agent into the audit ContextVar so the
  SQLAlchemy `before_flush` listener (core.audit) can attach them to every
  AuditLog row. The `user_id` slot is filled later by
  `get_current_user`/`get_optional_current_user` once the bearer token is
  resolved.

SecurityHeadersMiddleware:
- Attaches a baseline set of hardening headers (`X-Content-Type-Options`,
  `Referrer-Policy`, `X-Frame-Options`) to every HTTP response, including
  4xx/5xx error responses and CORS pre-flight. CSP is *not* set here because
  the only HTML surface served by FastAPI is the OpenAPI `/docs` page (and
  the Vite dev server in development) which both rely on inline scripts —
  CSP for that surface is a separate hardening PR.

All middlewares are pure ASGI (not BaseHTTPMiddleware) so exceptions raised
inside route handlers propagate cleanly to Starlette's ServerErrorMiddleware
and our RFC 7807 handlers.
"""

from __future__ import annotations

import posixpath
import re
import time
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

import structlog
from structlog.contextvars import bind_contextvars, clear_contextvars

from core.audit import audit_context
from core.config import demo_allow_sandbox_scans, demo_read_only

REQUEST_ID_HEADER = "x-request-id"
REQUEST_ID_HEADER_BYTES = REQUEST_ID_HEADER.encode("latin-1")
USER_AGENT_HEADER_BYTES = b"user-agent"
X_FORWARDED_FOR_HEADER_BYTES = b"x-forwarded-for"

# Loose ASGI shapes: keys are protocol-defined but values mix str/int/bytes/
# lists. We rely on runtime checks rather than encoding the union here.
Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]


class RequestIDMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _extract_request_id(scope) or str(uuid.uuid4())

        # H-3: surface the resolved id (including a server-generated one) to the
        # inner middlewares by writing it back into scope["headers"].
        # AuditContextMiddleware reads request_id from the scope headers; without
        # this, a request with no inbound X-Request-ID got a fresh uuid here that
        # never reached the audit context, so every audit row's request_id was
        # null and could not be correlated with the X-Request-ID response header.
        scope["headers"] = [
            (k, v)
            for k, v in (scope.get("headers") or [])
            if k.lower() != REQUEST_ID_HEADER_BYTES
        ] + [(REQUEST_ID_HEADER_BYTES, request_id.encode("latin-1"))]

        clear_contextvars()
        bind_contextvars(
            request_id=request_id,
            method=scope.get("method"),
            path=scope.get("path"),
        )

        log = structlog.get_logger("http")
        started = time.perf_counter()
        status_holder: dict[str, int] = {"status": 500}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message.get("status", 500))
                headers = list(message.get("headers") or [])
                headers = [(k, v) for k, v in headers if k.lower() != REQUEST_ID_HEADER_BYTES]
                headers.append((REQUEST_ID_HEADER_BYTES, request_id.encode("latin-1")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration_ms = (time.perf_counter() - started) * 1000.0
            log.info(
                "request_completed",
                status_code=status_holder["status"],
                duration_ms=round(duration_ms, 2),
            )
            clear_contextvars()


def _extract_request_id(scope: Scope) -> str | None:
    headers: list[tuple[bytes, bytes]] = scope.get("headers", []) or []
    for key, value in headers:
        if key.lower() == REQUEST_ID_HEADER_BYTES:
            try:
                return value.decode("latin-1")
            except UnicodeDecodeError:
                return None
    return None


def _extract_header(scope: Scope, target: bytes) -> str | None:
    headers: list[tuple[bytes, bytes]] = scope.get("headers", []) or []
    for key, value in headers:
        if key.lower() == target:
            try:
                return value.decode("latin-1")
            except UnicodeDecodeError:
                return None
    return None


def _extract_client_ip(scope: Scope) -> str | None:
    """
    Resolve the caller's IP. Prefer X-Forwarded-For (first hop) so reverse
    proxies in front of FastAPI work; fall back to the ASGI client tuple.
    """
    fwd = _extract_header(scope, X_FORWARDED_FOR_HEADER_BYTES)
    if fwd:
        # XFF is a comma-separated list — the leftmost is the original client.
        return fwd.split(",", 1)[0].strip() or None
    client = scope.get("client")
    if isinstance(client, tuple | list) and client:
        host = client[0]
        return str(host) if host else None
    return None


_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
)


class SecurityHeadersMiddleware:
    """Append baseline hardening headers to every HTTP response.

    Idempotent: if the route handler already emitted any of these headers,
    the existing value wins (we never duplicate or override). This keeps the
    middleware safe to install alongside future per-route overrides.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                existing = {k.lower() for k, _ in headers}
                for name, value in _SECURITY_HEADERS:
                    if name not in existing:
                        headers.append((name, value))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class AuditContextMiddleware:
    """
    Bind request_id / ip / user_agent into the audit ContextVar.

    Runs after RequestIDMiddleware so we can read the same request_id the logs
    use. The `user_id` slot is filled later by `get_current_user`.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _extract_request_id(scope)
        ip = _extract_client_ip(scope)
        user_agent = _extract_header(scope, USER_AGENT_HEADER_BYTES)

        token = audit_context.set(
            {
                "request_id": request_id,
                "ip": ip,
                "user_agent": user_agent,
                "user_id": None,
                "team_id": None,
            }
        )
        try:
            await self.app(scope, receive, send)
        finally:
            audit_context.reset(token)


# ---------------------------------------------------------------------------
# v2.1 Track B (B5) — DEMO_READ_ONLY guard.
#
# Core SECURITY boundary. When DEMO_READ_ONLY is on (the public live demo), the
# instance must serve reads but reject every mutation. We enforce this in ONE
# place (this middleware) instead of sprinkling per-endpoint guards, so a new
# router added later cannot silently escape the policy — the middleware sees the
# raw ASGI scope for *every* HTTP request before any router/dependency runs.
#
# Design (allow-list, fail-closed):
#   * "safe" HTTP methods (GET / HEAD / OPTIONS) always pass — they cannot
#     mutate state, and OPTIONS must pass so CORS preflight keeps working.
#   * every OTHER method (POST / PUT / PATCH / DELETE, plus any exotic verb) is
#     BLOCKED by default. We only let a request through if its *normalized* path
#     is on a tiny, explicit allow-list of auth flows the demo still needs
#     (login / refresh / logout). This is deliberately a deny-by-default policy:
#     adding a new mutating endpoint requires no change here and is blocked
#     automatically, which is the safe direction for a public demo.
#   * WebSocket upgrades (scope["type"] == "websocket") are *not* a mutation
#     surface we expose for writes — the only ws route streams read-only scan
#     progress — but to be safe we let the upgrade through unchanged (a ws
#     connection cannot POST/PUT; any server-side mutation would itself be an
#     HTTP call that this middleware already gates). Non-http/ws scopes
#     (lifespan) pass through untouched.
#
# Bypass hardening:
#   * The path is normalized with posixpath.normpath after collapsing '\' to '/'
#     and percent-decoding is NOT relied upon (the ASGI scope path is already
#     percent-decoded by the server). normpath resolves '.'/'..' segments so a
#     traversal like '/v1/projects/../auth/login' cannot smuggle a write path
#     onto the allow-list, and an attempt like '/auth/login/../../v1/projects'
#     collapses to a NON-allow-listed path and is blocked.
#   * Method comparison is case-insensitive (HTTP methods are case-sensitive per
#     RFC 7231, but we upper-case defensively so a server that forwards a
#     lower-case verb cannot dodge the check).
#   * Trailing slashes are stripped before the allow-list comparison so
#     '/auth/login/' and '/auth/login' are treated identically.
# ---------------------------------------------------------------------------

_SAFE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

# Exact (METHOD, normalized-path) pairs for the auth flows a read-only demo must
# still permit. We key on the method too (not the path alone) so an exotic verb
# such as ``CONNECT /auth/login`` cannot ride the allow-list — every real auth
# write is a POST. Registration / password-reset / password-change are
# intentionally OMITTED: a public read-only demo uses pre-seeded shared
# accounts, so allowing self-registration or password mutation would let a
# visitor change demo state.
_DEMO_WRITE_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/login"),
        ("POST", "/auth/refresh"),
        ("POST", "/auth/logout"),
    }
)

_DEMO_READ_ONLY_TYPE = "urn:trustedoss:problem:demo-read-only"


# ---------------------------------------------------------------------------
# feat/demo-sandbox-scan — PUBLIC-DEMO OPT-IN CARVE-OUT (security review target).
#
# When DEMO_READ_ONLY is on AND demo_allow_sandbox_scans() is on, the read-only
# demo additionally permits EXACTLY the two scan-ingest write path families so a
# visitor can drive a bounded (≤10 MiB) live scan / SBOM upload against the
# seeded "Demo Sandbox" project. This is a DELIBERATELY minimal widening:
#   * only these two path families,
#   * POST only (keyed on method, like the auth allow-list),
#   * and ONLY when the SECOND opt-in flag (demo_allow_sandbox_scans) is set.
# With that flag OFF (the default) the demo behaves 100% as before — fully
# locked — so an operator must consciously opt in to expose any write surface.
#
# Bypass hardening: the patterns are matched against the ALREADY-NORMALIZED path
# (via _normalize_path) so a traversal such as
# '/v1/projects/x/scans/../../admin/foo' collapses to '/v1/projects/admin/foo'
# BEFORE the regex runs and therefore does NOT match — it cannot smuggle a write
# onto a non-sandbox surface. Each pattern is anchored (^...$) and uses [^/]+ for
# the project-id segment so it matches exactly ONE path segment there and cannot
# be widened by extra trailing segments (e.g. '/v1/projects/x/scans/extra' fails).
# The endpoints keep their own auth (require_role("developer")): passing this
# middleware gate is NOT authentication — an anonymous caller still gets 401.
# ---------------------------------------------------------------------------
_DEMO_SANDBOX_WRITE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("POST", re.compile(r"^/v1/projects/[^/]+/scans$")),
    ("POST", re.compile(r"^/v1/projects/[^/]+/sbom-ingest$")),
)


def _normalize_path(raw: str) -> str:
    """Collapse a request path to a canonical form for allow-list comparison.

    Defends the allow-list against traversal / separator tricks:
      * back-slashes are folded to forward-slashes,
      * '.'/'..' segments are resolved (posixpath.normpath),
      * a single trailing slash is removed (root '/' is preserved).
    The ASGI server has already percent-decoded scope['path'], so we operate on
    the decoded value directly.
    """
    if not raw:
        return "/"
    candidate = raw.replace("\\", "/")
    # normpath collapses '//', '/./' and resolves '/../'. It also strips a
    # trailing slash except for the root.
    normalized = posixpath.normpath(candidate)
    # normpath turns '' into '.'; guard that and force a leading slash so the
    # comparison is always against an absolute path.
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


# ---------------------------------------------------------------------------
# Public-demo admin read surface (allow-list, fail-closed).
#
# The demo publishes its seeded accounts and their shared password, and two of
# them are super admins so that visitors can see the admin screens. Blocking
# writes is not enough for that: several admin READS hand out things no
# visitor should have (the backup archive is a full database dump, the roster
# and audit CSV exports, the registry and ticket credential lists, the
# anonymisation queue). So under DEMO_READ_ONLY every request under the
# super-admin-only prefixes below is refused UNLESS it is a GET/HEAD whose
# normalized path is on the explicit allow-list. A new admin route is
# therefore hidden on the demo until someone adds it here, and the route
# matrix in tests/unit/test_demo_admin_read_guard.py fails if an allow-list
# entry has no expected case there.
#
# The refusal is the same 403 + ``demo-read-only`` problem type the write
# guard uses (with an extra ``demo_admin_hidden`` flag) rather than the 404 of
# ``require_super_admin_or_404``. The admin screens already turn that problem
# type into a demo message; a 404 would render as an unexplained failure.
# Existence-hiding buys nothing here: the route list is public in the OpenAPI
# document, and the guard runs before auth for every caller alike.
#
# Users and audit are on the list because their services narrow the result to
# the demo organisation in demo mode (services.demo_scope). Ids in path
# segments are matched as UUIDs, so '/v1/admin/users/export' cannot ride the
# '/v1/admin/users/{user_id}' entry.
# ---------------------------------------------------------------------------
_DEMO_ADMIN_PREFIXES: tuple[str, ...] = ("/v1/admin", "/v1/user-anonymisation")

_UUID_SEGMENT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

_DEMO_ADMIN_READ_ALLOWLIST: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"^/v1/admin/health$",
        r"^/v1/admin/disk$",
        r"^/v1/admin/trivy/health$",
        r"^/v1/admin/kev/health$",
        r"^/v1/admin/eol/health$",
        r"^/v1/admin/malicious/health$",
        r"^/v1/admin/scans$",
        r"^/v1/admin/teams$",
        rf"^/v1/admin/teams/{_UUID_SEGMENT}$",
        r"^/v1/admin/organizations$",
        r"^/v1/admin/users$",
        rf"^/v1/admin/users/{_UUID_SEGMENT}$",
        r"^/v1/admin/audit$",
    )
)

_DEMO_ADMIN_READ_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})


def _clean_raw_path(raw: str) -> str | None:
    """*raw* without one trailing slash, or None if it is not a plain path.

    The router matches the RAW path, not a normalized one: a back-slash or a
    '.'/'..' segment inside a path parameter reaches a handler under its raw
    prefix while normalizing to somewhere else (for example
    '/v1/admin/backup/..\\..\\users/download' normalizes to
    '/v1/users/download'). So the allow-lists are matched against the raw
    path, and a raw path carrying any of those shapes is not a candidate for
    an allow-list at all. Empty segments ('//') are refused for the same
    reason.
    """
    if "\\" in raw:
        return None
    candidate = raw[:-1] if len(raw) > 1 and raw.endswith("/") else raw
    if not candidate.startswith("/"):
        return None
    if candidate == "/":
        return candidate
    segments = candidate.split("/")[1:]
    if any(seg in ("", ".", "..") for seg in segments):
        return None
    return candidate


def _under_prefix(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def _is_demo_admin_area(path: str) -> bool:
    """Is *path* in the guarded admin area by ANY reading of it?

    Raw, slash-collapsed and normalized forms are all checked: the router
    reads the raw form, and the normalized form is what a traversal aims at.
    If any of them lands under a guarded prefix, the request is this guard's.
    """
    collapsed = re.sub(r"/{2,}", "/", path.replace("\\", "/"))
    return any(
        _under_prefix(form, _DEMO_ADMIN_PREFIXES)
        for form in (path, collapsed, _normalize_path(collapsed))
    )


def _is_demo_admin_read_allowed(method: str, path: str) -> bool:
    """True unless the request is an admin-surface call the demo must refuse.

    Paths outside the guarded area are not this guard's concern (True).
    Inside it only GET/HEAD on an allow-listed, plain raw path passes.
    """
    if not _is_demo_admin_area(path):
        return True
    if method.upper() not in _DEMO_ADMIN_READ_METHODS:
        return False
    clean = _clean_raw_path(path)
    if clean is None:
        return False
    return any(pattern.match(clean) for pattern in _DEMO_ADMIN_READ_ALLOWLIST)


def _is_demo_write_allowed(method: str, path: str) -> bool:
    """True iff a mutating request should be permitted under DEMO_READ_ONLY.

    Order:
      1. safe methods (GET/HEAD/OPTIONS) always pass;
      2. a write whose raw path is not plain (back-slash, '.'/'..' or empty
         segment, see :func:`_clean_raw_path`) is refused: the router acts on
         the raw path, so only a raw path that is already canonical can be
         compared with the allow-lists;
      3. the exact (METHOD, path) auth allow-list;
      4. the feat/demo-sandbox-scan carve-out (ONLY when
         ``demo_allow_sandbox_scans()`` is also on) permits the two
         scan-ingest POST path families.
    Everything else is denied by default.
    """
    upper = method.upper()
    if upper in _SAFE_METHODS:
        return True
    clean = _clean_raw_path(path)
    if clean is None:
        return False
    if (upper, clean) in _DEMO_WRITE_ALLOWLIST:
        return True
    if demo_allow_sandbox_scans():
        for pattern_method, pattern in _DEMO_SANDBOX_WRITE_PATTERNS:
            if upper == pattern_method and pattern.match(clean):
                return True
    return False


class DemoReadOnlyMiddleware:
    """Reject mutating HTTP requests when DEMO_READ_ONLY is enabled.

    See the module-level section above for the full allow-list / bypass-hardening
    rationale. The flag is read at request time (CLAUDE.md rule #11) so the guard
    can be toggled by env without a rebuild; when the flag is off this middleware
    is a no-op pass-through with negligible overhead.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not demo_read_only():
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "")).upper()
        path = str(scope.get("path", "/"))

        write_allowed = _is_demo_write_allowed(method, path)
        if write_allowed and _is_demo_admin_read_allowed(method, path):
            await self.app(scope, receive, send)
            return

        # Blocked: emit an RFC 7807 403 directly from the middleware. We import
        # the helper lazily to avoid a circular import at module load (errors.py
        # has no dependency on middleware, but keeping the import local matches
        # the "build the response only on the rejection path" intent).
        from core.errors import problem_response

        if write_allowed:
            # A read the write guard let through, on an admin screen the demo
            # hides. Writes keep the plain write-guard response below.
            structlog.get_logger("demo").warning(
                "demo_admin_read_blocked", method=method, path=path
            )
            hidden = problem_response(
                status_code=403,
                title="Not available in the demo",
                detail="This administration screen is not available in the public live demo.",
                instance=path,
                type_=_DEMO_READ_ONLY_TYPE,
                demo_read_only=True,
                demo_admin_hidden=True,
            )
            await hidden(scope, receive, send)
            return

        structlog.get_logger("demo").warning(
            "demo_read_only_blocked", method=method, path=path
        )
        response = problem_response(
            status_code=403,
            title="Read-only demo",
            detail=(
                "This is a read-only live demo. Creating, updating, or deleting "
                "data is disabled. Sign in and explore the pre-seeded projects, "
                "scans, vulnerabilities, and reports."
            ),
            instance=path,
            type_=_DEMO_READ_ONLY_TYPE,
            demo_read_only=True,
        )
        await response(scope, receive, send)
