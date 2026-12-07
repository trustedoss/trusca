"""
Every route an API key can reach, and whether a read-only key may use it.

The enforcement is on the HTTP method inside the shared dependency, not
declared per route, precisely so a route added later cannot forget it. This
file holds the other half of that bargain: it enumerates the routes that
accept a key and asserts the set of write surfaces is the one somebody
decided on, so a new one arrives as a failing test rather than as a quiet
extension of what a read-only key can do.

The plan calls for reusing the route-enumeration approach the permission
baseline uses (G1). This is that approach, pointed at a different question.
"""

from __future__ import annotations

from typing import Any

import pytest

#: The routes that accept a `tos_` key and change something. A read-only key
#: is refused all of them.
#:
#: Written out rather than derived, because the derivation is the thing under
#: test. If a new write surface appears, this list is where somebody has to
#: acknowledge it, and the acknowledgement is cheap next to the alternative:
#: a key issued specifically so it could not start a scan quietly gaining a
#: way to do something else.
EXPECTED_KEY_WRITE_ROUTES: set[tuple[str, str]] = {
    ("POST", "/v1/projects/{project_id}/scans"),
    ("POST", "/v1/projects/{project_id}/sbom-ingest"),
    ("POST", "/v1/scans/{scan_id}/post-pr-comment"),
}




#: The dependencies that resolve a `tos_` key into a principal.
#:
#: Matched by name because the principal builder is *called* by each of these
#: rather than injected, so it never appears in the dependency graph itself.
#: The list going stale is the failure mode this file already had once: it
#: matched the shared role gate alone and reported a clean write surface while
#: a POST behind a second dispatcher sat outside it. The test below pins the
#: list against the code, so a fourth dispatcher cannot be added quietly.
KEY_DISPATCHERS: tuple[str, ...] = (
    "require_role_or_api_key.",
    "_principal_from_jwt_or_api_key",
    "_principal_for_anchor",
    "snapshot_anchor",
    # The SARIF upload's own dependency. Its router is not registered yet, so
    # the enumeration sees no route through it today; naming it here is what
    # makes registering the router show up as a new write surface.
    "require_security_check_uploader",
    # The security_check run status query (a read), on the same router.
    "require_security_check_reader",
)

#: The functions that call the principal builder, by their own names. Pinned
#: against the source so a fourth one cannot appear without somebody noticing
#: that KEY_DISPATCHERS needs to grow with it.
KEY_PRINCIPAL_CALLERS: set[str] = {
    # require_role_or_api_key's inner dependency, and the factory around it:
    # the AST walk reports both because the call sits inside the nested
    # function, which is itself inside the factory.
    "require_role_or_api_key",
    "_check",
    # the build-gate surfaces' own dispatcher
    "_principal_from_jwt_or_api_key",
    # the scan-snapshot anchor, used by many read endpoints
    "_principal_for_anchor",
}


def _callers_of(tree: Any, name: str) -> set[str]:
    """Functions that call ``name``, whether as ``name()`` or ``module.name()``."""
    import ast

    callers: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef):
            continue
        for inner in ast.walk(node):
            if not isinstance(inner, ast.Call):
                continue
            called = inner.func
            if (isinstance(called, ast.Name) and called.id == name) or (
                isinstance(called, ast.Attribute) and called.attr == name
            ):
                callers.add(node.name)
    return callers


def _backend_callers_of(name: str) -> set[str]:
    import ast
    from pathlib import Path

    backend = Path(__file__).resolve().parents[2]
    callers: set[str] = set()
    for source in backend.rglob("*.py"):
        if ".venv" in source.parts or "tests" in source.parts:
            continue
        callers |= _callers_of(ast.parse(source.read_text(encoding="utf-8")), name)
    return callers


def test_the_list_of_key_dispatchers_matches_the_code() -> None:
    """Every function that turns a key into a principal is named above.

    Without this, the enumeration below is only as complete as somebody's
    memory, and the thing it is guarding is whether an API key can reach the
    admin surface.
    """
    callers = _backend_callers_of("get_api_key_principal")

    assert callers == KEY_PRINCIPAL_CALLERS, (
        "the set of functions that resolve an API key changed. Add the new "
        "one to KEY_PRINCIPAL_CALLERS and make sure KEY_DISPATCHERS matches "
        "whatever appears in the route dependency graph, or the enumeration "
        "below silently stops seeing its routes."
    )


def _key_reachable_routes() -> set[tuple[str, str]]:
    """(method, path) for every route whose gate accepts an API key."""
    from fastapi.routing import APIRoute

    from main import app

    def accepts_key(dependant: Any) -> bool:
        for sub in dependant.dependencies:
            qualname = getattr(sub.call, "__qualname__", "") or getattr(
                sub.call, "__name__", ""
            )
            if qualname.startswith(KEY_DISPATCHERS):
                return True
            if accepts_key(sub):
                return True
        return False

    rows: set[tuple[str, str]] = set()
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not accepts_key(route.dependant):
            continue
        for method in route.methods - {"HEAD", "OPTIONS"}:
            rows.add((method, route.path))
    return rows


def test_the_key_write_surface_is_the_one_we_decided_on() -> None:
    """A new route that a key can both reach and change things through.

    Only the write surface is enumerated. The reads are many and grow with
    every list endpoint that resolves a scan anchor, so pinning them would be
    churn that teaches people to update the list without reading it. The
    writes are few, and each one is a thing a CI key could do to somebody's
    project, which is worth a line of acknowledgement.
    """
    from core.api_key_auth import SAFE_METHODS

    unsafe = {
        (method, path)
        for method, path in _key_reachable_routes()
        if method not in SAFE_METHODS
    }

    assert unsafe == EXPECTED_KEY_WRITE_ROUTES, (
        "the surfaces an API key can change things through have moved. Add "
        "the new one to EXPECTED_KEY_WRITE_ROUTES, and check the breadth "
        "matrix in tests/integration/test_api_key_breadth.py covers it."
    )


def test_every_declared_write_really_uses_an_unsafe_method() -> None:
    """A write listed with a safe method would be a read-only key's way in."""
    from core.api_key_auth import SAFE_METHODS

    mislabelled = {
        (method, path)
        for method, path in EXPECTED_KEY_WRITE_ROUTES
        if method in SAFE_METHODS
    }

    assert mislabelled == set(), (
        "these are listed as writes but use a safe method, so a read-only key "
        f"would reach them: {sorted(mislabelled)}"
    )


def test_admin_routes_stay_out_of_reach_of_any_key() -> None:
    """Breadth narrows a key. It must not be the only thing standing between
    a key and the admin surface.

    The admin routes are JWT-only by a separate decision, and this asserts
    that decision still holds rather than relying on read-only keys to cover
    it: a read-write key is a normal thing to issue.
    """
    admin_reachable = {
        (method, path)
        for method, path in _key_reachable_routes()
        if path.startswith("/v1/admin")
    }

    assert admin_reachable == set(), (
        f"an API key can now reach admin routes: {sorted(admin_reachable)}"
    )


#: The functions that build a principal from a key row: the shared dependency,
#: the upload dependency (which records its refusals between the same steps),
#: the run status dependency (the same steps, nothing recorded: secret,
#: revocation and expiry by ``get_current_api_key`` first, then an active
#: issuer and ``assert_breadth_allows``) and the upload authorization helper
#: for code that holds a row.
KEY_SYNTHESIS_CALLERS: set[str] = {
    "get_api_key_principal",
    "_uploader_from_key_row",
    "require_security_check_reader",
    "uploader_for_key",
}


def test_the_callers_of_principal_synthesis_are_known() -> None:
    """``synthesize_api_key_principal`` checks no secret, revocation, expiry or
    method. A new caller has to say how it covers those."""
    assert _backend_callers_of("synthesize_api_key_principal") == KEY_SYNTHESIS_CALLERS


@pytest.mark.parametrize(
    "call",
    [
        "synthesize_api_key_principal(s, k)",
        "api_key_auth.synthesize_api_key_principal(s, k)",
        "core.api_key_auth.synthesize_api_key_principal(s, k)",
    ],
)
def test_a_call_through_the_module_is_counted_too(call: str) -> None:
    import ast

    tree = ast.parse(f"async def sneaky(s, k):\n    return await {call}\n")

    assert _callers_of(tree, "synthesize_api_key_principal") == {"sneaky"}


async def test_synthesis_judges_the_scope_with_the_shared_predicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The upload path asks ``has_malformed_scope`` to decide what to record,
    so synthesis must refuse by that same predicate."""
    import uuid
    from types import SimpleNamespace

    import core.api_key_auth as auth

    # Complete enough to become a principal if the predicate were ignored.
    user = SimpleNamespace(
        id=uuid.uuid4(),
        email="issuer@example.com",
        is_active=True,
        memberships=[],
        is_superuser=False,
    )
    result = SimpleNamespace(scalar_one_or_none=lambda: user)

    class _Session:
        async def execute(self, _statement: Any) -> Any:
            return result

    asked: list[Any] = []

    def predicate(api_key: Any) -> bool:
        asked.append(api_key)
        return True

    monkeypatch.setattr(auth, "has_malformed_scope", predicate)
    row = SimpleNamespace(
        id=uuid.uuid4(),
        scope="org",
        created_by_user_id=user.id,
        key_prefix="tos_x",
        team_id=None,
        project_id=None,
        permission_breadth="read_write",
    )

    assert await auth.synthesize_api_key_principal(_Session(), row) is None  # type: ignore[arg-type]
    assert asked == [row]


def test_registering_the_upload_router_would_show_as_a_new_key_write_route() -> None:
    from fastapi.routing import APIRoute

    from api.v1.security_checks import router

    routes = [r for r in router.routes if isinstance(r, APIRoute)]
    dispatchers: dict[str, str] = {}
    for route in routes:
        names = [
            getattr(sub.call, "__qualname__", "") for sub in route.dependant.dependencies
        ]
        [dispatcher] = [name for name in names if name.startswith(KEY_DISPATCHERS)]
        [method] = route.methods
        dispatchers[method] = dispatcher
    # The write is behind the upload dependency, the read behind its own.
    assert dispatchers == {
        "POST": "require_security_check_uploader",
        "GET": "require_security_check_reader",
    }
