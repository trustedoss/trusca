# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The static demo capture, run end to end against a fake server.

The real run is the CI job that seeds a database and starts the backend in
read-only demo mode (ci.yml, static-demo-capture). These tests drive the same
code against an in-memory server so each refusal can be seen: an unexpected
status, a forbidden path, an empty id source, two roles that are one user, a
secret in a response, the upload sandbox, a backend not in demo mode.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

import scripts.demo_capture.__main__ as cli
from scripts.demo_capture import capture, leak_check
from scripts.demo_capture.capture import (
    CaptureError,
    RoleSession,
    capture_role,
    check_roles,
    fill,
    list_at,
    stored_response,
)
from scripts.demo_capture.key import canonical_request_key, request_key_hash
from scripts.demo_capture.plan import ADMIN, Capture, Source, both, is_forbidden

XLSX = b"PK\x05\x06" + b"\0" * 18  # an empty zip, as a spreadsheet download
TOKENS = {
    "explore@demo.trustedoss.dev": "tok-explore-0123456789",
    "dev@demo.trustedoss.dev": "tok-dev-0123456789",
}
USERS = {"tok-explore-0123456789": "u-explore", "tok-dev-0123456789": "u-dev"}

SOURCES = {
    "project": Source(
        request="/v1/projects?page=1&size=100", items="items", fields={"project_id": "id"}
    ),
    "optional": Source(
        request="/v1/projects/{project_id}/things",
        items="items",
        fields={"thing_id": "id"},
        parent="project",
        may_be_empty=True,
    ),
}
PLAN = (
    Capture("/auth/me", both()),
    Capture("/v1/projects", both(), queries=("page=1&size=100",)),
    Capture("/v1/projects/{project_id}", both(), source="project"),
    Capture("/v1/projects/{project_id}/notice", both(), source="project", queries=("format=text",)),
    Capture("/v1/projects/{project_id}/report.xlsx", both(), source="project"),
    Capture("/v1/projects/{project_id}/things/{thing_id}", both(), source="optional"),
    Capture("/v1/admin/users", ADMIN, blank=("path",)),
    Capture("/v1/groups", both(), queries=("page=1&page_size=50",)),
)


class FakeServer:
    """A read-only demo backend with two users and one project."""

    def __init__(self) -> None:
        self.health: dict[str, Any] = {
            "status": "ok",
            "demo_read_only": True,
            "demo_sandbox_scans": False,
        }
        self.projects: list[dict[str, Any]] = [{"id": "p1", "slug": "web"}]
        self.same_user = False
        self.extra: dict[str, Callable[[str], httpx.Response]] = {}
        self.requested: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        target = path + (f"?{request.url.query.decode()}" if request.url.query else "")
        self.requested.append(f"{request.method} {target}")
        if path == "/health":
            return httpx.Response(200, json=self.health)
        if request.method == "POST" and path == "/auth/login":
            email = json.loads(request.content)["email"]
            return httpx.Response(
                200,
                json={"access_token": TOKENS[email]},
                headers={"set-cookie": f"refresh_token=refresh-{email[:3]}-0123456789; HttpOnly"},
            )
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        user = "u-explore" if self.same_user else USERS[token]
        if target in self.extra:
            return self.extra[target](user)
        if path == "/auth/me":
            return httpx.Response(200, json={"id": user, "email": f"{user}@x"})
        if target == "/v1/groups?page=1&page_size=50":
            return httpx.Response(200, json={"items": [{"id": "g1", "slug": "team"}]})
        if target == "/v1/projects?page=1&size=100":
            return httpx.Response(200, json={"items": self.projects, "total": len(self.projects)})
        if path == "/v1/projects/p1":
            return httpx.Response(200, json={"id": "p1"}, headers={"x-request-id": "r1"})
        if path == "/v1/projects/p1/things":
            return httpx.Response(200, json={"items": []})
        if path == "/v1/projects/p1/notice":
            return httpx.Response(
                200,
                text="NOTICE\nlodash MIT\n",
                headers={
                    "content-type": "text/plain; charset=utf-8",
                    "content-disposition": "attachment; filename=NOTICE.txt",
                },
            )
        if path == "/v1/projects/p1/report.xlsx":
            return httpx.Response(
                200, content=XLSX, headers={"content-type": "application/vnd.ms-excel"}
            )
        if path == "/v1/admin/users":
            if user == "u-explore":
                return httpx.Response(200, json={"items": [{"path": "/srv/data", "id": "a"}]})
            return httpx.Response(
                404,
                json={"title": "Not Found"},
                headers={"content-type": "application/problem+json"},
            )
        return httpx.Response(404, json={"title": "Not Found"})


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    monkeypatch.setattr(capture, "SOURCES", SOURCES)
    monkeypatch.setattr(cli, "CAPTURES", PLAN)
    # The list engine's full lists and samples have their own tests
    # (test_demo_capture_lists.py); this fake server has no list endpoints.
    monkeypatch.setattr(cli, "LISTS", ())
    monkeypatch.setattr(cli, "SAMPLES", {})
    monkeypatch.setattr(capture, "CAPTURED_PROJECT_SLUGS", frozenset({"web"}))
    monkeypatch.setattr(capture, "SEED_GROUP_SLUGS", frozenset({"team"}))
    monkeypatch.setenv("FAKE_SECRET", "fake-signing-secret-abcdef")
    monkeypatch.setenv("FAKE_DB_URL", "postgresql://u:fake-db-password-xyz@db:5432/x")
    return FakeServer()


def _client(server: FakeServer) -> httpx.Client:
    return httpx.Client(base_url="http://backend", transport=httpx.MockTransport(server))


def _run(server: FakeServer, out: Path, *, mask_tokens: bool = False) -> str:
    with _client(server) as client:
        return cli.run(
            client,
            out,
            "fixture-password-1",
            ["FAKE_SECRET", "FAKE_DB_URL"],
            mask_tokens=mask_tokens,
        )


def _stored(out: Path, role: str, target: str) -> dict[str, Any]:
    name = request_key_hash(canonical_request_key("GET", target))
    stored: dict[str, Any] = json.loads((out / role / f"{name}.json").read_text(encoding="utf-8"))
    return stored


# ---------------------------------------------------------------------------
# A successful run.
# ---------------------------------------------------------------------------


def test_a_run_writes_every_planned_answer(server: FakeServer, tmp_path: Path) -> None:
    out = tmp_path / "bundle"
    summary = _run(server, out)

    files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*.json"))
    assert len(files) == 15  # seven requests per role and the manifest
    assert "15 files" in summary
    assert "| explore | 7 | 200: 7 |" in summary
    assert "| dev | 7 | 200: 6, 404: 1 |" in summary
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == 1
    assert manifest["captured_at"].endswith("Z")

    me = _stored(out, "dev", "/auth/me")
    assert me == {
        "status": 200,
        "headers": {"content-type": "application/json"},
        "body": {"id": "u-dev", "email": "u-dev@x"},
    }
    notice = _stored(out, "explore", "/v1/projects/p1/notice?format=text")
    assert notice["body_text"] == "NOTICE\nlodash MIT\n"
    assert notice["headers"]["content-disposition"] == "attachment; filename=NOTICE.txt"
    xlsx = _stored(out, "explore", "/v1/projects/p1/report.xlsx")
    assert base64.b64decode(xlsx["body_base64"]) == XLSX
    # Only the two kept headers survive.
    assert set(_stored(out, "explore", "/v1/projects/p1")["headers"]) == {"content-type"}
    # Blanked key, and the developer's hiding 404 kept as is.
    assert _stored(out, "explore", "/v1/admin/users")["body"] == {
        "items": [{"path": "", "id": "a"}]
    }
    assert _stored(out, "dev", "/v1/admin/users")["status"] == 404


def test_a_rerun_replaces_the_old_bundle(server: FakeServer, tmp_path: Path) -> None:
    out = tmp_path / "bundle"
    (out / "explore").mkdir(parents=True)
    (out / "explore" / "stale.json").write_text("{}", encoding="utf-8")
    _run(server, out)
    assert not (out / "explore" / "stale.json").exists()


def test_the_upload_sandbox_is_not_requested(server: FakeServer, tmp_path: Path) -> None:
    server.projects.append({"id": "p2", "slug": "demo-sandbox"})
    with pytest.raises(CaptureError) as exc:
        _run(server, tmp_path / "bundle")
    assert not any("/v1/projects/p2" in r for r in server.requested)
    # The list itself still names it, and that is refused.
    assert any(
        "names slugs neither the seed nor the data step created" in p for p in exc.value.problems
    )
    assert any("/v1/projects?page=1&size=100 lists" in p for p in exc.value.problems)


def test_the_sandbox_named_inside_a_text_body_is_refused(
    server: FakeServer, tmp_path: Path
) -> None:
    server.extra["/v1/projects/p1/notice?format=text"] = lambda user: httpx.Response(
        200, text="see demo-sandbox", headers={"content-type": "text/plain"}
    )
    with pytest.raises(CaptureError, match="known value upload sandbox project slug"):
        _run(server, tmp_path / "bundle")


def test_a_slug_outside_the_seed_is_refused(server: FakeServer, tmp_path: Path) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(
        200, json={"id": "p1", "team": {"slug": "fx-leftover"}}
    )
    with pytest.raises(CaptureError) as exc:
        _run(server, tmp_path / "bundle")
    assert (
        "explore: GET /v1/projects/p1 names slugs neither the seed nor the data step created"
        in exc.value.problems
    )


def test_a_data_project_that_was_not_added_is_refused(
    server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The data step did not run: the list holds the seed's project only.
    monkeypatch.setattr(capture, "CAPTURED_PROJECT_SLUGS", frozenset({"web", "real-app"}))
    with pytest.raises(CaptureError) as exc:
        _run(server, tmp_path / "bundle")
    assert exc.value.problems == [
        "explore: /v1/projects?page=1&size=100 lists ['web'], expected ['real-app', 'web']"
    ]


def test_a_data_project_is_part_of_the_bundle(
    server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(capture, "CAPTURED_PROJECT_SLUGS", frozenset({"web", "real-app"}))
    server.projects.append({"id": "p1", "slug": "real-app"})
    _run(server, tmp_path / "bundle")


def test_a_refused_bundle_is_deleted_and_the_value_not_printed(
    server: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(
        200, json={"note": "fake-signing-secret-abcdef"}
    )
    _patch_client(monkeypatch, server)
    out = tmp_path / "bundle"
    code = cli.main(
        ["--base-url", "http://backend", "--out", str(out), "--secret-env", "FAKE_SECRET"]
    )
    assert code == 1
    assert not out.exists()
    err = capsys.readouterr().err
    assert "known value FAKE_SECRET" in err
    assert "fake-signing-secret-abcdef" not in err


def test_tokens_are_masked_when_asked(
    server: FakeServer, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(server, tmp_path / "bundle", mask_tokens=True)
    lines = capsys.readouterr().out.splitlines()
    for value in ("tok-explore-0123456789", "tok-dev-0123456789", "refresh-dev-0123456789"):
        assert f"::add-mask::{value}" in lines


def test_tokens_are_not_printed_by_default(
    server: FakeServer, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(server, tmp_path / "bundle")
    assert "tok-" not in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Refusals.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "health",
    [
        {"status": "ok", "demo_read_only": False, "demo_sandbox_scans": False},
        {"status": "ok", "demo_read_only": True, "demo_sandbox_scans": True},
        {"status": "ok"},
    ],
)
def test_a_backend_not_in_read_only_demo_mode_is_refused(
    server: FakeServer, tmp_path: Path, health: dict[str, Any]
) -> None:
    server.health = health
    with pytest.raises(CaptureError, match="not a read-only demo"):
        _run(server, tmp_path / "bundle")
    assert server.requested == ["GET /health"]


def test_an_unexpected_status_fails_the_run(server: FakeServer, tmp_path: Path) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(500, json={"title": "boom"})
    with pytest.raises(CaptureError) as exc:
        _run(server, tmp_path / "bundle")
    assert exc.value.problems == [
        "explore: GET /v1/projects/p1 answered 500, the plan expects [200]",
        "dev: GET /v1/projects/p1 answered 500, the plan expects [200]",
    ]
    assert not (tmp_path / "bundle").exists()


def test_a_status_set_accepts_each_listed_status(server: FakeServer) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(404, json={"title": "gone"})
    plan = (
        Capture("/v1/projects/{project_id}", {"explore": frozenset({200, 404})}, source="project"),
    )
    problems: list[str] = []
    with _client(server) as client:
        result = capture_role(
            RoleSession(client, "explore", "tok-explore-0123456789"), plan, problems
        )
    assert problems == []
    assert result.statuses == {404: 1}


def test_a_secret_in_a_response_fails_the_run(server: FakeServer, tmp_path: Path) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(
        200, json={"error": "connect to postgresql://u:fake-db-password-xyz@db failed"}
    )
    with pytest.raises(CaptureError) as exc:
        _run(server, tmp_path / "bundle")
    rules = " ".join(exc.value.problems)
    assert "known value FAKE_DB_URL password" in rules
    assert "must not be public" in rules


def test_the_capture_token_in_a_response_fails_the_run(server: FakeServer, tmp_path: Path) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(
        200, json={"echo": "tok-dev-0123456789"}
    )
    with pytest.raises(CaptureError, match="known value dev access token"):
        _run(server, tmp_path / "bundle")


def test_a_refresh_cookie_in_a_response_fails_the_run(server: FakeServer, tmp_path: Path) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(
        200, json={"echo": "refresh-dev-0123456789"}
    )
    with pytest.raises(CaptureError, match="known value dev refresh cookie"):
        _run(server, tmp_path / "bundle")


def test_two_roles_signed_in_as_one_user_fail_the_run(server: FakeServer, tmp_path: Path) -> None:
    server.same_user = True
    with pytest.raises(CaptureError) as exc:
        _run(server, tmp_path / "bundle")
    assert "every role's /auth/me is the same user" in exc.value.problems
    # The admin screen answered 200 to "dev" too, which the plan also refuses.
    assert "dev: GET /v1/admin/users answered 200, the plan expects [404]" in exc.value.problems


def test_a_failed_sign_in_stops_the_run(server: FakeServer, tmp_path: Path) -> None:
    def refuse_login(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401) if request.url.path == "/auth/login" else server(request)

    client = httpx.Client(base_url="http://backend", transport=httpx.MockTransport(refuse_login))
    with client, pytest.raises(CaptureError, match="sign-in answered 401"):
        cli.run(client, tmp_path / "bundle", "pw-123456", [])


def test_a_planted_value_the_check_misses_stops_the_run(
    server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(leak_check, "self_test", lambda sample, known: ["JWT in JSON"])
    with pytest.raises(CaptureError, match="did not catch a planted JWT in JSON"):
        _run(server, tmp_path / "bundle")


def test_a_bundle_with_no_clean_file_stops_the_run(
    server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = [leak_check.Finding("f", "rule", "where")]
    monkeypatch.setattr(leak_check, "check_text", lambda name, raw, known: findings)
    with pytest.raises(CaptureError, match="nothing clean to test the check on"):
        _run(server, tmp_path / "bundle")
    assert not (tmp_path / "bundle").exists()


def test_a_check_that_read_fewer_files_stops_the_run(
    server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        leak_check, "check_bundle", lambda root, known: leak_check.Report(files=0, findings=())
    )
    with pytest.raises(CaptureError, match="read 0 files, 15 were written"):
        _run(server, tmp_path / "bundle")


def test_a_secret_variable_that_is_not_set_stops_the_run(
    server: FakeServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("FAKE_SECRET")
    with pytest.raises(ValueError, match="FAKE_SECRET"):
        _run(server, tmp_path / "bundle")


# ---------------------------------------------------------------------------
# Id sources and the plan's own guards.
# ---------------------------------------------------------------------------


def _bindings(server: FakeServer, name: str) -> tuple[list[dict[str, str]], list[str]]:
    problems: list[str] = []
    with _client(server) as client:
        session = RoleSession(client, "explore", "tok-explore-0123456789")
        return session.bindings(name, problems), problems


def test_an_empty_source_is_a_problem_unless_allowed(server: FakeServer) -> None:
    server.projects = []
    bindings, problems = _bindings(server, "project")
    assert (bindings, problems) == ([], ["explore: id source project returned nothing"])


def test_an_empty_optional_source_is_fine(server: FakeServer) -> None:
    bindings, problems = _bindings(server, "optional")
    assert (bindings, problems) == ([], [])


def test_a_source_that_fails_is_a_problem(server: FakeServer) -> None:
    server.extra["/v1/projects?page=1&size=100"] = lambda user: httpx.Response(403, json={})
    _, problems = _bindings(server, "project")
    assert problems == [
        "explore: id source project answered 403",
        "explore: id source project returned nothing",
    ]


def test_a_source_without_its_list_is_a_problem(server: FakeServer) -> None:
    server.extra["/v1/projects?page=1&size=100"] = lambda user: httpx.Response(
        200, json={"rows": []}
    )
    _, problems = _bindings(server, "project")
    assert problems[0] == "explore: id source project has no list at items"


def test_an_item_without_its_id_is_a_problem(server: FakeServer) -> None:
    server.projects = [{"slug": "no-id"}, {"id": "p1"}]
    bindings, problems = _bindings(server, "project")
    assert bindings == [{"project_id": "p1"}]
    assert problems == ["explore: id source project item has no id"]


SBOM_ONLY = Source(
    request="/v1/projects?page=1&size=100",
    items="items",
    fields={"scan_id": "id"},
    where={"kind": "sbom"},
)


def test_a_source_keeps_the_items_its_where_names(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.projects = [
        {"id": "s1", "kind": "sbom"},
        {"id": "s2", "kind": "source"},
        {"id": "s3"},
    ]
    monkeypatch.setitem(SOURCES, "sbom_only", SBOM_ONLY)
    bindings, problems = _bindings(server, "sbom_only")
    assert (bindings, problems) == ([{"scan_id": "s1"}], [])


def test_a_source_whose_where_keeps_nothing_is_a_problem(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.projects = [{"id": "s2", "kind": "source"}]
    monkeypatch.setitem(SOURCES, "sbom_only", SBOM_ONLY)
    _, problems = _bindings(server, "sbom_only")
    assert problems == ["explore: id source sbom_only returned nothing"]


def test_every_answer_loses_the_upload_path_and_unlisted_links(server: FakeServer) -> None:
    server.extra["/v1/projects/p1"] = lambda user: httpx.Response(
        200,
        json={
            "id": "p1",
            "metadata": {"sbom_path": "/srv/workspace/sbom-ingest/p1/s1.cdx.json"},
            "references": [
                {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1"},
                # A listed host, but the archive URL holds the list's address.
                {"url": "https://lists.debian.org/list/announce@lists.debian.org/m/1"},
                "https://security-tracker.debian.org/tracker/CVE-2024-1",
                "https://advisory.example.com/CVE-2024-1",
                "https://notgithub.com/advisories/GHSA-1",
                "https://github.com/advisories/GHSA-1",
                "https://github.com/owner/repo/commit/0123abc",
                "https://github.com/someone/proof-of-concept/tree/main/CVE-2024-1",
                "https://gist.github.com/someone/0123",
                "mailto:explore@demo.trustedoss.dev",
                {"title": "no link"},
            ],
        },
    )
    problems: list[str] = []
    with _client(server) as client:
        session = RoleSession(client, "explore", "tok-explore-0123456789")
        result = capture_role(session, PLAN[2:3], problems)
    assert problems == []
    (stored,) = result.files.values()
    assert stored["body"] == {
        "id": "p1",
        "metadata": {"sbom_path": ""},
        "references": [
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1"},
            "https://security-tracker.debian.org/tracker/CVE-2024-1",
            "https://github.com/advisories/GHSA-1",
            "https://github.com/owner/repo/commit/0123abc",
        ],
    }


def test_a_forbidden_path_is_never_requested(server: FakeServer) -> None:
    plan = (Capture("/v1/admin/users/export", {"explore": 200}),)
    problems: list[str] = []
    with _client(server) as client:
        capture_role(RoleSession(client, "explore", "tok-explore-0123456789"), plan, problems)
    assert problems == ["explore: /v1/admin/users/export is forbidden and must not be captured"]
    assert server.requested == []
    assert is_forbidden("/v1/admin/users/export")


def test_check_roles_needs_auth_me_and_an_admin_difference() -> None:
    results = {role: capture.RoleCapture(role=role, token="t") for role in ("explore", "dev")}
    assert check_roles(results) == [
        "explore: the bundle has no 200 /auth/me (FORMAT.md requires one)",
        "dev: the bundle has no 200 /auth/me (FORMAT.md requires one)",
        "no admin screen answers 200 for explore and 403/404 for dev; "
        "the two roles were not captured as different users",
    ]


def test_list_at_reads_nested_lists() -> None:
    body = {"items": [{"obligations": [{"id": 1}, {"id": 2}]}, {"obligations": []}]}
    assert list_at(body, "items.obligations") == [{"id": 1}, {"id": 2}]
    assert list_at(body, "items.missing") is None
    assert list_at({"items": {"not": "a list"}}, "items") is None


def test_fill_refuses_a_missing_placeholder() -> None:
    assert fill("/v1/p/{a}/x?b={b}", {"a": "1", "b": "2"}) == "/v1/p/1/x?b=2"
    with pytest.raises(KeyError, match="no value for"):
        fill("/v1/p/{a}", {})


def test_an_empty_answer_has_no_body() -> None:
    assert stored_response(httpx.Response(204)) == {"status": 204}
    assert stored_response(
        httpx.Response(200, content=b"<x/>", headers={"content-type": "application/xml"})
    ) == {"status": 200, "headers": {"content-type": "application/xml"}, "body_text": "<x/>"}
    problem = httpx.Response(
        404, content=b'{"title":"x"}', headers={"content-type": "application/problem+json"}
    )
    assert stored_response(problem)["body"] == {"title": "x"}


# ---------------------------------------------------------------------------
# The command line.
# ---------------------------------------------------------------------------


def _patch_client(monkeypatch: pytest.MonkeyPatch, server: FakeServer) -> None:
    real = httpx.Client

    def factory(*, base_url: str, timeout: float) -> httpx.Client:
        return real(base_url=base_url, timeout=timeout, transport=httpx.MockTransport(server))

    monkeypatch.setattr(httpx, "Client", factory)


def test_main_writes_the_bundle_and_the_summary(
    server: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _patch_client(monkeypatch, server)
    monkeypatch.setenv("DEMO_SUPER_ADMIN_PASSWORD", "fixture-password-1")
    out, summary = tmp_path / "bundle", tmp_path / "summary.md"
    code = cli.main(
        [
            "--base-url",
            "http://backend",
            "--out",
            str(out),
            "--secret-env",
            "FAKE_SECRET",
            "--summary",
            str(summary),
        ]
    )
    assert code == 0
    assert "## Static demo bundle" in capsys.readouterr().out
    assert "15 files" in summary.read_text(encoding="utf-8")


def test_main_reports_failure(
    server: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _patch_client(monkeypatch, server)
    server.health = {"status": "ok"}
    code = cli.main(["--base-url", "http://backend", "--out", str(tmp_path / "b")])
    assert code == 1
    assert "not a read-only demo" in capsys.readouterr().err
