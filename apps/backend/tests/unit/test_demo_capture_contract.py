# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The static demo capture plan against the web app and the API.

The static demo answers the app's GET requests from files the capture wrote
(scripts/demo_capture). Three lists describe what it writes, and each has a
second copy elsewhere that can drift (hardening rule 2):

- every GET path the frontend calls must be captured or excluded with a
  reason, or the screen that calls it is broken in the demo;
- every captured path must be a GET the API serves;
- the forbidden paths (a database backup, personal data exports, the
  anonymisation queue) may never be captured, whatever the plan says.

The frontend's paths are read from apps/frontend/src. Each check is a
function that is also run on a broken input, so each can be seen failing.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

import pytest

from scripts.demo_capture import plan
from scripts.demo_capture.plan import CAPTURES, EXCLUDED, SOURCES, Capture, is_forbidden

REPO_ROOT = Path(__file__).resolve().parents[4]
FRONTEND_SRC = REPO_ROOT / "apps" / "frontend" / "src"

# The one helper that takes its path as an argument. Its own `api.get(path)`
# is not a path; its callers' first arguments are.
PATH_FORWARDERS = {"lib/csvExport.ts": "downloadCsvExport"}

# The folder whose code may call fetch(): the static adapter reads the bundle
# files with it.
FETCH_ALLOWED = "lib/demoStatic/"

_REGEX_PRECEDERS = set("(,=:[!&|?{};+-*%<>~^")


# ---------------------------------------------------------------------------
# Reading TypeScript well enough to find call arguments.
# ---------------------------------------------------------------------------


def _skip_string(src: str, i: int) -> int:
    """Index after the quoted string starting at *i*."""
    quote = src[i]
    i += 1
    while i < len(src) and src[i] != quote:
        i += 2 if src[i] == "\\" else 1
    return i + 1


def _skip_template(src: str, i: int) -> int:
    """Index after the template literal starting at *i* (handles ${...})."""
    i += 1
    while i < len(src) and src[i] != "`":
        if src[i] == "\\":
            i += 2
        elif src.startswith("${", i):
            i = _skip_balanced(src, i + 1)
        else:
            i += 1
    return i + 1


def _skip_regex(src: str, i: int) -> int:
    i += 1
    in_class = False
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            break
        elif c == "\n":
            break
        i += 1
    return i + 1


def _regex_can_start(src: str, i: int) -> bool:
    j = i - 1
    while j >= 0 and src[j] in " \t\r\n":
        j -= 1
    if j < 0 or src[j] in _REGEX_PRECEDERS:
        return True
    word = re.search(r"([A-Za-z_]+)$", src[: j + 1])
    return bool(word and word.group(1) in {"return", "typeof", "case", "in", "of"})


def _skip_balanced(src: str, i: int) -> int:
    """Index after the bracket group opening at *i*."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[src[i]]]
    i += 1
    while i < len(src) and stack:
        c = src[i]
        if c in "\"'":
            i = _skip_string(src, i)
            continue
        if c == "`":
            i = _skip_template(src, i)
            continue
        if src.startswith("//", i):
            i = src.find("\n", i)
            i = len(src) if i == -1 else i
            continue
        if src.startswith("/*", i):
            i = src.find("*/", i) + 2
            continue
        if c == "/" and _regex_can_start(src, i):
            i = _skip_regex(src, i)
            continue
        if c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
        i += 1
    return i


def code_only(src: str) -> str:
    """*src* with comments blanked; strings, templates and regexes kept."""
    out: list[str] = []
    i = 0
    while i < len(src):
        c = src[i]
        if c in "\"'":
            j = _skip_string(src, i)
        elif c == "`":
            j = _skip_template(src, i)
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = len(src) if j == -1 else j
            out.append(" " * (j - i))
            i = j
            continue
        elif src.startswith("/*", i):
            j = src.find("*/", i) + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
            continue
        elif c == "/" and _regex_can_start(src, i):
            j = _skip_regex(src, i)
        else:
            j = i + 1
        out.append(src[i:j])
        i = j
    return "".join(out)


def blank_literals(code: str) -> str:
    """*code* (comments already removed) with string, template and regex
    contents blanked, same length, so a search for calls only sees code."""
    out: list[str] = []
    i = 0
    while i < len(code):
        c = code[i]
        if c in "\"'":
            j = _skip_string(code, i)
        elif c == "`":
            j = _skip_template(code, i)
        elif c == "/" and _regex_can_start(code, i):
            j = _skip_regex(code, i)
        else:
            out.append(c)
            i += 1
            continue
        out.append(c + re.sub(r"[^\n]", " ", code[i + 1 : j - 1]) + code[j - 1 : j])
        i = j
    return "".join(out)


def _first_argument(code: str, open_paren: int) -> str:
    """Text of the first argument of the call whose `(` is at *open_paren*."""
    i = open_paren + 1
    start = i
    while i < len(code):
        c = code[i]
        if c in "\"'":
            i = _skip_string(code, i)
        elif c == "`":
            i = _skip_template(code, i)
        elif c in "([{":
            i = _skip_balanced(code, i)
        elif c in ",)":
            break
        else:
            i += 1
    return code[start:i].strip()


_CALL = re.compile(r"(?<![\w.])(api\s*\.\s*get|downloadCsvExport)\s*(<)?")


def _call_paren(code: str, match: re.Match[str]) -> int | None:
    """Index of the call's `(`, past an optional generic argument list."""
    i = match.end()
    if match.group(2):
        depth = 1
        while i < len(code) and depth:
            if code[i] == "<":
                depth += 1
            elif code[i] == ">" and code[i - 1] != "=":
                depth -= 1
            elif code[i] in "{([":
                i = _skip_balanced(code, i)
                continue
            i += 1
    while i < len(code) and code[i] in " \t\r\n":
        i += 1
    return i if i < len(code) and code[i] == "(" else None


def _helpers(code: str) -> dict[str, str]:
    """`const name = (...) => \\`template\\`` arrow helpers in one file."""
    found = {}
    for m in re.finditer(r"const\s+(\w+)\s*=\s*\([^)]*\)\s*(?::[^=]+)?=>\s*`([^`]*)`", code):
        found[m.group(1)] = m.group(2)
    return found


def _normalise(expr: str, helpers: Mapping[str, str]) -> str | None:
    """A path argument as a template with `{}` placeholders, or None."""
    call = re.fullmatch(r"(\w+)\s*\([^)]*\)", expr)
    if call and call.group(1) in helpers:
        return _normalise("`" + helpers[call.group(1)] + "`", helpers)
    if expr[:1] in "\"'" and expr[-1:] == expr[:1]:
        return expr[1:-1].split("?", 1)[0]
    if expr[:1] == "`" and expr[-1:] == "`":
        body = expr[1:-1]
        out: list[str] = []
        i = 0
        while i < len(body):
            if body.startswith("${", i):
                end = _skip_balanced(body, i + 1)
                inner = body[i + 2 : end - 1].strip()
                resolved = (
                    _normalise(inner, helpers) if re.fullmatch(r"\w+\([^)]*\)", inner) else None
                )
                out.append(resolved if resolved is not None else "{}")
                i = end
            else:
                out.append(body[i])
                i += 1
        return "".join(out).split("?", 1)[0]
    return None


def frontend_get_paths(src_root: Path) -> tuple[dict[str, list[str]], list[str], int]:
    """GET path templates the app calls, where, and anything unreadable.

    Returns ``({template: [file:line, ...]}, unreadable, call_count)``.
    """
    paths: dict[str, list[str]] = {}
    unreadable: list[str] = []
    calls = 0
    for file in sorted(src_root.rglob("*.ts*")):
        if file.suffix not in {".ts", ".tsx"} or ".test." in file.name:
            continue
        rel = file.relative_to(src_root).as_posix()
        code = code_only(file.read_text(encoding="utf-8"))
        helpers = _helpers(code)
        for match in _CALL.finditer(blank_literals(code)):
            paren = _call_paren(code, match)
            if paren is None:
                continue  # an import or a type position, not a call
            if match.group(1) == "downloadCsvExport" and rel == "lib/csvExport.ts":
                continue  # the definition itself
            calls += 1
            where = f"{rel}:{code.count(chr(10), 0, match.start()) + 1}"
            arg = _first_argument(code, paren)
            template = _normalise(arg, helpers)
            if template is None:
                if PATH_FORWARDERS.get(rel) and match.group(1).startswith("api"):
                    continue
                unreadable.append(f"{where}: {arg}")
                continue
            paths.setdefault(template, []).append(where)
    return paths, unreadable, calls


def direct_fetch_calls(src_root: Path) -> dict[str, int]:
    """`fetch(` calls (not `.fetch(` or `prefetch(`) per file."""
    counts: dict[str, int] = {}
    for file in sorted(src_root.rglob("*.ts*")):
        if file.suffix not in {".ts", ".tsx"} or ".test." in file.name:
            continue
        code = blank_literals(code_only(file.read_text(encoding="utf-8")))
        n = len(re.findall(r"(?<![\w.$])fetch\s*\(", code))
        if n:
            counts[file.relative_to(src_root).as_posix()] = n
    return counts


# ---------------------------------------------------------------------------
# The checks, as functions over their inputs.
# ---------------------------------------------------------------------------


def _segments(template: str) -> list[str]:
    return ["{}" if s.startswith("{") else s for s in template.strip("/").split("/")]


def matches(pattern: str, concrete: str) -> bool:
    """*concrete* fits *pattern*; a `{}` segment in the pattern fits anything."""
    p, c = _segments(pattern), _segments(concrete)
    return len(p) == len(c) and all(a == "{}" or a == b for a, b in zip(p, c, strict=True))


def uncovered(
    frontend: Iterable[str], captures: Iterable[str], excluded: Iterable[str]
) -> list[str]:
    captured = list(captures)
    skipped = {"/".join(_segments(e)) for e in excluded}
    return sorted(
        f
        for f in frontend
        if "/".join(_segments(f)) not in skipped
        and not any(matches(f, c) or matches(c, f) for c in captured)
    )


def not_served(captures: Iterable[str], openapi_gets: Iterable[str]) -> list[str]:
    served = list(openapi_gets)
    return sorted(c for c in captures if not any(matches(o, c) for o in served))


def forbidden_captures(captures: Iterable[Capture]) -> list[str]:
    return sorted(c.path for c in captures if is_forbidden(re.sub(r"\{\w+\}", "x", c.path)))


# ---------------------------------------------------------------------------
# Fixtures.
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def frontend() -> tuple[dict[str, list[str]], list[str], int]:
    if not FRONTEND_SRC.is_dir():
        pytest.skip("apps/frontend is not in this checkout")
    return frontend_get_paths(FRONTEND_SRC)


@pytest.fixture(scope="module")
def openapi_gets() -> list[str]:
    from main import app

    return [path for path, ops in app.openapi()["paths"].items() if "get" in ops]


# ---------------------------------------------------------------------------
# The reader itself.
# ---------------------------------------------------------------------------


def test_reader_finds_every_call_and_reads_its_path(frontend) -> None:
    """The reader must see the calls it is supposed to judge.

    Every `api.get(` in the code (comments removed) is one call the reader
    either read or reported; a count below that means it skipped some.
    """
    paths, unreadable, calls = frontend
    assert unreadable == [], f"api.get calls whose path could not be read: {unreadable}"
    raw = 0
    for file in FRONTEND_SRC.rglob("*.ts*"):
        if file.suffix in {".ts", ".tsx"} and ".test." not in file.name:
            code = blank_literals(code_only(file.read_text("utf-8")))
            raw += len(re.findall(r"(?<![\w.])api\.get\b", code))
    assert calls >= raw, f"read {calls} calls, the source has {raw} api.get"
    assert raw >= 90, f"only {raw} api.get calls found; the reader is not reading the app"
    # Shapes that need the reader's special cases: a helper call, a nested
    # template, an encodeURIComponent placeholder, the CSV forwarder.
    for expected in (
        "/v1/projects/{}/security-checks",
        "/v1/projects/{}/security-checks/runs/{}/rules",
        "/v1/inventory/vulnerabilities/{}/projects",
        "/v1/projects/{}/vulnerabilities/export.csv",
        "/auth/me",
    ):
        assert expected in paths, f"{expected} not read from the frontend"


def test_reader_handles_comments_strings_and_regexes() -> None:
    src = (
        "// api.get('/v1/commented-out')\n"
        'const re = /"quoted"/;\n'
        "const s = 'api.get(\"/v1/in-a-string\")';\n"
        "api.get<{ a: string[] }>(`/v1/things/${encodeURIComponent(id)}/x`, { params });\n"
        "const root = (p: string) => `/v1/p/${p}/r`;\n"
        "api.get(`${root(pid)}/runs`);\n"
    )
    code = code_only(src)
    found = []
    for m in _CALL.finditer(blank_literals(code)):
        paren = _call_paren(code, m)
        if paren is not None:
            found.append(_normalise(_first_argument(code, paren), _helpers(code)))
    assert found == ["/v1/things/{}/x", "/v1/p/{}/r/runs"]


# ---------------------------------------------------------------------------
# The plan against the app and the API.
# ---------------------------------------------------------------------------


def test_every_frontend_get_is_captured_or_excluded(frontend) -> None:
    paths, _, _ = frontend
    missing = uncovered(paths, [c.path for c in CAPTURES], EXCLUDED)
    assert missing == [], (
        "GET paths the app calls that the static demo neither captures nor "
        f"excludes (add them to scripts/demo_capture/plan.py): "
        f"{ {m: paths[m] for m in missing} }"
    )


def test_the_coverage_check_reports_a_new_call() -> None:
    assert uncovered(["/v1/new/{}"], ["/v1/old/{x}"], {}) == ["/v1/new/{}"]
    assert uncovered(["/v1/p/{}/sbom/{}"], ["/v1/p/{id}/sbom/signature"], {}) == []
    assert uncovered(["/v1/new"], [], {"/v1/new": "why"}) == []


def test_every_exclusion_is_called_and_says_why(frontend) -> None:
    paths, _, _ = frontend
    called = {"/".join(_segments(p)) for p in paths}
    stale = [e for e in EXCLUDED if "/".join(_segments(e)) not in called]
    assert stale == [], f"EXCLUDED entries the app no longer calls: {stale}"
    vague = [e for e, why in EXCLUDED.items() if len(why.strip()) < 15]
    assert vague == [], f"EXCLUDED entries without a reason: {vague}"


def test_every_capture_is_a_get_the_api_serves(openapi_gets) -> None:
    missing = not_served({c.path for c in CAPTURES}, openapi_gets)
    assert missing == [], f"captured paths the API has no GET for: {missing}"
    assert not_served(["/v1/not-a-route"], openapi_gets) == ["/v1/not-a-route"]


def test_every_capture_is_called_by_the_app(frontend) -> None:
    paths, _, _ = frontend
    dead = [c.path for c in CAPTURES if not any(matches(f, c.path) for f in paths)]
    assert dead == [], f"captured paths no screen asks for: {dead}"


# ---------------------------------------------------------------------------
# What may never be captured.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/v1/admin/backup/trustedoss-2026-12-10.sql.gz/download",
        "/v1/admin/users/export",
        "/v1/admin/audit/export.csv",
        "/v1/user-anonymisation/awaiting-execution",
        "/v1/user-anonymisation",
        "/v1/user-anonymisation/requests/1",
    ],
)
def test_the_forbidden_list_covers(path: str) -> None:
    assert is_forbidden(path)
    assert is_forbidden(f"{path}?page=1")


@pytest.mark.parametrize(
    "path", ["/v1/admin/backup", "/v1/admin/users", "/v1/admin/audit", "/v1/admin/users/x"]
)
def test_the_forbidden_list_leaves_the_admin_screens_alone(path: str) -> None:
    assert not is_forbidden(path)


def test_no_capture_is_forbidden() -> None:
    assert forbidden_captures(CAPTURES) == []
    planted = (*CAPTURES, Capture("/v1/admin/backup/{name}/download", {"explore": 200}))
    assert forbidden_captures(planted) == ["/v1/admin/backup/{name}/download"]


def test_every_forbidden_path_the_app_calls_is_excluded(frontend) -> None:
    paths, _, _ = frontend
    called = [p for p in paths if is_forbidden(p.replace("{}", "x"))]
    assert len(called) >= 4, f"expected the four forbidden downloads in the app, got {called}"
    for path in called:
        assert "/".join(_segments(path)) in {"/".join(_segments(e)) for e in EXCLUDED}


# ---------------------------------------------------------------------------
# The plan's own consistency.
# ---------------------------------------------------------------------------


def test_every_placeholder_is_bound_by_its_source() -> None:
    def bound(name: str | None) -> set[str]:
        names: set[str] = set()
        while name:
            names |= set(SOURCES[name].fields)
            name = SOURCES[name].parent
        return names

    for capture in CAPTURES:
        needed = set(re.findall(r"\{(\w+)\}", capture.path + "".join(capture.queries)))
        assert needed <= bound(capture.source), (capture.path, needed - bound(capture.source))
        assert set(capture.expect) <= set(plan.ROLES), capture.path
        assert capture.expect, capture.path
    for name, source in SOURCES.items():
        assert source.parent is None or source.parent in SOURCES, name
        needed = set(re.findall(r"\{(\w+)\}", source.request))
        assert needed <= bound(source.parent), (name, needed)


def _seed_specs(name: str) -> list[tuple[str, ...]]:
    """The literal tuples assigned to *name* in scripts/seed_demo.py."""
    import ast

    tree = ast.parse((REPO_ROOT / "apps/backend/scripts/seed_demo.py").read_text("utf-8"))
    for node in ast.walk(tree):
        targets = [node.target] if isinstance(node, ast.AnnAssign) else getattr(node, "targets", [])
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            value = ast.literal_eval(node.value)  # type: ignore[attr-defined]
            return [tuple(item) for item in value]
    raise AssertionError(f"{name} not found in seed_demo.py")


def test_the_seed_slugs_are_the_seed_scripts() -> None:
    assert {slug for _, slug in _seed_specs("team_specs")} == plan.SEED_GROUP_SLUGS
    assert {slug for _, slug, _ in _seed_specs("project_specs")} == plan.SEED_PROJECT_SLUGS


def test_the_roles_are_the_static_apps_roles() -> None:
    source = (FRONTEND_SRC / "lib" / "staticDemo.ts").read_text(encoding="utf-8")
    match = re.search(r"STATIC_DEMO_ROLES\s*=\s*\[([^\]]*)\]", source)
    assert match, "STATIC_DEMO_ROLES not found in lib/staticDemo.ts"
    assert tuple(re.findall(r'"([^"]+)"', match.group(1))) == plan.ROLES


def test_a_status_set_is_explained() -> None:
    for capture in CAPTURES:
        if any(isinstance(v, frozenset) for v in capture.expect.values()):
            assert capture.note, f"{capture.path} accepts several statuses without saying why"


# ---------------------------------------------------------------------------
# Direct fetch calls bypass the static adapter.
# ---------------------------------------------------------------------------


def test_no_direct_fetch_outside_the_static_adapter() -> None:
    if not FRONTEND_SRC.is_dir():
        pytest.skip("apps/frontend is not in this checkout")
    counts = direct_fetch_calls(FRONTEND_SRC)
    outside = {f: n for f, n in counts.items() if not f.startswith(FETCH_ALLOWED)}
    assert outside == {}, f"direct fetch() calls do not go through the static adapter: {outside}"
    # The adapter reads the bundle with fetch(); finding it shows the count
    # can see a call at all.
    assert sum(n for f, n in counts.items() if f.startswith(FETCH_ALLOWED)) >= 1


def test_the_fetch_count_sees_a_call(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text(
        "// fetch('/in-a-comment')\nconst s = 'fetch(1)';\n"
        "queryClient.prefetch(x); obj.fetch(y);\nawait fetch(`/api/x`);\n",
        encoding="utf-8",
    )
    assert direct_fetch_calls(tmp_path) == {"a.ts": 1}
