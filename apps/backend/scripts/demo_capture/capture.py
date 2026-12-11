# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run the capture plan against a live read-only demo stack.

For each role: sign in with the seeded account, resolve the id sources,
request every planned path and keep the answer. An answer whose status is
not the one the plan expects, a forbidden path, or an id source that comes
back empty is an error; all errors are collected and the capture fails if
there are any. The bundle layout is apps/frontend/src/lib/demoStatic/FORMAT.md.
"""

from __future__ import annotations

import base64
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from scripts.demo_capture.key import canonical_request_key, request_key_hash
from scripts.demo_capture.plan import (
    ACCOUNTS,
    CAPTURED_PROJECT_SLUGS,
    ROLES,
    SANDBOX_PROJECT_SLUG,
    SEED_GROUP_SLUGS,
    SEED_ORG_SLUG,
    SOURCES,
    Capture,
    Source,
    clean_body,
    is_forbidden,
)

# Response headers worth keeping (FORMAT.md, "Stored response").
KEPT_HEADERS = ("content-type", "content-disposition")

_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


class Response(Protocol):
    """The part of an HTTP response the capture reads (httpx.Response fits)."""

    @property
    def status_code(self) -> int: ...

    @property
    def headers(self) -> Mapping[str, str]: ...

    @property
    def content(self) -> bytes: ...


class Client(Protocol):
    """The part of an HTTP client the capture uses (httpx.Client fits)."""

    def get(self, url: str, *, headers: Mapping[str, str]) -> Response: ...

    def post(self, url: str, *, json: Any = None) -> Response: ...


class CaptureError(RuntimeError):
    """The capture cannot produce a bundle; ``problems`` says why."""

    def __init__(self, problems: Sequence[str]) -> None:
        super().__init__("\n".join(problems))
        self.problems = list(problems)


@dataclass
class RoleCapture:
    """What one role's pass produced."""

    role: str
    token: str
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    keys: dict[str, str] = field(default_factory=dict)  # file hash -> request key
    statuses: Counter[int] = field(default_factory=Counter)


def fill(template: str, binding: Mapping[str, str]) -> str:
    """*template* with its ``{name}`` placeholders taken from *binding*."""

    def one(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in binding:
            raise KeyError(f"{template}: no value for {{{name}}}")
        return binding[name]

    return _PLACEHOLDER.sub(one, template)


def _is_json(content_type: str) -> bool:
    media = content_type.split(";", 1)[0].strip().lower()
    return media == "application/json" or media.endswith("+json")


def _is_text(content_type: str) -> bool:
    media = content_type.split(";", 1)[0].strip().lower()
    return media.startswith("text/") or media in {"application/csv", "application/xml"}


def stored_response(response: Response, blank: tuple[str, ...] = ()) -> dict[str, Any]:
    """*response* in the bundle's stored form."""
    headers = {name: response.headers[name] for name in KEPT_HEADERS if name in response.headers}
    stored: dict[str, Any] = {"status": response.status_code}
    if headers:
        stored["headers"] = headers
    content = response.content
    if not content:
        return stored
    content_type = headers.get("content-type", "")
    if _is_json(content_type):
        body = json.loads(content)
        stored["body"] = clean_body(body, blank)
    elif _is_text(content_type):
        stored["body_text"] = content.decode("utf-8")
    else:
        stored["body_base64"] = base64.b64encode(content).decode("ascii")
    return stored


def list_at(body: object, path: str) -> list[dict[str, Any]] | None:
    """The objects at *path* in *body*; ``a.b`` is every ``b`` list in ``a``.

    ``None`` when a step is missing or not a list, so a misspelled path is
    told apart from an empty one.
    """
    current: list[object] = [body]
    for step in path.split("."):
        found: list[object] = []
        for node in current:
            value = node.get(step) if isinstance(node, dict) else None
            if not isinstance(value, list):
                return None
            found.extend(value)
        current = found
    return [item for item in current if isinstance(item, dict)]


class RoleSession:
    """One signed-in role: cached GETs and resolved id sources."""

    def __init__(self, client: Client, role: str, token: str) -> None:
        self.client = client
        self.result = RoleCapture(role=role, token=token)
        self._responses: dict[str, Response] = {}
        self._bindings: dict[str, list[dict[str, str]]] = {}

    @property
    def role(self) -> str:
        return self.result.role

    def get(self, path_and_query: str) -> tuple[str, Response]:
        key = canonical_request_key("GET", path_and_query)
        if key not in self._responses:
            self._responses[key] = self.client.get(
                path_and_query, headers={"Authorization": f"Bearer {self.result.token}"}
            )
        return key, self._responses[key]

    def bindings(self, name: str, problems: list[str]) -> list[dict[str, str]]:
        if name in self._bindings:
            return self._bindings[name]
        source: Source = SOURCES[name]
        parents = self.bindings(source.parent, problems) if source.parent else [{}]
        out: list[dict[str, str]] = []
        for parent in parents:
            _, response = self.get(fill(source.request, parent))
            if response.status_code != 200:
                problems.append(f"{self.role}: id source {name} answered {response.status_code}")
                continue
            items = list_at(json.loads(response.content), source.items)
            if items is None:
                problems.append(f"{self.role}: id source {name} has no list at {source.items}")
                continue
            for item in items:
                if any(item.get(k) != v for k, v in source.where.items()):
                    continue
                if name == "project" and item.get("slug") == SANDBOX_PROJECT_SLUG:
                    continue
                binding = dict(parent)
                for placeholder, key in source.fields.items():
                    value = item.get(key)
                    if value is None or value == "":
                        problems.append(f"{self.role}: id source {name} item has no {key}")
                        break
                    binding[placeholder] = str(value)
                else:
                    out.append(binding)
        # Ids that differ only in fields this source does not own repeat;
        # keep one binding per distinct value set.
        unique = list({tuple(sorted(b.items())): b for b in out}.values())
        if not unique and not source.may_be_empty:
            problems.append(f"{self.role}: id source {name} returned nothing")
        self._bindings[name] = unique
        return unique


def sign_in(client: Client, role: str, password: str) -> tuple[str, list[str]]:
    """Sign *role* in; returns the access token and any refresh cookie values."""
    response = client.post("/auth/login", json={"email": ACCOUNTS[role], "password": password})
    if response.status_code != 200:
        raise CaptureError([f"{role}: sign-in answered {response.status_code}"])
    token = json.loads(response.content)["access_token"]
    cookies = [
        part.split("=", 1)[1].split(";", 1)[0]
        for name, part in getattr(response.headers, "multi_items", lambda: [])()
        if name.lower() == "set-cookie" and "=" in part
    ]
    return str(token), [c for c in cookies if c]


def capture_role(
    session: RoleSession,
    plan: Sequence[Capture],
    problems: list[str],
) -> RoleCapture:
    """Request every planned path for *session*'s role and keep the answers."""
    role = session.role
    result = session.result
    for entry in plan:
        if role not in entry.expect:
            continue
        expected = entry.expect[role]
        allowed = expected if isinstance(expected, frozenset) else frozenset({expected})
        bindings = session.bindings(entry.source, problems) if entry.source else [{}]
        for binding in bindings:
            for query in entry.queries:
                path = fill(entry.path, binding)
                if is_forbidden(path):
                    problems.append(f"{role}: {path} is forbidden and must not be captured")
                    continue
                target = f"{path}?{fill(query, binding)}" if query else path
                key, response = session.get(target)
                if response.status_code not in allowed:
                    problems.append(
                        f"{role}: GET {target} answered {response.status_code}, "
                        f"the plan expects {sorted(allowed)}"
                    )
                    continue
                name = request_key_hash(key)
                result.files[name] = stored_response(response, entry.blanked)
                result.keys[name] = key
    result.statuses = Counter(stored["status"] for stored in result.files.values())
    return result


def check_roles(results: Mapping[str, RoleCapture]) -> list[str]:
    """Assertions over the finished roles: each is signed in as someone else.

    A capture that ran both roles with one token would write two identical
    folders; this catches it from three sides.
    """
    problems: list[str] = []
    me_name = request_key_hash(canonical_request_key("GET", "/auth/me"))
    ids: dict[str, object] = {}
    for role in ROLES:
        stored = results[role].files.get(me_name)
        if stored is None or stored["status"] != 200:
            problems.append(f"{role}: the bundle has no 200 /auth/me (FORMAT.md requires one)")
            continue
        ids[role] = stored["body"].get("id")
    if len(ids) == len(ROLES) and len(set(ids.values())) != len(ROLES):
        problems.append("every role's /auth/me is the same user")
    explore, dev = results["explore"].files, results["dev"].files
    admin_split = [
        name
        for name, stored in explore.items()
        if results["explore"].keys[name].startswith("GET /v1/admin/")
        and stored["status"] == 200
        and name in dev
        and dev[name]["status"] in {403, 404}
    ]
    if not admin_split:
        problems.append(
            "no admin screen answers 200 for explore and 403/404 for dev; "
            "the two roles were not captured as different users"
        )
    return problems


_SLUG_KEYS = frozenset({"slug", "project_slug", "team_slug", "group_slug"})


def _slugs(value: object) -> set[str]:
    """Every string under a slug key, at any depth."""
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _SLUG_KEYS and isinstance(item, str):
                found.add(item)
            else:
                found |= _slugs(item)
    elif isinstance(value, list):
        for item in value:
            found |= _slugs(item)
    return found


def _listed_slugs(result: RoleCapture, path: str) -> set[str] | None:
    stored = result.files.get(request_key_hash(canonical_request_key("GET", path)))
    if stored is None or stored["status"] != 200:
        return None
    return {str(i.get("slug")) for i in stored["body"].get("items", [])}


def check_seed_identity(results: Mapping[str, RoleCapture]) -> list[str]:
    """The bundle shows the demo seed and the capture's own data, nothing else.

    The administrator's project list must be exactly the seeded projects and
    the ones ``datasets`` adds, the group list exactly the seeded groups, and
    no response may name a slug outside them.
    """
    problems: list[str] = []
    allowed = CAPTURED_PROJECT_SLUGS | SEED_GROUP_SLUGS | {SEED_ORG_SLUG}
    explore = results["explore"]
    for path, expected in (
        ("/v1/projects?page=1&size=100", CAPTURED_PROJECT_SLUGS),
        ("/v1/groups?page=1&page_size=50", SEED_GROUP_SLUGS),
    ):
        listed = _listed_slugs(explore, path)
        if listed != set(expected):
            problems.append(
                f"explore: {path} lists {sorted(listed or [])}, expected {sorted(expected)}"
            )
    for role, result in results.items():
        for name, stored in sorted(result.files.items()):
            extra = _slugs(stored.get("body")) - allowed
            if extra:
                problems.append(
                    f"{role}: {result.keys[name]} names slugs "
                    "neither the seed nor the data step created"
                )
    return problems


def write_bundle(
    out: Path, results: Mapping[str, RoleCapture], captured_at: str | None = None
) -> int:
    """Write each role's files under *out*; returns how many were written.

    With *captured_at* (an ISO UTC time) a ``manifest.json`` records it at the
    root; the static app moves the dates of system events forward from it.
    """
    written = 0
    if captured_at is not None:
        out.mkdir(parents=True, exist_ok=True)
        (out / "manifest.json").write_text(
            json.dumps({"format": 1, "captured_at": captured_at}), encoding="utf-8"
        )
        written += 1
    for role, result in results.items():
        folder = out / role
        folder.mkdir(parents=True, exist_ok=True)
        for name, stored in sorted(result.files.items()):
            (folder / f"{name}.json").write_text(
                json.dumps(stored, ensure_ascii=False, separators=(",", ":")),
                encoding="utf-8",
            )
            written += 1
    return written
