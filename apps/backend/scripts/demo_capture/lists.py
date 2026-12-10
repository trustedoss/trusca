# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Full lists for the browser's list engine, and the server's answers to compare it with.

A list screen sends filters, sorts and pages in more combinations than any
bundle can hold, so the static app answers them itself
(apps/frontend/src/lib/demoStatic/lists/). It needs every row of each list:
for each list in ``lists.json`` (shared with the frontend) the capture pages
through the server and stores the rows under the list's request key with
``static_demo_list=full``.

The browser's answers are only as good as its copy of the server's query, so
the capture also sends the sample queries in ``plan.SAMPLES`` to the server
and keeps the answers outside the bundle. The frontend's verify step
(``npm run static-demo:verify``) runs its engine over the full lists and
fails on any answer that differs from the server's.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scripts.demo_capture.capture import Response, RoleSession, fill, stored_response
from scripts.demo_capture.key import canonical_request_key, request_key_hash
from scripts.demo_capture.plan import Capture, Sample, blank_keys

REGISTRY_PATH = Path(__file__).resolve().parents[4] / "apps/frontend/src/lib/demoStatic/lists.json"

# A server that keeps returning rows would otherwise page forever.
_MAX_PAGES = 1000


@dataclass(frozen=True)
class ListEntry:
    """One entry of ``lists.json``."""

    name: str
    path: str
    source: str | None
    paging: Mapping[str, Any]
    fixed: str = ""


def load_registry(path: Path = REGISTRY_PATH) -> tuple[str, tuple[ListEntry, ...]]:
    """The full-list parameter and the list entries of ``lists.json``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = tuple(
        ListEntry(
            name=item["name"],
            path=item["path"],
            source=item.get("source"),
            paging=item["paging"],
            fixed=item.get("fixed", ""),
        )
        for item in data["lists"]
    )
    return str(data["full_list_parameter"]), entries


def full_list_request(path: str, parameter: str) -> str:
    """The request under which *path*'s full list is stored (the frontend's ``fullListRequest``)."""
    return f"{path}?{parameter}=full"


def _join(*parts: str) -> str:
    return "&".join(p for p in parts if p)


def _page_query(paging: Mapping[str, Any], page: int, fetched: int) -> str:
    style = paging["style"]
    size = int(paging["max"])
    if style == "offset":
        return f"{paging['size']}={size}&{paging['offset']}={fetched}"
    if style == "page":
        return f"{paging['page']}={page}&{paging['size']}={size}"
    if style == "none":
        return ""
    raise ValueError(f"unknown paging style {style!r}")


def items_of(body: Any, paging: Mapping[str, Any]) -> list[Any] | None:
    """The row list of a list body, or ``None`` if it has none."""
    rows = body.get(paging.get("items", "items")) if isinstance(body, dict) else None
    return rows if isinstance(rows, list) else None


def fetch_full_list(
    get: Callable[[str], tuple[str, Response]],
    entry: ListEntry,
    path: str,
    problems: list[str],
    role: str,
) -> tuple[Response, dict[str, Any] | None]:
    """Page through *path*: ``(first response, body holding every row)``.

    *get* is ``RoleSession.get``. The body is ``None`` when the first page is
    not a 200 (the caller stores that answer as it is) or when paging went
    wrong, which is then in *problems*.
    """
    paging = entry.paging
    rows: list[Any] = []
    first: tuple[Response, dict[str, Any]] | None = None
    for page in range(1, _MAX_PAGES + 1):
        query = _join(_page_query(paging, page, len(rows)), entry.fixed)
        _, response = get(f"{path}?{query}" if query else path)
        if response.status_code != 200:
            if first is None:
                return response, None
            problems.append(f"{role}: {path} page {page} answered {response.status_code}")
            return first[0], None
        body = json.loads(response.content)
        found = items_of(body, paging)
        if found is None:
            problems.append(f"{role}: {path} has no list at {paging.get('items', 'items')}")
            return response, None
        first = first if first is not None else (response, body)
        rows.extend(found)
        total = body.get("total")
        if paging["style"] == "none" or not found:
            break
        if isinstance(total, int) and len(rows) >= total:
            break
        if not isinstance(total, int) and len(found) < int(paging["max"]):
            break
    else:
        problems.append(f"{role}: {path} did not end within {_MAX_PAGES} pages")
        return response, None
    assert first is not None
    total = first[1].get("total")
    if isinstance(total, int) and total != len(rows):
        problems.append(f"{role}: {path} lists {len(rows)} rows, its total says {total}")
    ids = [row.get("id") for row in rows if isinstance(row, dict) and "id" in row]
    if len(ids) != len(set(ids)):
        problems.append(f"{role}: {path} repeats rows across pages")
    full = dict(first[1])
    full[paging.get("items", "items")] = rows
    return first[0], full


def capture_lists(
    session: RoleSession,
    entries: Sequence[ListEntry],
    parameter: str,
    samples: Mapping[str, Sequence[Sample]],
    plan: Sequence[Capture],
    problems: list[str],
) -> list[dict[str, Any]]:
    """Store each list's full list for *session*'s role; return the sample answers.

    A list is requested for the roles its capture entry (same path in *plan*)
    names, and must get the status that entry expects. A full list that is
    not a 200 (a developer's 404 on an admin list) is stored as answered, and
    the static app returns it for every query on that list.
    """
    role = session.role
    records: list[dict[str, Any]] = []
    for entry in entries:
        matching = [c for c in plan if c.path == entry.path]
        if not matching:
            problems.append(f"list {entry.name}: no capture entry for {entry.path}")
            continue
        capture = matching[0]
        if role not in capture.expect:
            continue
        expected = capture.expect[role]
        allowed = expected if isinstance(expected, frozenset) else frozenset({expected})
        bindings = session.bindings(entry.source, problems) if entry.source else [{}]
        for binding in bindings:
            path = fill(entry.path, binding)
            response, full = fetch_full_list(session.get, entry, path, problems, role)
            if response.status_code not in allowed:
                problems.append(
                    f"{role}: full list {path} answered {response.status_code}, "
                    f"the plan expects {sorted(allowed)}"
                )
                continue
            key = canonical_request_key("GET", full_list_request(path, parameter))
            if response.status_code != 200:
                stored = stored_response(response)
            elif full is None:
                continue
            else:
                stored = stored_response(response, capture.blank)
                stored["body"] = blank_keys(full, capture.blank) if capture.blank else full
            name = request_key_hash(key)
            session.result.files[name] = stored
            session.result.keys[name] = key
            if response.status_code != 200:
                continue
            for sample in samples.get(entry.name, ()):
                query = fill(sample.query, binding)
                _, answer = session.get(f"{path}?{query}" if query else path)
                if answer.status_code != 200:
                    problems.append(
                        f"{role}: sample GET {path}?{query} answered {answer.status_code}"
                    )
                    continue
                body = json.loads(answer.content)
                if capture.blank:
                    body = blank_keys(body, capture.blank)
                record = sample_record(entry, path, query, answer.status_code, body)
                record["template_query"] = sample.query
                record["role"] = role
                records.append(record)
    return records


def sample_record(
    entry: ListEntry, path: str, query: str, status: int, body: Any
) -> dict[str, Any]:
    """One server answer the verify step compares the browser's with."""
    return {"list": entry.name, "path": path, "query": query, "status": status, "body": body}


def check_sample_counts(
    samples: Mapping[str, Sequence[Sample]],
    records: Sequence[dict[str, Any]],
    entries: Sequence[ListEntry],
) -> list[str]:
    """Every sample returned at least its ``min_items`` rows over all roles and ids."""
    by_name = {e.name: e for e in entries}
    counts: dict[tuple[str, str], int] = {}
    for record in records:
        entry = by_name[record["list"]]
        rows = items_of(record["body"], entry.paging) or []
        key = (record["list"], record["template_query"])
        counts[key] = counts.get(key, 0) + len(rows)
    problems: list[str] = []
    for name, plan in samples.items():
        for sample in plan:
            got = counts.get((name, sample.query), 0)
            if got < sample.min_items:
                problems.append(
                    f"sample {name} ?{sample.query} returned {got} rows, "
                    f"the plan expects at least {sample.min_items}"
                )
    return problems


def write_samples(out: Path, records: Mapping[str, Sequence[dict[str, Any]]]) -> int:
    """Write each role's server answers to ``<out>/<role>.json``; returns how many."""
    out.mkdir(parents=True, exist_ok=True)
    written = 0
    for role, items in records.items():
        (out / f"{role}.json").write_text(
            json.dumps(list(items), ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
        )
        written += len(items)
    return written
