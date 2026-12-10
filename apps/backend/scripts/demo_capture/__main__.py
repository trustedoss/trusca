# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Capture the static demo data bundle from a running read-only demo stack.

    cd apps/backend
    python -m scripts.demo_capture --base-url http://localhost:8000 --out /tmp/demo-data \\
        --secret-env SECRET_KEY --secret-env API_KEY_HMAC_SECRET --secret-env DATABASE_URL

The stack must be a fresh database seeded with ``seed_demo --demo-only`` and
a backend started with ``DEMO_READ_ONLY=true`` and
``DEMO_ALLOW_SANDBOX_SCANS=false``; the capture refuses a backend whose
``/health`` does not say so. Every ``--secret-env`` variable's value (and the
password inside it, for a URL) is searched for in the bundle, together with
the tokens the capture received, the host name and the checkout path.

Exit status 0 means the bundle is written and passed every check; 1 means it
did not, and the reasons are printed. A Markdown summary (files, bytes,
statuses per role) goes to stdout and, with ``--summary``, to that file.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from scripts.demo_capture import leak_check
from scripts.demo_capture.capture import (
    CaptureError,
    Client,
    RoleCapture,
    RoleSession,
    capture_role,
    check_roles,
    check_seed_identity,
    sign_in,
    write_bundle,
)
from scripts.demo_capture.lists import (
    capture_lists,
    check_sample_counts,
    load_registry,
    write_samples,
)
from scripts.demo_capture.plan import CAPTURES, ROLES, SAMPLES, SANDBOX_PROJECT_SLUG

# The seeded accounts' shared password when DEMO_SUPER_ADMIN_PASSWORD is not
# set (scripts/seed_demo.py, _DEV_DEMO_PASSWORD_DEFAULT).
_SEED_DEFAULT_PASSWORD = "DemoTest2026!"  # noqa: S105 - public demo fixture credential

REPO_ROOT = Path(__file__).resolve().parents[4]

# The lists the static app answers itself (shared with the frontend).
FULL_LIST_PARAMETER, LISTS = load_registry()


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m scripts.demo_capture")
    parser.add_argument(
        "--base-url", required=True, help="backend origin, e.g. http://localhost:8000"
    )
    parser.add_argument("--out", required=True, type=Path, help="bundle folder (emptied first)")
    parser.add_argument(
        "--secret-env",
        action="append",
        default=[],
        metavar="NAME",
        help="environment variable whose value must not appear in the bundle (repeatable)",
    )
    parser.add_argument(
        "--samples-out",
        type=Path,
        help=(
            "folder for the server's answers to the list samples, which the "
            "frontend's verify step compares its own with; kept out of the bundle"
        ),
    )
    parser.add_argument("--summary", type=Path, help="also write the Markdown summary here")
    parser.add_argument(
        "--mask-tokens",
        action="store_true",
        help="print GitHub Actions mask commands for the tokens received (CI only)",
    )
    return parser.parse_args(argv)


def _secret_values(names: Sequence[str]) -> list[tuple[str, str | None]]:
    pairs: list[tuple[str, str | None]] = []
    for name in names:
        value = os.getenv(name)
        pairs.append((name, value))
        if value and "://" in value:
            password = urlsplit(value).password
            if password:
                pairs.append((f"{name} password", password))
    return pairs


def _summary(results: dict[str, RoleCapture], out: Path, files: int) -> str:
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    lines = [
        "## Static demo bundle",
        "",
        f"{files} files, {size:,} bytes before compression.",
        "",
        "| Role | Files | Statuses |",
        "|---|---|---|",
    ]
    for role in ROLES:
        result = results[role]
        statuses = ", ".join(f"{s}: {n}" for s, n in sorted(result.statuses.items()))
        lines.append(f"| {role} | {len(result.files)} | {statuses} |")
    return "\n".join(lines) + "\n"


def run(
    client: Client,
    out: Path,
    password: str,
    secret_env: Sequence[str],
    *,
    mask_tokens: bool = False,
    samples_out: Path | None = None,
) -> str:
    """Capture, write and check the bundle; returns the summary."""
    health = client.get("/health", headers={})
    flags = json.loads(health.content) if health.status_code == 200 else {}
    if flags.get("demo_read_only") is not True or flags.get("demo_sandbox_scans") is not False:
        raise CaptureError(
            [
                "the backend is not a read-only demo without sandbox scans "
                f"(/health answered {health.status_code}: {flags})"
            ]
        )

    captured_at = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    problems: list[str] = []
    results: dict[str, RoleCapture] = {}
    samples: dict[str, list[dict[str, Any]]] = {}
    received: list[tuple[str, str | None]] = []
    for role in ROLES:
        token, cookies = sign_in(client, role, password)
        if mask_tokens:
            _mask([token, *cookies])
        received.append((f"{role} access token", token))
        received += [(f"{role} refresh cookie", c) for c in cookies]
        session = RoleSession(client, role, token)
        results[role] = capture_role(session, CAPTURES, problems)
        samples[role] = capture_lists(
            session, LISTS, FULL_LIST_PARAMETER, SAMPLES, CAPTURES, problems
        )
        results[role].statuses = Counter(f["status"] for f in results[role].files.values())
    problems += check_sample_counts(SAMPLES, [r for rs in samples.values() for r in rs], LISTS)
    problems += check_roles(results)
    problems += check_seed_identity(results)
    if problems:
        raise CaptureError(problems)

    if out.exists():
        shutil.rmtree(out)
    files = write_bundle(out, results, captured_at)
    try:
        _check_written(out, files, password, secret_env, received)
    except (CaptureError, ValueError):
        # A refused bundle must not outlive the run: a later step that
        # uploads or publishes the folder would ship it. The reasons name
        # rules and files, never the values found.
        shutil.rmtree(out)
        raise
    summary = _summary(results, out, files)
    if samples_out is not None:
        if samples_out.exists():
            shutil.rmtree(samples_out)
        count = write_samples(samples_out, samples)
        summary += f"\n{count} list sample answers kept for the browser comparison.\n"
    return summary


def _mask(values: Sequence[str]) -> None:
    """Ask GitHub Actions to hide *values* from every later log line."""
    for value in values:
        print(f"::add-mask::{value}", flush=True)


def _check_written(
    out: Path,
    files: int,
    password: str,
    secret_env: Sequence[str],
    received: Sequence[tuple[str, str | None]],
) -> None:
    known = leak_check.known_values(
        [
            *_secret_values(secret_env),
            *received,
            ("demo account password", password),
            ("host name", socket.gethostname()),
            ("checkout path", str(REPO_ROOT)),
            ("home directory", str(Path.home())),
            ("upload sandbox project slug", SANDBOX_PROJECT_SLUG),
        ]
    )
    # The plant test needs a clean file to plant into; the findings in the
    # others are reported by the full check below.
    texts = (p.read_text(encoding="utf-8") for p in sorted(out.rglob("*.json")))
    sample = next((t for t in texts if not leak_check.check_text("sample", t, known)), None)
    if sample is None:
        raise CaptureError(["every bundle file has findings; nothing clean to test the check on"])
    missed = leak_check.self_test(sample, known)
    if missed:
        raise CaptureError([f"the leak check did not catch a planted {m}" for m in missed])
    report = leak_check.check_bundle(out, known)
    problems: list[str] = []
    if report.files != files:
        problems.append(f"the leak check read {report.files} files, {files} were written")
    problems += [f"must not be public: {finding}" for finding in report.findings]
    if problems:
        raise CaptureError(problems)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    password = os.getenv("DEMO_SUPER_ADMIN_PASSWORD") or _SEED_DEFAULT_PASSWORD
    try:
        with httpx.Client(base_url=args.base_url, timeout=60.0) as client:
            summary = run(
                client,
                args.out,
                password,
                args.secret_env,
                mask_tokens=args.mask_tokens,
                samples_out=args.samples_out,
            )
    except (CaptureError, ValueError) as exc:
        print("static demo capture failed:", file=sys.stderr)
        for line in getattr(exc, "problems", [str(exc)]):
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(summary)
    if args.summary:
        args.summary.write_text(summary, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
