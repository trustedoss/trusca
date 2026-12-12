# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Demo SaaS dataset seed — Chore F (GCP Demo SaaS bundle).

Populates a fresh database with a realistic-looking demo dataset so a fresh
visitor lands on a portal that actually has projects, scans, CVEs, and
notifications to look at instead of an empty dashboard.

The script is **idempotent**: running twice yields the same dataset. We
identify "demo" rows by stable slugs (``Organization.slug='demo-org'`` etc.)
and short-circuit when we find them.

Allowed environments
--------------------

Like ``scripts/seed_e2e_user.py --super-admin``, this script can mint a
super-admin and is therefore guarded behind a runtime ``APP_ENV`` allow-list
(``dev`` / ``demo``). Any other value (``prod``, ``test``, ``staging``,
unset) refuses with exit code 1.

We use ``demo`` rather than ``ci`` because the Cloud Run backend deploy
sets ``APP_ENV=demo`` (see ``terraform/modules/cloud_run_backend/main.tf``).
``test`` is excluded specifically — the pytest suite must not invoke this
script as a side-effect.

Dataset shape
-------------

  * 1 organization        — "Demo Org"  (slug ``demo-org``)
  * 3 teams               — "Frontend" / "Backend" / "Security"
  * 6 users               — 1 super_admin + 3 team_admins + 1 developer
                            + 1 explorer (the address the login page prints;
                            a super_admin with a Frontend group_admin
                            membership)
  * 5 projects            — assorted teams; each with 1 succeeded scan
  * 2 of 5 projects       — 10 fake CVEs each (2 critical / 3 high / 3 medium / 2 low)
                            + 5 license findings (mix of permissive / copyleft / forbidden)
  * 1 of 5 projects       — 3 in-app notifications (mix read / unread)
  * 5 of 5 projects       - security check runs from recorded tool output
                            (``_DEMO_SECURITY_CHECKS``; skipped without a
                            writable SECURITY_CHECK_STORAGE_PATH)

Output
------

A single JSON line on stdout matching the ``seed_e2e_user.py`` contract::

    {"users": [{"email": "...", "role": "...", "id": "..."}],
     "projects": [{"id": "...", "name": "...", "team": "..."}],
     "ok": true}

Exit codes
----------

  0 — success (or already seeded)
  1 — refused (APP_ENV not allowed, or runtime failure)
  2 — argument error
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

# Allow running the script from any cwd — adds the backend root to sys.path
# so `from core.config import database_url` resolves the same way as
# seed_e2e_user.py.
BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# feat/demo-sandbox-scan — the sandbox project's name is owned by the write
# guard (services.scan_service) so the seed and the H-2 guard can never drift.
# Imported at module level (after the sys.path insertion above) and re-exported
# here for the shared-vocabulary contract test. This pulls only ORM class
# definitions — no DB connection — so ``seed_demo --help`` still works env-free.
# The security check seed module holds plain dataclasses and file names here;
# its database work is imported lazily.
from scripts import security_check_seed as scs  # noqa: E402
from scripts.security_check_seed import SeedProject, SeedRun  # noqa: E402
from services.demo_scope import DEMO_ORG_SLUG  # noqa: E402
from services.scan_service import (  # noqa: E402
    DEMO_SANDBOX_PROJECT_NAME as DEMO_SANDBOX_PROJECT_NAME,
)
from services.scan_service import DEMO_SANDBOX_PROJECT_SLUG  # noqa: E402

# Allowed APP_ENV values for running this script. Mirrors the
# ``--super-admin`` guard in seed_e2e_user.py with ``demo`` added so the
# Cloud Run deploy can run a one-off seed Job. ``test`` is intentionally
# excluded — the unit test suite must not invoke this script.
_ALLOWED_ENVS = frozenset({"dev", "demo"})

# Stable identifiers that we use to detect "already seeded" so the script
# is idempotent. Changing any of these counts as a fresh demo dataset.
# Shared with services.demo_scope, which narrows the admin screens to this
# organisation on the public read-only demo.
_DEMO_ORG_SLUG = DEMO_ORG_SLUG
_DEMO_SUPER_ADMIN_EMAIL = "admin@demo.trustedoss.dev"

# The address the public login page prints for a first-time visitor. Kept as a
# named constant because the frontend hard-codes the same string
# (apps/frontend/src/pages/auth/DemoCredentialsHint.tsx) and the two have to
# agree — a visitor who clicks "fill demo credentials" and cannot sign in has
# no way to tell which side is wrong.
_DEMO_EXPLORE_EMAIL = "explore@demo.trustedoss.dev"

# feat/demo-sandbox-scan — the single project a public-demo visitor scans /
# ingests into when the demo opts into sandbox writes (DEMO_READ_ONLY +
# DEMO_ALLOW_SANDBOX_SCANS). Lives in the Backend team so the seeded developer
# account (dev@demo.trustedoss.dev) can trigger scans (require_role developer).
# Shared with the write guard in services.scan_service, which matches the
# sandbox by this slug inside the demo organisation.
_DEMO_SANDBOX_SLUG = DEMO_SANDBOX_PROJECT_SLUG

# W6-chore-seed (A) — fixed dev default for the demo super-admin password.
# Mirrors the ``DemoTest2026!`` constant used across the in-app demo test
# accounts ([[project_demo_test_setup]]) so a developer running ``seed_demo``
# repeatedly never needs to recover a password from a scrolled-away log line.
# Production / Cloud Run demo deploys ALWAYS pin this via the
# ``DEMO_SUPER_ADMIN_PASSWORD`` env var (Secret Manager) — this default only
# applies when ``APP_ENV`` is dev or demo AND the env var is unset. The
# 12-char length satisfies the existing minimum policy check.
_DEV_DEMO_PASSWORD_DEFAULT = "DemoTest2026!"  # noqa: S105 — dev fixture credential


def _resolve_demo_password() -> str:
    """Resolve the demo super-admin password at runtime (W6-chore-seed A).

    Resolution order:
      1. ``DEMO_SUPER_ADMIN_PASSWORD`` env var if set (must be ≥ 12 chars).
         This is the **recommended** path for the demo deploy: provision the
         value in Secret Manager (terraform ``demo_super_admin_password``) so
         the daily reset Job never has to fall back to the dev default.
      2. ``APP_ENV`` ∈ {``dev``, ``demo``} **without** the env var set →
         the fixed dev default :data:`_DEV_DEMO_PASSWORD_DEFAULT`. The dev
         default is documented across the demo seeding flow so it survives a
         re-seed cycle (the prior random-token-per-run behaviour locked
         developers out the moment the seed log scrolled off the terminal).
      3. ``RuntimeError`` for any other ``APP_ENV`` (production guard
         unchanged — production never uses this path).

    The fixed default is intentionally stable across runs: an operator running
    ``seed_demo`` repeatedly during local development or after a ``dev-reset``
    must be able to log back in without hunting through stdout. Production
    deploys take path (1) via Secret Manager; the default is *never* what
    runs in ``demo`` / ``prod`` Cloud Run Jobs (those provision the env var
    via terraform).

    Called at runtime per CLAUDE.md core rule #11 (no module-level env
    caching). The 12-char minimum mirrors the prior policy and the
    ``create_super_admin`` bootstrap guard.
    """
    explicit = os.getenv("DEMO_SUPER_ADMIN_PASSWORD")
    if explicit:
        if len(explicit) < 12:
            raise RuntimeError(
                "DEMO_SUPER_ADMIN_PASSWORD must be at least 12 characters."
            )
        return explicit
    app_env = os.getenv("APP_ENV", "dev").lower()
    if app_env not in _ALLOWED_ENVS:
        raise RuntimeError(
            "DEMO_SUPER_ADMIN_PASSWORD is required when APP_ENV is "
            f"{app_env!r}; refusing to fall back to the dev default "
            "outside dev/demo."
        )
    # Emit a single advisory line so the operator (a) knows which credential
    # is in effect after the seed run and (b) is steered to the env-var path
    # for any real (Cloud Run) deploy. Masked email per CLAUDE.md §5.
    from core.logging import mask_pii  # local import — keeps tests dep-light

    print(
        json.dumps(
            {
                "event": "seed_demo.dev_default_password_applied",
                "email": mask_pii(_DEMO_SUPER_ADMIN_EMAIL),
                "app_env": app_env,
                "note": (
                    "The dev default demo password is in effect. Set "
                    "DEMO_SUPER_ADMIN_PASSWORD (via Secret Manager / "
                    "terraform demo_super_admin_password) to pin a "
                    "production-grade credential."
                ),
            }
        ),
        flush=True,
    )
    return _DEV_DEMO_PASSWORD_DEFAULT

# Realistic fake CVE catalog. Severity buckets match VULN_SEVERITY_VALUES.
# external_id format: CVE-YYYY-NNNNN. We use the 90000 range so the values
# never collide with a real CVE if these rows leak into search.
_CVE_BANK: tuple[tuple[str, str, str, str], ...] = (
    # (external_id, severity, summary, source)
    ("CVE-2024-99001", "critical", "Authenticated RCE in template renderer.", "NVD"),
    ("CVE-2024-99002", "critical", "Path traversal allows arbitrary file read.", "NVD"),
    ("CVE-2024-99003", "high", "Prototype pollution in deep-merge utility.", "GHSA"),
    ("CVE-2024-99004", "high", "ReDoS in URL parser regex.", "NVD"),
    ("CVE-2024-99005", "high", "SSRF via unvalidated webhook target.", "OSV"),
    ("CVE-2024-99006", "medium", "Open redirect in OAuth callback handler.", "NVD"),
    ("CVE-2024-99007", "medium", "XSS in user-controlled error message.", "GHSA"),
    ("CVE-2024-99008", "medium", "Timing attack in token comparison.", "NVD"),
    ("CVE-2024-99009", "low", "Verbose stack trace exposed on 500.", "NVD"),
    ("CVE-2024-99010", "low", "Outdated dependency notice.", "OSV"),
)

# Per-project CVE plan: 2 critical / 3 high / 3 medium / 2 low = 10.
_CVE_PLAN: tuple[str, ...] = tuple(cve[0] for cve in _CVE_BANK)

# Fake license catalog — mix of permissive, copyleft, forbidden.
_LICENSE_BANK: tuple[tuple[str, str, str], ...] = (
    # (spdx_id, name, category)
    ("MIT", "MIT License", "allowed"),
    ("Apache-2.0", "Apache License 2.0", "allowed"),
    ("BSD-3-Clause", "BSD 3-Clause", "allowed"),
    ("LGPL-2.1-only", "GNU Lesser General Public License v2.1", "conditional"),
    ("GPL-3.0-only", "GNU General Public License v3.0", "forbidden"),
)

# Demo component bank. The first five map 1:1 to _LICENSE_BANK so every
# license finding has a believable package name in the UI. All ten give each
# entry in _CVE_BANK (10 CVEs) its own component, so the scan_components
# uniqueness constraint (scan_id, component_version_id, dependency_path) never
# collides — the CVE loop indexes this bank by `cve_idx`, which runs 0..9.
_COMPONENT_BANK: tuple[tuple[str, str, str], ...] = (
    # (purl, package_type, name)
    ("pkg:npm/lodash", "npm", "lodash"),
    ("pkg:pypi/requests", "pypi", "requests"),
    ("pkg:maven/org.springframework/spring-core", "maven", "spring-core"),
    ("pkg:npm/readline-sync", "npm", "readline-sync"),
    ("pkg:pypi/pyyaml", "pypi", "PyYAML"),
    ("pkg:npm/axios", "npm", "axios"),
    ("pkg:pypi/jinja2", "pypi", "Jinja2"),
    ("pkg:maven/com.fasterxml.jackson.core/jackson-databind", "maven", "jackson-databind"),
    ("pkg:npm/minimist", "npm", "minimist"),
    ("pkg:golang/github.com/gin-gonic/gin", "golang", "gin"),
)

# Fix version per CVE (aligned to _CVE_BANK / _CVE_PLAN by index, since both
# loops share the same enumerate(_CVE_PLAN) index when building findings
# below). Real scans populate VulnerabilityFinding.fixed_version from the
# scanner (services.vulnerability_matching._extract_fixed_version); the demo
# seed has no scanner run, so it must supply believable values itself,
# otherwise the "수정 버전" / "권장 업그레이드" UI has nothing to show.
#
# CVE-2024-99001 (lodash) is deliberately None, not gin: the verify-specs
# oracle's F_NEW fixture (tests/verify-specs/specs/vulnerabilities.json) keys
# on this exact CVE id as its "fix version unknown" case
# (TC-VULN-06-005/009/011). Assigning it a version here (as an earlier
# revision of this bank did) makes those three checks fail nightly with a
# real fixed_version where the oracle expects null - the "no known fix"
# empty state still needs a demonstrable case, so gin gets a version instead.
_FIXED_VERSION_BANK: tuple[str | None, ...] = (
    None,  # CVE-2024-99001 lodash - kept null, see note above
    "2.32.0",  # CVE-2024-99002 requests
    "6.1.6",  # CVE-2024-99003 spring-core
    "1.4.10",  # CVE-2024-99004 readline-sync
    "6.0.2",  # CVE-2024-99005 PyYAML
    "1.7.4",  # CVE-2024-99006 axios
    "3.1.4",  # CVE-2024-99007 Jinja2
    "2.17.1",  # CVE-2024-99008 jackson-databind
    "1.2.8",  # CVE-2024-99009 minimist
    "1.9.1",  # CVE-2024-99010 gin
)

# Per-license obligations so the Obligations tab and the NOTICE-file generator
# have content in the demo. Obligations are a separate table keyed by license,
# surfaced only when their license appears in a project's latest scan — every
# spdx_id below is in _LICENSE_BANK, which the license-finding loop attaches to
# the two CVE-target projects.
_OBLIGATION_BANK: tuple[tuple[str, str, str], ...] = (
    # (spdx_id, kind, text)
    (
        "MIT",
        "notice",
        "Include the copyright notice and the permission notice in all copies "
        "or substantial portions of the software.",
    ),
    (
        "Apache-2.0",
        "notice",
        "Retain the NOTICE file and all attribution notices; state significant "
        "changes made to the files.",
    ),
    (
        "Apache-2.0",
        "patent",
        "Apache-2.0 includes an express patent grant that terminates for a party "
        "who initiates patent litigation over the work.",
    ),
    (
        "BSD-3-Clause",
        "notice",
        "Reproduce the copyright notice, the condition list, and the disclaimer "
        "in the documentation and other materials.",
    ),
    (
        "LGPL-2.1-only",
        "source-disclosure",
        "Provide the source of the LGPL library (or a written offer) and allow "
        "the end user to relink against a modified version.",
    ),
    (
        "GPL-3.0-only",
        "source-disclosure",
        "Convey the complete corresponding source under GPL-3.0 to every "
        "recipient of the binary.",
    ),
    (
        "GPL-3.0-only",
        "copyleft",
        "Keep the GPL-3.0 license text, copyright notices, and the 'no warranty' "
        "disclaimers intact in all conveyed copies.",
    ),
)


# DevSecOps history of the five demo projects (scripts.security_check_seed).
# Each run is a recorded tool output; ``days_ago`` places it against
# DEVSECOPS_APPLIED_WINDOW_DAYS (30 by default). Every seeded project also gets
# its ``sca`` run from its seeded scan. With the default windows the matrix
# reads:
#
#   portal-api     level 3, every check covered, DAST included; the secret
#                  detection and SAST runs on main come from a designated
#                  evidence key
#   portal-web     level 3 with container and IaC declared not applicable
#   scan-pipeline  level 3 with a stale container check (45 days)
#   portal-mobile  level 2: SAST failed yesterday after a success, container
#                  and IaC never ran
#   vuln-feed      level 1: no secret detection run
#
# tests/integration/test_seed_demo_security_checks_db.py holds these states
# against the dashboard service.
_DEMO_SECURITY_CHECKS: dict[str, SeedProject] = {
    "portal-api": SeedProject(
        runs=(
            SeedRun("secret_detection", (scs.GITLEAKS_PR,), 3, trigger="pull_request"),
            SeedRun("secret_detection", (scs.GITLEAKS_SQUASH,), 2, evidence_key=True),
            SeedRun("sast", (scs.SEMGREP,), 20),
            SeedRun("sast", (scs.SEMGREP_SHIFT,), 2, evidence_key=True),
            SeedRun("container", (scs.TRIVY_IMAGE,), 2, reported_outcome="failed"),
            SeedRun("iac", (scs.CHECKOV,), 6),
            SeedRun("dast", (scs.ZAP,), 4, trigger="schedule"),
        ),
        evidence_checks=("secret_detection", "sast"),
    ),
    "portal-web": SeedProject(
        runs=(
            SeedRun("secret_detection", (scs.GITLEAKS_SHIFT,), 1),
            SeedRun("sast", (scs.SEMGREP_PARSE_ERROR,), 1),
        ),
        not_applicable={
            "container": "Published as static files to a CDN; no container image is built.",
            "iac": "No infrastructure code in this repository; hosting is managed centrally.",
        },
    ),
    "scan-pipeline": SeedProject(
        runs=(
            SeedRun("secret_detection", (scs.GITLEAKS_DIR,), 5),
            SeedRun("sast", (scs.SEMGREP,), 6),
            SeedRun("container", (scs.GRYPE_IMAGE,), 45),
            SeedRun("iac", (scs.CHECKOV_SHIFT,), 4),
        ),
    ),
    "portal-mobile": SeedProject(
        runs=(
            SeedRun("secret_detection", (scs.GITLEAKS_SWAP,), 1),
            SeedRun("sast", (scs.SEMGREP,), 12),
            # A job that merged its SAST and IaC outputs into one file.
            SeedRun("sast", (scs.SEMGREP_SHIFT, scs.CHECKOV), 1, reported_outcome="failed"),
        ),
    ),
    "vuln-feed": SeedProject(
        runs=(
            SeedRun("sast", (scs.SEMGREP_SHIFT,), 5),
            SeedRun("sca", (scs.GRYPE_DIR,), 3),
            SeedRun("container", (scs.GRYPE_IMAGE,), 3),
        ),
    ),
}


def _refuse_outside_safe_env() -> None:
    """Refuse to run when ``APP_ENV`` is not in the allow-list.

    Reads ``os.getenv("APP_ENV")`` at call time so monkeypatching the env
    after import flips the decision (CLAUDE.md core rule #11 — runtime env
    reads, no module-level caching).
    """
    current = (os.getenv("APP_ENV") or "").strip().lower()
    if current in _ALLOWED_ENVS:
        return
    allowed = sorted(_ALLOWED_ENVS)
    print(
        "Refusing to run seed_demo.py: APP_ENV="
        f"{current or '<unset>'} not in {{{', '.join(allowed)}}}. "
        "Set APP_ENV=demo (or dev) to override.",
        file=sys.stderr,
    )
    raise SystemExit(1)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Seed a realistic demo dataset (org / teams / users / projects "
            "/ scans / CVEs / notifications). Idempotent. Allowed envs: dev, demo."
        )
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help=(
            "Validate APP_ENV + parse args but skip all DB work. Used by the "
            "unit smoke test so it does not need a live Postgres."
        ),
    )
    parser.add_argument(
        "--demo-only",
        action="store_true",
        default=False,
        help=(
            "Seed only the human-facing demo dataset and skip the "
            "_seed_verify_baseline fixtures (fx-appr, 'Project …' probe rows) "
            "that the vendored verify specs assume. Use for quickstart/demo "
            "stacks where the project list must match the documented 5 "
            "projects. The default (no flag) keeps the seed-baseline "
            "agreement with the verification team intact "
            "(tests/verify-specs/PROVENANCE.md)."
        ),
    )
    return parser.parse_args(argv)


# ---------------------------------------------------------------------------
# Seed implementation.
# ---------------------------------------------------------------------------


async def _seed(demo_only: bool = False) -> dict[str, Any]:  # noqa: PLR0915 — single linear seed reads better than 6 helpers
    """Run the seed against the live Postgres pointed at by ``DATABASE_URL``.

    ``demo_only=True`` skips the ``_seed_verify_baseline`` fixtures so the
    stack matches the quickstart's documented 5-project demo exactly.

    Returns a JSON-serializable summary that the caller prints as a single
    stdout line.
    """
    # Defense-in-depth: re-check the env guard inside _seed so the helper
    # cannot be bypassed by calling it directly (e.g. from a future test).
    _refuse_outside_safe_env()

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import (
        AsyncSession,
        async_sessionmaker,
        create_async_engine,
    )

    from core.config import database_url
    from core.security import hash_password
    from models import (
        Component,
        ComponentApproval,
        ComponentVersion,
        License,
        LicenseFinding,
        Membership,
        Notification,
        OAuthIdentity,
        Obligation,
        Organization,
        Project,
        Scan,
        ScanComponent,
        Team,
        User,
        Vulnerability,
        VulnerabilityFinding,
    )

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    try:
        async with factory() as session:
            # ── Idempotency guard ──────────────────────────────────────────
            existing_org = (
                await session.execute(
                    select(Organization).where(Organization.slug == _DEMO_ORG_SLUG)
                )
            ).scalar_one_or_none()
            if existing_org is not None:
                # Already seeded — top up the verification baseline (PR-4;
                # idempotent) so an existing dev stack also satisfies the
                # vendored verify specs, then return the same JSON contract.
                # --demo-only skips the top-up (it does NOT remove baseline
                # rows a previous full seed created).
                # feat/demo-sandbox-scan: seed the sandbox project on the
                # already-seeded path too (idempotent) so an upgraded demo stack
                # gains it. Regardless of --demo-only — it is core demo surface,
                # not a verify-baseline fixture.
                sandbox_id = await _seed_demo_sandbox(session)
                fixed_versions_updated = await _backfill_demo_fixed_versions(session)
                await session.commit()
                security_checks = await _seed_demo_security_checks(session)
                baseline = (
                    None if demo_only else await _seed_verify_baseline(session)
                )
                existing_summary = await _collect_existing_summary(session, existing_org)
                existing_summary["verify_baseline"] = baseline
                existing_summary["demo_sandbox"] = sandbox_id
                existing_summary["fixed_versions_updated"] = fixed_versions_updated
                existing_summary["security_checks"] = security_checks
                return existing_summary

            # ── Organization ───────────────────────────────────────────────
            org = Organization(name="Demo Org", slug=_DEMO_ORG_SLUG)
            session.add(org)
            await session.flush()

            # ── Teams (3) ──────────────────────────────────────────────────
            team_specs = [
                ("Frontend", "frontend"),
                ("Backend", "backend"),
                ("Security", "security"),
            ]
            teams: dict[str, Team] = {}
            for tname, tslug in team_specs:
                team = Team(organization_id=org.id, name=tname, slug=tslug)
                session.add(team)
                teams[tslug] = team
            await session.flush()

            # ── Users (6) ──────────────────────────────────────────────────
            hashed_password = hash_password(_resolve_demo_password())

            super_admin = User(
                email=_DEMO_SUPER_ADMIN_EMAIL,
                hashed_password=hashed_password,
                full_name="Demo Super Admin",
                is_active=True,
                is_superuser=True,
                is_verified=True,
            )
            session.add(super_admin)

            team_admin_users: dict[str, User] = {}
            for tslug, _team in teams.items():
                u = User(
                    email=f"{tslug}-admin@demo.trustedoss.dev",
                    hashed_password=hashed_password,
                    full_name=f"{tslug.title()} Admin",
                    is_active=True,
                    is_superuser=False,
                    is_verified=True,
                )
                session.add(u)
                team_admin_users[tslug] = u

            developer = User(
                email="dev@demo.trustedoss.dev",
                hashed_password=hashed_password,
                full_name="Demo Developer",
                is_active=True,
                is_superuser=False,
                is_verified=True,
            )
            session.add(developer)

            # The account the public login page offers to a first-time visitor.
            #
            # It exists because the team-named admins do not read as team names
            # on that screen. The login page shows one address and no other
            # context, so `frontend-admin@` was being read as "the account that
            # shows you the frontend" — as if the portal had a frontend view and
            # a backend view and you picked one at sign-in. It does not; the
            # account decides which team's data you see, and the teams happen to
            # be named after disciplines.
            #
            # `explore@` promises nothing about what you will see, which is the
            # point. It sits in Frontend because that team carries the richest
            # CVE and license data, so the demo looks like a portal in use.
            #
            # It is also a super admin, so a visitor can open the admin
            # screens. On the public demo (DEMO_READ_ONLY) that is safe because
            # writes are refused, the admin read surface is an allow-list of
            # screens, and the people and audit screens only list the demo
            # organisation (core.middleware, services.demo_scope).
            explorer = User(
                email=_DEMO_EXPLORE_EMAIL,
                hashed_password=hashed_password,
                full_name="Demo Explorer",
                is_active=True,
                is_superuser=True,
                is_verified=True,
            )
            session.add(explorer)
            await session.flush()

            # Memberships: each team_admin -> their team; developer -> Backend.
            for tslug, admin_user in team_admin_users.items():
                session.add(
                    Membership(
                        user_id=admin_user.id,
                        team_id=teams[tslug].id,
                        role="group_admin",
                    )
                )
            session.add(
                Membership(
                    user_id=developer.id,
                    team_id=teams["backend"].id,
                    role="developer",
                )
            )
            # Same team and same role as frontend-admin, so the account still
            # has a home team for team-scoped screens on top of the super-admin
            # view.
            session.add(
                Membership(
                    user_id=explorer.id,
                    team_id=teams["frontend"].id,
                    role="group_admin",
                )
            )
            # Super admin gets a developer membership in Frontend so team-scoped
            # endpoints have something to return when the demo super-admin
            # browses the UI as themselves.
            session.add(
                Membership(
                    user_id=super_admin.id,
                    team_id=teams["frontend"].id,
                    role="developer",
                )
            )
            await session.flush()

            # ── Licenses (shared catalog, idempotent on spdx_id) ───────────
            license_by_spdx: dict[str, License] = {}
            for spdx_id, name, category in _LICENSE_BANK:
                existing = (
                    await session.execute(select(License).where(License.spdx_id == spdx_id))
                ).scalar_one_or_none()
                if existing is None:
                    lic = License(spdx_id=spdx_id, name=name, category=category)
                    session.add(lic)
                    license_by_spdx[spdx_id] = lic
                else:
                    license_by_spdx[spdx_id] = existing
            await session.flush()

            # ── Obligations (idempotent on (license, kind)) ────────────────
            # Keyed to the shared license catalog so the Obligations tab and the
            # NOTICE-file download are populated, not empty, in the demo.
            for ob_spdx, ob_kind, ob_text in _OBLIGATION_BANK:
                ob_lic = license_by_spdx[ob_spdx]
                existing_ob = (
                    await session.execute(
                        select(Obligation).where(
                            Obligation.license_id == ob_lic.id,
                            Obligation.kind == ob_kind,
                        )
                    )
                ).scalar_one_or_none()
                if existing_ob is None:
                    session.add(
                        Obligation(license_id=ob_lic.id, kind=ob_kind, text=ob_text)
                    )
            await session.flush()

            # ── Components (shared catalog, idempotent on purl) ────────────
            component_by_purl: dict[str, Component] = {}
            cv_by_purl: dict[str, ComponentVersion] = {}
            for purl, ptype, cname in _COMPONENT_BANK:
                existing_c = (
                    await session.execute(select(Component).where(Component.purl == purl))
                ).scalar_one_or_none()
                if existing_c is None:
                    comp = Component(purl=purl, package_type=ptype, name=cname)
                    session.add(comp)
                    component_by_purl[purl] = comp
                else:
                    component_by_purl[purl] = existing_c
            await session.flush()

            for purl, _ptype, _cname in _COMPONENT_BANK:
                comp = component_by_purl[purl]
                pwv = f"{purl}@1.0.0"
                existing_cv = (
                    await session.execute(
                        select(ComponentVersion).where(ComponentVersion.purl_with_version == pwv)
                    )
                ).scalar_one_or_none()
                if existing_cv is None:
                    cv = ComponentVersion(
                        component_id=comp.id,
                        version="1.0.0",
                        purl_with_version=pwv,
                    )
                    session.add(cv)
                    cv_by_purl[purl] = cv
                else:
                    cv_by_purl[purl] = existing_cv
            await session.flush()

            # ── Vulnerabilities (shared catalog, idempotent on external_id) ─
            vuln_by_id: dict[str, Vulnerability] = {}
            for ext_id, severity, summary, source in _CVE_BANK:
                existing_v = (
                    await session.execute(
                        select(Vulnerability).where(Vulnerability.external_id == ext_id)
                    )
                ).scalar_one_or_none()
                if existing_v is None:
                    v = Vulnerability(
                        external_id=ext_id,
                        source=source,
                        severity=severity,
                        summary=summary,
                    )
                    session.add(v)
                    vuln_by_id[ext_id] = v
                else:
                    vuln_by_id[ext_id] = existing_v
            await session.flush()

            # ── Projects (5) — each with a succeeded scan ──────────────────
            project_specs: tuple[tuple[str, str, str], ...] = (
                # (name, slug, team_slug)
                ("portal-web", "portal-web", "frontend"),
                ("portal-mobile", "portal-mobile", "frontend"),
                ("portal-api", "portal-api", "backend"),
                ("scan-pipeline", "scan-pipeline", "backend"),
                ("vuln-feed", "vuln-feed", "security"),
            )
            projects: list[Project] = []
            scans: list[Scan] = []
            for pname, pslug, tslug in project_specs:
                project = Project(
                    team_id=teams[tslug].id,
                    name=pname,
                    slug=pslug,
                    description=f"Demo project — {pname}",
                    git_url=f"https://github.com/example/{pname}.git",
                    default_branch="main",
                    visibility="team",
                    created_by_user_id=team_admin_users[tslug].id,
                )
                session.add(project)
                projects.append(project)
            await session.flush()

            now = datetime.now(tz=UTC)
            for project in projects:
                scan = Scan(
                    project_id=project.id,
                    kind="source",
                    status="succeeded",
                    progress_percent=100,
                    started_at=now - timedelta(minutes=12),
                    completed_at=now - timedelta(minutes=4),
                    scan_metadata={
                        "seeded_demo": True,
                        "branch": "main",
                        # Phase K — deterministic runtime-scope filter telemetry
                        # so the Components summary band's "excluded N" note is
                        # e2e-testable without a live worker run.
                        "scope_filter": {
                            "applied": True,
                            "dropped": {"maven": 3, "npm": 12},
                            "kept": 42,
                        },
                    },
                )
                session.add(scan)
                scans.append(scan)
            await session.flush()
            for project, scan in zip(projects, scans, strict=True):
                project.latest_scan_id = scan.id
            await session.flush()

            # ── First two projects: 10 CVEs + 5 license findings each ─────
            cve_target_projects = projects[:2]
            for proj_idx, _project in enumerate(cve_target_projects):
                scan = scans[proj_idx]

                # 10 CVEs from the bank — every CVE attached to a different
                # component so the dependency view shows variety.
                for cve_idx, ext_id in enumerate(_CVE_PLAN):
                    purl, _ptype, _cname = _COMPONENT_BANK[cve_idx % len(_COMPONENT_BANK)]
                    cv = cv_by_purl[purl]
                    sc = ScanComponent(
                        scan_id=scan.id,
                        component_version_id=cv.id,
                        direct=cve_idx < 3,
                        dependency_path=f"./{_COMPONENT_BANK[cve_idx % len(_COMPONENT_BANK)][2]}",
                        raw_data={"demo_cve_index": cve_idx},
                    )
                    session.add(sc)
                    finding = VulnerabilityFinding(
                        scan_id=scan.id,
                        component_version_id=cv.id,
                        vulnerability_id=vuln_by_id[ext_id].id,
                        status="new",
                        fixed_version=_FIXED_VERSION_BANK[cve_idx],
                    )
                    session.add(finding)

                # 5 license findings — one per license in the bank.
                for lf_idx, (spdx_id, _name, _cat) in enumerate(_LICENSE_BANK):
                    purl = _COMPONENT_BANK[lf_idx][0]
                    cv = cv_by_purl[purl]
                    lf = LicenseFinding(
                        scan_id=scan.id,
                        component_version_id=cv.id,
                        license_id=license_by_spdx[spdx_id].id,
                        kind="concluded",
                        source_path=f"package.json#L{lf_idx + 1}",
                    )
                    session.add(lf)
            await session.flush()

            # ── One pending component approval (the forbidden GPL-3.0
            #    component on portal-web) so the approvals queue + dispose
            #    flow is exercisable. Idempotent on the (project, component)
            #    pair. _LICENSE_BANK[4] is GPL-3.0-only → _COMPONENT_BANK[4].
            gpl_component = component_by_purl[_COMPONENT_BANK[4][0]]
            portal_web = projects[0]
            existing_appr = (
                await session.execute(
                    select(ComponentApproval).where(
                        ComponentApproval.project_id == portal_web.id,
                        ComponentApproval.component_id == gpl_component.id,
                    )
                )
            ).scalar_one_or_none()
            if existing_appr is None:
                session.add(
                    ComponentApproval(
                        component_id=gpl_component.id,
                        project_id=portal_web.id,
                        team_id=teams["frontend"].id,
                        requested_by_user_id=developer.id,
                        status="pending",
                    )
                )

            # ── One linked GitHub OAuth identity for the developer so the
            #    profile connected-accounts + unlink flow is exercisable.
            #    Idempotent on (user, provider).
            existing_ident = (
                await session.execute(
                    select(OAuthIdentity).where(
                        OAuthIdentity.user_id == developer.id,
                        OAuthIdentity.provider == "github",
                    )
                )
            ).scalar_one_or_none()
            if existing_ident is None:
                session.add(
                    OAuthIdentity(
                        user_id=developer.id,
                        provider="github",
                        provider_user_id="100000001",
                        email=developer.email,
                    )
                )
            await session.flush()

            # ── Third project: 3 in-app notifications for the developer ───
            notif_project = projects[2]
            developer_id = developer.id
            # (kind, English title, English body, is_read, message_key, params).
            # The key and params let the SPA render the row in the reader's
            # language; the English text is the fallback.
            notif_specs: tuple[
                tuple[str, str, str, bool, str, dict[str, str | int]], ...
            ] = (
                (
                    "scan_completed",
                    f"Scan completed for {notif_project.name}",
                    "10 components found, 0 critical vulnerabilities.",
                    True,  # already read
                    "scan_completed",
                    {"project_name": notif_project.name, "components": 10, "critical": 0},
                ),
                (
                    "cve_detected",
                    "New CVE found in lodash@1.0.0",
                    "CVE-2024-99001 affects lodash@1.0.0. Open the project to triage it.",
                    False,  # unread
                    "cve_detected",
                    {"component": "lodash@1.0.0", "cve_id": "CVE-2024-99001"},
                ),
                (
                    "license_violation",
                    "Forbidden license found",
                    "GPL-3.0-only was found in spring-core@1.0.0. "
                    "Review it before the next release.",
                    False,
                    "license_violation",
                    {"component": "spring-core@1.0.0", "license_id": "GPL-3.0-only"},
                ),
            )
            for kind, title, body, is_read, message_key, message_params in notif_specs:
                read_at = now - timedelta(hours=1) if is_read else None
                session.add(
                    Notification(
                        user_id=developer_id,
                        kind=kind,
                        title=title,
                        body=body,
                        message_key=message_key,
                        params=message_params,
                        link=f"/projects/{notif_project.id}",
                        target_table="projects",
                        target_id=notif_project.id,
                        read_at=read_at,
                    )
                )

            # ── feat/demo-sandbox-scan: the public-demo sandbox project ────
            sandbox_id = await _seed_demo_sandbox(session)

            await session.commit()

            # ── DevSecOps history of the demo projects (idempotent). ──────
            security_checks = await _seed_demo_security_checks(session)

            # ── Verification baseline (PR-4; idempotent). ─────────────────
            baseline = None if demo_only else await _seed_verify_baseline(session)

            # ── Build the summary that the orchestrator parses. ───────────
            users_summary: list[dict[str, str]] = [
                {
                    "id": str(super_admin.id),
                    "email": super_admin.email,
                    "role": "super_admin",
                },
            ]
            for tslug, admin_user in team_admin_users.items():
                users_summary.append(
                    {
                        "id": str(admin_user.id),
                        "email": admin_user.email,
                        "role": f"group_admin:{tslug}",
                    }
                )
            users_summary.append(
                {
                    "id": str(developer.id),
                    "email": developer.email,
                    "role": "developer",
                }
            )
            users_summary.append(
                {
                    "id": str(explorer.id),
                    "email": explorer.email,
                    "role": "super_admin",
                }
            )

            projects_summary = [
                {
                    "id": str(p.id),
                    "name": p.name,
                    "team": next(ts for ts, t in teams.items() if t.id == p.team_id),
                }
                for p in projects
            ]

            return {
                "users": users_summary,
                "projects": projects_summary,
                "verify_baseline": baseline,
                "demo_sandbox": sandbox_id,
                "security_checks": security_checks,
                "ok": True,
            }
    finally:
        await engine.dispose()


async def _backfill_demo_fixed_versions(session: Any) -> int:
    """Idempotently (re)apply ``_FIXED_VERSION_BANK`` to an already-seeded stack.

    The main seed path (fresh DB) sets ``VulnerabilityFinding.fixed_version``
    when it creates the findings. A stack seeded before that bank existed, or
    before an entry in it changes, never re-runs that creation code
    (the ``existing_org is not None`` short-circuit above skips it), so this
    top-up matches findings by their vulnerability's ``external_id`` (stable,
    shared-catalog key) and (re)writes the fix version. Safe to call on every
    run: writes the same value it would already have.
    """
    from sqlalchemy import select, update

    from models import Vulnerability, VulnerabilityFinding

    updated = 0
    for ext_id, fixed_version in zip(_CVE_PLAN, _FIXED_VERSION_BANK, strict=True):
        vuln = (
            await session.execute(select(Vulnerability).where(Vulnerability.external_id == ext_id))
        ).scalar_one_or_none()
        if vuln is None:
            continue
        result = await session.execute(
            update(VulnerabilityFinding)
            .where(VulnerabilityFinding.vulnerability_id == vuln.id)
            .values(fixed_version=fixed_version)
        )
        updated += result.rowcount or 0
    return updated


async def _collect_existing_summary(session: Any, org: Any) -> dict[str, Any]:
    """Build the same summary contract from an already-seeded database."""
    from sqlalchemy import select

    from models import Membership, Project, Team, User

    teams_rows = (
        (await session.execute(select(Team).where(Team.organization_id == org.id))).scalars().all()
    )
    team_id_to_slug = {t.id: t.slug for t in teams_rows}

    project_rows = (
        (
            await session.execute(
                select(Project).where(Project.team_id.in_(list(team_id_to_slug.keys())))
            )
        )
        .scalars()
        .all()
    )
    projects_summary = [
        {
            "id": str(p.id),
            "name": p.name,
            "team": team_id_to_slug.get(p.team_id, ""),
        }
        for p in project_rows
    ]

    users_summary: list[dict[str, str]] = []
    super_admin = (
        await session.execute(select(User).where(User.email == _DEMO_SUPER_ADMIN_EMAIL))
    ).scalar_one_or_none()
    if super_admin is not None:
        users_summary.append(
            {
                "id": str(super_admin.id),
                "email": super_admin.email,
                "role": "super_admin",
            }
        )

    membership_rows = (
        await session.execute(
            select(Membership, User)
            .join(User, User.id == Membership.user_id)
            .where(Membership.team_id.in_(list(team_id_to_slug.keys())))
        )
    ).all()
    seen_emails = {u["email"] for u in users_summary}
    for membership, user in membership_rows:
        if user.email in seen_emails:
            continue
        if user.is_superuser:
            role = "super_admin"
        elif membership.role == "group_admin":
            role = f"group_admin:{team_id_to_slug.get(membership.team_id, '')}"
        else:
            role = membership.role
        users_summary.append({"id": str(user.id), "email": user.email, "role": role})
        seen_emails.add(user.email)

    return {
        "users": users_summary,
        "projects": projects_summary,
        "ok": True,
    }


async def _seed_demo_security_checks(session: Any) -> dict[str, Any]:
    """Give the demo projects the DevSecOps history in ``_DEMO_SECURITY_CHECKS``.

    Runs on both the fresh and the already-seeded path (idempotent through run
    keys, see ``scripts.security_check_seed``), so an existing demo stack gains
    the history on upgrade. The uploads, declarations and evidence key are made
    as each project's group admin. Needs the recorded tool outputs under
    ``tests/fixtures/sarif`` and a writable ``SECURITY_CHECK_STORAGE_PATH``;
    without either this part is skipped, on stderr and in the summary (a test
    runner has no storage volume, so the suites that reseed the demo stay
    fast and only the test that sets one pays for the processing).
    """
    from sqlalchemy import select

    from models import Organization, Project, Team, User

    if not scs.fixtures_available(_DEMO_SECURITY_CHECKS.values()):
        print(
            "seed_demo: security check fixtures not found under "
            f"{scs.FIXTURES_DIR}; the demo projects get no DevSecOps runs.",
            file=sys.stderr,
        )
        return {"skipped": "fixtures_missing"}
    if not scs.storage_writable():
        print(
            "seed_demo: SECURITY_CHECK_STORAGE_PATH is not writable here; "
            "the demo projects get no DevSecOps runs.",
            file=sys.stderr,
        )
        return {"skipped": "storage_not_writable"}

    org = (
        await session.execute(select(Organization).where(Organization.slug == _DEMO_ORG_SLUG))
    ).scalar_one()
    teams = {
        team.id: team
        for team in (
            await session.execute(select(Team).where(Team.organization_id == org.id))
        ).scalars()
    }
    projects = {
        project.slug: project
        for project in (
            await session.execute(
                select(Project).where(
                    Project.team_id.in_(list(teams)),
                    Project.slug.in_(list(_DEMO_SECURITY_CHECKS)),
                )
            )
        ).scalars()
    }
    report = scs.SeedReport()
    for slug, plan in _DEMO_SECURITY_CHECKS.items():
        project = projects[slug]
        admin_email = f"{teams[project.team_id].slug}-admin@demo.trustedoss.dev"
        admin_id = (
            await session.execute(select(User.id).where(User.email == admin_email))
        ).scalar_one()
        await scs.seed_project_checks(
            session, project, admin_id, plan, report, run_key_prefix="seed-demo"
        )
    return report.as_dict()


async def _seed_demo_sandbox(session: Any) -> str | None:
    """Idempotently seed the public-demo "Demo Sandbox" project.

    feat/demo-sandbox-scan: when the read-only demo opts into sandbox writes
    (``DEMO_READ_ONLY`` + ``DEMO_ALLOW_SANDBOX_SCANS``) a visitor drives a
    bounded (≤10 MiB) live scan / SBOM upload against THIS project via
    ``POST /v1/projects/{id}/scans`` and ``POST /v1/projects/{id}/sbom-ingest``.

    It lives in the Backend team so the seeded developer account
    (``dev@demo.trustedoss.dev``, role ``developer``) can trigger scans — those
    endpoints are ``require_role("developer")``. No ``git_url`` is pinned: the
    visitor supplies their own ≤10 MiB source URL or uploads an SBOM.

    Idempotent on the (team, slug) pair and runs on BOTH the fresh-seed and the
    already-seeded short-circuit paths, so an existing demo stack also gains the
    sandbox project on upgrade. Returns the project id (existing or newly
    created), or ``None`` when the carve-out is off or the demo org / Backend
    team is absent.

    Gated on ``demo_read_only() and demo_allow_sandbox_scans()`` (L-1 — aligned
    with the ``/health`` ``demo_sandbox_scans`` signal, which is likewise the
    AND of both flags): the sandbox project is only reachable when the read-only
    demo is on AND opts into sandbox writes. Materialising it on an env where
    ``DEMO_READ_ONLY`` is off (a normal deploy) would create a dead project, and
    on the default read-only demo (carve-out off) it would push the documented
    5-project list to 6 and break the quickstart / docs-uat visible-count
    contract. Gating on BOTH flags keeps every non-sandbox deploy byte-for-byte
    unchanged. Read at call time (CLAUDE.md core rule #11).
    """
    from core.config import demo_allow_sandbox_scans, demo_read_only

    if not (demo_read_only() and demo_allow_sandbox_scans()):
        return None

    from sqlalchemy import select

    from models import Organization, Project, Team, User

    org = (
        await session.execute(
            select(Organization).where(Organization.slug == _DEMO_ORG_SLUG)
        )
    ).scalar_one_or_none()
    if org is None:
        return None
    backend_team = (
        await session.execute(
            select(Team).where(
                Team.organization_id == org.id, Team.slug == "backend"
            )
        )
    ).scalar_one_or_none()
    if backend_team is None:
        return None

    existing = (
        await session.execute(
            select(Project).where(
                Project.team_id == backend_team.id,
                Project.slug == _DEMO_SANDBOX_SLUG,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return str(existing.id)

    developer = (
        await session.execute(
            select(User).where(User.email == "dev@demo.trustedoss.dev")
        )
    ).scalar_one_or_none()

    sandbox = Project(
        team_id=backend_team.id,
        name=DEMO_SANDBOX_PROJECT_NAME,
        slug=_DEMO_SANDBOX_SLUG,
        description=(
            "Public-demo sandbox — run a ≤10 MiB live scan or upload a "
            "CycloneDX SBOM here. Writes are accepted only when the demo opts "
            "into sandbox scans (DEMO_ALLOW_SANDBOX_SCANS)."
        ),
        default_branch="main",
        visibility="team",
        created_by_user_id=developer.id if developer else None,
    )
    session.add(sandbox)
    await session.flush()
    return str(sandbox.id)


# ---------------------------------------------------------------------------
# Verification baseline (PR-4, seed-baseline agreement with the bug-hunter
# verification team)
# ---------------------------------------------------------------------------

# Fixed identifiers the vendored verify specs resolve by name / value. Keeping
# them as module constants makes the baseline document (shared with the
# verification team) greppable from one place.
_FX_APPR_NAME = "fx-appr"
_FX_APPR_GIT_URL = "https://github.com/trustedoss-e2e/fx-appr-26f449.git"
_FX_APPR_WEBHOOK_SECRET = "whsec_github_fxappr_seed_001"  # noqa: S105 — demo-only fixture
_GITLAB_WEBHOOK_SECRET = "whsec_gitlab_intg_test_001"  # noqa: S105 — spec-pinned value
_GITHUB_APP_FIXTURES = (
    # (team_slug, app_id, revoked, has_webhook_secret, has_slug)
    # Shapes pinned by github-app.json round2: 99000201 carries a webhook
    # secret (TC-GHAPP-02-002 has_webhook_secret=true); 99000202 was
    # registered WITHOUT a slug (TC-GHAPP-02-003 app_slug=null) and revoked.
    ("backend", "99000201", False, True, True),
    ("backend", "99000202", True, False, False),
    ("security", "99000206", False, False, True),
)
# Audit rows the specs assert exist (count >= 1). Each is keyed by a marker in
# diff so re-seeding never duplicates them. Shapes mirror what the live
# listener would write for the equivalent action.
def _audit_row_spec(
    key: str,
    target_table: str,
    action: str,
    *,
    actor: bool,
    team: bool,
    reason: str | None = None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "key": key,
        "target_table": target_table,
        "action": action,
        "actor": actor,
        "team": team,
    }
    if reason is not None:
        spec["reason"] = reason
    return spec


_BASELINE_AUDIT_ROWS: tuple[dict[str, Any], ...] = (
    # TC-AUDIT-01-004 — system jobs write actor-less rows.
    _audit_row_spec("null-actor", "scans", "create", actor=False, team=True),
    # TC-AUDIT-01-005 — org-wide writes carry no team.
    _audit_row_spec("null-team", "users", "update", actor=True, team=False),
    # TC-PROJ-09-003 / TC-PROJ-05-005 / TC-AUDIT-06-001 — project lifecycle.
    _audit_row_spec("proj-create", "projects", "create", actor=True, team=True),
    _audit_row_spec("proj-update", "projects", "update", actor=True, team=True),
    _audit_row_spec("proj-delete", "projects", "delete", actor=True, team=True),
    # TC-APIKEY-08-001 — api key creation is audited.
    _audit_row_spec("apikey-create", "api_keys", "create", actor=True, team=True),
    # TC-RETEN-04-001 / 04-003 — retention deletions carry a reason.
    _audit_row_spec(
        "reten-superseded", "scans", "delete", actor=False, team=True, reason="superseded"
    ),
    _audit_row_spec("reten-aged", "scans", "delete", actor=False, team=True, reason="aged"),
    # TC-SCAN-06-008 — a cancel lands as scans/update whose diff mentions the
    # cancelled status; TC-SBOM-09-004 — finding creation is audited (M-6).
    _audit_row_spec("scan-cancel-update", "scans", "update", actor=True, team=True),
    _audit_row_spec("vf-create", "vulnerability_findings", "create", actor=False, team=True),
)


def _baseline_rsa_pem() -> str:
    """Generate a throwaway-but-valid RSA private key PEM for app fixtures."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


async def _seed_verify_baseline(session: Any) -> dict[str, Any]:
    """Idempotently seed the fixtures the vendored verify specs assume.

    The verification team's deterministic specs (vendored at tests/
    verify-specs/) resolve fixtures by stable identifiers and assert that
    certain accumulated state exists (>= 1 row). On a fresh stack those
    assumptions are empty, and excluding the checks would gut the specs'
    detection power — so per the seed-baseline agreement we SEED the
    assumptions instead. Runs on both the fresh-seed and the already-seeded
    (short-circuit) paths; every block is idempotent.

    Returns a self-check summary so the operator can see at a glance which
    baseline fixtures are present.
    """
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    from core.crypto import encrypt_secret
    from models import (
        AuditLog,
        ComponentApproval,
        GitHubAppCredential,
        License,
        Obligation,
        Organization,
        Project,
        Scan,
        Team,
        User,
    )

    now = datetime.now(tz=UTC)
    summary: dict[str, Any] = {}

    org = (
        await session.execute(
            select(Organization).where(Organization.slug == _DEMO_ORG_SLUG)
        )
    ).scalar_one()
    teams = {
        t.slug: t
        for t in (
            await session.execute(select(Team).where(Team.organization_id == org.id))
        ).scalars()
    }
    super_admin = (
        await session.execute(select(User).where(User.email == _DEMO_SUPER_ADMIN_EMAIL))
    ).scalar_one()
    demo_team_ids = [t.id for t in teams.values()]

    # ── fx-appr: cross-team probe target with a FAILED scan only ─────────
    # projects.json resolves it by name and asserts the developer (Backend-
    # only) cannot read it; sbom.json uses it as "project with no succeeded
    # scan". So: Security team, failed scan, NO succeeded scan. The GitHub
    # webhook secret/provider back integrations.json's signed-delivery checks.
    fx = (
        await session.execute(
            select(Project).where(
                Project.name == _FX_APPR_NAME, Project.team_id.in_(demo_team_ids)
            )
        )
    ).scalars().first()
    if fx is None:
        fx = Project(
            team_id=teams["security"].id,
            name=_FX_APPR_NAME,
            slug=_FX_APPR_NAME,
            description="verification baseline — approval-flow fixture",
            git_url=_FX_APPR_GIT_URL,
            webhook_provider="github",
            webhook_secret_encrypted=encrypt_secret(_FX_APPR_WEBHOOK_SECRET),
        )
        session.add(fx)
        await session.flush()
    fx_failed = (
        await session.execute(
            select(Scan).where(Scan.project_id == fx.id, Scan.status == "failed")
        )
    ).scalars().first()
    if fx_failed is None:
        session.add(
            Scan(
                project_id=fx.id,
                kind="source",
                status="failed",
                progress_percent=40,
                started_at=now - timedelta(hours=2),
                completed_at=now - timedelta(hours=2) + timedelta(minutes=3),
                error_message="cdxgen failed: unresolvable lockfile (seeded baseline)",
                scan_metadata={"seeded_baseline": True},
            )
        )
    summary["fx_appr"] = str(fx.id)

    # ── gitlab webhook slot (spec-pinned token) on scan-pipeline ─────────
    pipeline = (
        await session.execute(
            select(Project).where(
                Project.name == "scan-pipeline", Project.team_id.in_(demo_team_ids)
            )
        )
    ).scalars().first()
    if pipeline is not None and pipeline.webhook_provider is None:
        pipeline.webhook_provider = "gitlab"
        pipeline.webhook_secret_encrypted = encrypt_secret(_GITLAB_WEBHOOK_SECRET)
    summary["gitlab_slot"] = str(pipeline.id) if pipeline else None

    # ── cancelled + superseded scans on portal-api ────────────────────────
    # scans.json asserts a user-cancelled scan exists; scan-retention.json
    # asserts a recently superseded one does.
    portal_api = (
        await session.execute(
            select(Project).where(
                Project.name == "portal-api", Project.team_id.in_(demo_team_ids)
            )
        )
    ).scalars().first()
    if portal_api is not None:
        cancelled = (
            await session.execute(
                select(Scan).where(
                    Scan.project_id == portal_api.id, Scan.status == "cancelled"
                )
            )
        ).scalars().first()
        if cancelled is None:
            session.add(
                Scan(
                    project_id=portal_api.id,
                    kind="source",
                    status="cancelled",
                    progress_percent=55,
                    started_at=now - timedelta(hours=3),
                    completed_at=now - timedelta(hours=3) + timedelta(minutes=7),
                    error_message="cancelled by user",
                    scan_metadata={"seeded_baseline": True},
                )
            )
        superseded = (
            await session.execute(
                select(Scan).where(
                    Scan.project_id == portal_api.id, Scan.superseded_at.isnot(None)
                )
            )
        ).scalars().first()
        if superseded is None:
            # TC-RETEN-01-001: a supersession PAIR must exist — the superseded
            # (loser) scan points at a winner that is the same project + same
            # ref + succeeded. Seed the winner first, then the loser linking to
            # it, so the (loser -> winner) join resolves.
            winner = Scan(
                project_id=portal_api.id,
                kind="source",
                status="succeeded",
                progress_percent=100,
                started_at=now - timedelta(hours=20, minutes=30),
                completed_at=now - timedelta(hours=20),
                ref="main",
                scan_metadata={"seeded_baseline": True, "branch": "main"},
            )
            session.add(winner)
            await session.flush()
            session.add(
                Scan(
                    project_id=portal_api.id,
                    kind="source",
                    status="succeeded",
                    progress_percent=100,
                    started_at=now - timedelta(days=1, hours=1),
                    completed_at=now - timedelta(days=1),
                    # Retention invariants: only ref-keyed scans participate
                    # in supersession chains (TC-RETEN-01-004), refs are stored
                    # NORMALIZED ('main', TC-RETEN-06-001), and the loser links
                    # to its winner (TC-RETEN-01-001 pair).
                    ref="main",
                    superseded_at=now - timedelta(hours=20),
                    superseded_by_scan_id=winner.id,
                    scan_metadata={"seeded_baseline": True, "branch": "main"},
                )
            )
    summary["portal_api_scan_states"] = portal_api is not None

    # ── GPL copyleft obligation (TC-COMP-08-002) ──────────────────────────
    gpl = (
        await session.execute(select(License).where(License.spdx_id == "GPL-3.0-only"))
    ).scalars().first()
    if gpl is not None:
        existing_ob = (
            await session.execute(
                select(Obligation).where(
                    Obligation.license_id == gpl.id, Obligation.kind == "copyleft"
                )
            )
        ).scalars().first()
        if existing_ob is None:
            session.add(
                Obligation(
                    license_id=gpl.id,
                    kind="copyleft",
                    text=(
                        "Derivative works that incorporate GPL-3.0 code must be "
                        "licensed as a whole under GPL-3.0."
                    ),
                )
            )
    summary["gpl_copyleft_obligation"] = gpl is not None

    # ── GitHub App credential fixtures (github-app.json vars) ────────────
    # The specs resolve app_id 99000201 (live) / 99000202 (revoked, via
    # include_revoked) on Backend and 99000206 (live) on Security. The PEM is
    # a real key so token-mint paths fail on GitHub's side, not on decrypt.
    for team_slug, app_id, revoked, has_secret, has_slug in _GITHUB_APP_FIXTURES:
        team = teams.get(team_slug)
        if team is None:
            continue
        existing_cred = (
            await session.execute(
                select(GitHubAppCredential).where(
                    GitHubAppCredential.team_id == team.id,
                    GitHubAppCredential.app_id == app_id,
                )
            )
        ).scalars().first()
        if existing_cred is None:
            session.add(
                GitHubAppCredential(
                    team_id=team.id,
                    app_id=app_id,
                    app_slug=f"verify-baseline-{app_id}" if has_slug else None,
                    private_key_encrypted=encrypt_secret(_baseline_rsa_pem()),
                    webhook_secret_encrypted=(
                        encrypt_secret(f"whsec_ghapp_{app_id}_seed") if has_secret else None
                    ),
                    created_by_user_id=super_admin.id,
                    revoked_at=(now - timedelta(days=1)) if revoked else None,
                    revoked_by_user_id=super_admin.id if revoked else None,
                )
            )
        else:
            # Shape top-up for rows seeded before the round2 pins.
            if has_secret and existing_cred.webhook_secret_encrypted is None:
                existing_cred.webhook_secret_encrypted = encrypt_secret(
                    f"whsec_ghapp_{app_id}_seed"
                )
            if not has_slug and existing_cred.app_slug is not None:
                existing_cred.app_slug = None
    summary["github_app_fixtures"] = len(_GITHUB_APP_FIXTURES)

    # ── Round2 fixtures: archived / analyzed projects, queued scan, slot ──
    # projects.json resolves an archived project literally named
    # "Project 2946a3cb02" (include_archived=true); vulnerabilities.json
    # resolves "Project 2f44fc72e0" and asserts a finding's
    # analysis_justification flows verbatim into the VEX export;
    # scan-retention.json needs >= 1 queued scan; integrations.json drives
    # the gitlab webhook against git_http_url trustedoss-e2e/x.git with the
    # spec-pinned token.
    from models import Component, ComponentVersion, Vulnerability, VulnerabilityFinding

    archived = (
        await session.execute(
            select(Project).where(
                Project.name == "Project 2946a3cb02",
                Project.team_id.in_(demo_team_ids),
            )
        )
    ).scalars().first()
    if archived is None:
        session.add(
            Project(
                team_id=teams["security"].id,
                name="Project 2946a3cb02",
                slug="archived-2946a3cb02",
                description="verification baseline — archived-project fixture",
                archived_at=now - timedelta(days=3),
            )
        )
    summary["archived_project"] = True

    ana = (
        await session.execute(
            select(Project).where(
                Project.name == "Project 2f44fc72e0",
                Project.team_id.in_(demo_team_ids),
            )
        )
    ).scalars().first()
    if ana is None:
        ana = Project(
            team_id=teams["backend"].id,
            name="Project 2f44fc72e0",
            slug="analysis-2f44fc72e0",
            description="verification baseline — VEX justification fixture",
        )
        session.add(ana)
        await session.flush()
        ana_scan = Scan(
            project_id=ana.id,
            kind="source",
            status="succeeded",
            progress_percent=100,
            started_at=now - timedelta(hours=6),
            completed_at=now - timedelta(hours=6) + timedelta(minutes=5),
            ref="main",
            scan_metadata={"seeded_baseline": True},
        )
        session.add(ana_scan)
        await session.flush()
        ana.latest_scan_id = ana_scan.id
        # Component/version are SHARED-catalog rows: a demo-scope reset
        # deletes the project but not the catalog, so a re-seed must
        # get-or-create (uq_components_purl would otherwise fire — caught by
        # tests/integration/test_reset_demo_scope_db.py).
        comp = (
            await session.execute(
                select(Component).where(Component.purl == "pkg:npm/verify-vex-fixture")
            )
        ).scalars().first()
        if comp is None:
            comp = Component(
                purl="pkg:npm/verify-vex-fixture",
                name="verify-vex-fixture",
                package_type="npm",
            )
            session.add(comp)
            await session.flush()
        cv = (
            await session.execute(
                select(ComponentVersion).where(
                    ComponentVersion.purl_with_version
                    == "pkg:npm/verify-vex-fixture@1.0.0"
                )
            )
        ).scalars().first()
        if cv is None:
            cv = ComponentVersion(
                component_id=comp.id,
                version="1.0.0",
                purl_with_version="pkg:npm/verify-vex-fixture@1.0.0",
            )
            session.add(cv)
            await session.flush()
        vex_vuln = (
            await session.execute(
                select(Vulnerability).where(Vulnerability.external_id == "CVE-2024-99101")
            )
        ).scalars().first()
        if vex_vuln is None:
            vex_vuln = Vulnerability(
                external_id="CVE-2024-99101",
                source="NVD",
                severity="high",
                summary="Seeded VEX-justification fixture CVE.",
            )
            session.add(vex_vuln)
            await session.flush()
        session.add(
            VulnerabilityFinding(
                scan_id=ana_scan.id,
                component_version_id=cv.id,
                vulnerability_id=vex_vuln.id,
                status="not_affected",
                analysis_state="not_affected",
                analysis_justification=(
                    "Seeded verbatim justification for the VEX export check."
                ),
            )
        )
        # A second finding in the 'analyzing' state — vulnerabilities.json
        # resolves F_ANA via ?status=analyzing on this project, so the project
        # needs at least one in-triage finding (the first is not_affected).
        ana_vuln2 = (
            await session.execute(
                select(Vulnerability).where(Vulnerability.external_id == "CVE-2024-99103")
            )
        ).scalars().first()
        if ana_vuln2 is None:
            ana_vuln2 = Vulnerability(
                external_id="CVE-2024-99103",
                source="NVD",
                severity="high",
                summary="Seeded in-triage fixture CVE.",
            )
            session.add(ana_vuln2)
            await session.flush()
        session.add(
            VulnerabilityFinding(
                scan_id=ana_scan.id,
                component_version_id=cv.id,
                vulnerability_id=ana_vuln2.id,
                status="analyzing",
                analysis_state="analyzing",
                # TC-VULN-09-005: F_ANA resolves to THIS (analyzing) finding and
                # asserts its justification flows verbatim into the VEX export.
                analysis_justification=(
                    "Seeded in-triage justification carried verbatim to VEX."
                ),
            )
        )
    summary["analysis_project"] = True

    # ── suppressed-finding project (vulnerabilities.json SUP_P) ──────────
    sup = (
        await session.execute(
            select(Project).where(
                Project.name == "Project d86682144a",
                Project.team_id.in_(demo_team_ids),
            )
        )
    ).scalars().first()
    if sup is None:
        sup = Project(
            team_id=teams["backend"].id,
            name="Project d86682144a",
            slug="suppressed-d86682144a",
            description="verification baseline — suppressed-finding fixture",
        )
        session.add(sup)
        await session.flush()
        sup_scan = Scan(
            project_id=sup.id,
            kind="source",
            status="succeeded",
            progress_percent=100,
            started_at=now - timedelta(hours=7),
            completed_at=now - timedelta(hours=7) + timedelta(minutes=5),
            ref="main",
            scan_metadata={"seeded_baseline": True},
        )
        session.add(sup_scan)
        await session.flush()
        sup.latest_scan_id = sup_scan.id
        sup_comp = (
            await session.execute(
                select(Component).where(Component.purl == "pkg:npm/verify-suppressed-fixture")
            )
        ).scalars().first()
        if sup_comp is None:
            sup_comp = Component(
                purl="pkg:npm/verify-suppressed-fixture",
                name="verify-suppressed-fixture",
                package_type="npm",
            )
            session.add(sup_comp)
            await session.flush()
        sup_cv = (
            await session.execute(
                select(ComponentVersion).where(
                    ComponentVersion.purl_with_version
                    == "pkg:npm/verify-suppressed-fixture@1.0.0"
                )
            )
        ).scalars().first()
        if sup_cv is None:
            sup_cv = ComponentVersion(
                component_id=sup_comp.id,
                version="1.0.0",
                purl_with_version="pkg:npm/verify-suppressed-fixture@1.0.0",
            )
            session.add(sup_cv)
            await session.flush()
        sup_vuln = (
            await session.execute(
                select(Vulnerability).where(Vulnerability.external_id == "CVE-2024-99102")
            )
        ).scalars().first()
        if sup_vuln is None:
            sup_vuln = Vulnerability(
                external_id="CVE-2024-99102",
                source="NVD",
                severity="medium",
                summary="Seeded suppressed-finding fixture CVE.",
            )
            session.add(sup_vuln)
            await session.flush()
        session.add(
            VulnerabilityFinding(
                scan_id=sup_scan.id,
                component_version_id=sup_cv.id,
                vulnerability_id=sup_vuln.id,
                status="suppressed",
                analysis_state="suppressed",
                analysis_justification="Seeded suppression for the SUP_P fixture.",
            )
        )
    summary["suppressed_project"] = True

    # ── approved component approval (approvals.json APPROVED_ID/VER) ──────
    if portal_api is not None:
        existing_approved = (
            await session.execute(
                select(ComponentApproval).where(
                    ComponentApproval.project_id == portal_api.id,
                    ComponentApproval.status == "approved",
                )
            )
        ).scalars().first()
        if existing_approved is None:
            any_comp = (
                await session.execute(select(Component).limit(1))
            ).scalars().first()
            dev_user = (
                await session.execute(
                    select(User).where(User.email == "dev@demo.trustedoss.dev")
                )
            ).scalars().first()
            if any_comp is not None:
                session.add(
                    ComponentApproval(
                        component_id=any_comp.id,
                        project_id=portal_api.id,
                        team_id=teams["backend"].id,
                        requested_by_user_id=dev_user.id if dev_user else None,
                        status="approved",
                        decided_by_user_id=super_admin.id,
                        decided_at=now - timedelta(hours=2),
                    )
                )
    summary["approved_approval"] = True

    # A scan row parked in `queued` forever, for the specs that need one to
    # exist: scan-retention captures it via `GET /v1/scans?status=queued` to
    # prove an active scan cannot be deleted, and the dashboard specs count it.
    #
    # Not seeded on the public demo. Nothing will ever move it — no Celery task
    # was enqueued (see below) — so a visitor sees a scan sitting at 0% that
    # never finishes, which reads as a broken portal rather than as a fixture.
    # The specs run against a locally-booted stack with APP_ENV=dev
    # (.github/workflows/ci.yml), never against the demo host, so skipping it
    # here costs no coverage.
    #
    # Read at call time, not module import — CLAUDE.md core rule #11.
    seed_queued_scan = os.getenv("APP_ENV", "dev").lower() != "demo"

    # The queued scan lives on a FRONTEND project (portal-mobile), NOT a
    # backend one: delete_team checks active-scan (422) BEFORE live-project
    # (409), so a queued scan on portal-api would mask the Backend-team
    # delete's 409 that TC-USER-04-007 asserts. portal-mobile carries no
    # team-delete spec, so it is the safe host for the queued fixture.
    queued_host = (
        await session.execute(
            select(Project).where(
                Project.name == "portal-mobile",
                Project.team_id.in_(demo_team_ids),
            )
        )
    ).scalars().first()
    if queued_host is not None and seed_queued_scan:
        queued = (
            await session.execute(
                select(Scan).where(
                    Scan.project_id == queued_host.id, Scan.status == "queued"
                )
            )
        ).scalars().first()
        if queued is None:
            # Pure row, never enqueued to Celery — the worker only consumes
            # tasks it was handed, so this stays queued for the spec to see.
            session.add(
                Scan(
                    project_id=queued_host.id,
                    kind="source",
                    status="queued",
                    progress_percent=0,
                    scan_metadata={"seeded_baseline": True},
                )
            )
    summary["queued_scan"] = queued_host is not None and seed_queued_scan

    slot = (
        await session.execute(
            select(Project).where(
                Project.name == "webhook-slot",
                Project.team_id.in_(demo_team_ids),
            )
        )
    ).scalars().first()
    if slot is None:
        session.add(
            Project(
                team_id=teams["backend"].id,
                name="webhook-slot",
                slug="webhook-slot",
                description="verification baseline — gitlab webhook fixture",
                git_url="https://github.com/trustedoss-e2e/x.git",
                webhook_provider="gitlab",
                webhook_secret_encrypted=encrypt_secret(_GITLAB_WEBHOOK_SECRET),
            )
        )
    summary["gitlab_webhook_slot"] = True

    # ── Audit baseline rows ───────────────────────────────────────────────
    # The seed writes ORM rows without the audit listener installed, so the
    # accumulated-state audit assertions (>= 1 row of a given shape) start
    # empty on a fresh stack. Insert one marker row per shape; audit_logs is
    # append-only but INSERT is allowed, and the marker key makes this
    # idempotent.
    frontend_team = teams.get("frontend")
    for spec in _BASELINE_AUDIT_ROWS:
        marker = f"seed-baseline-{spec['key']}"
        exists = (
            await session.execute(
                select(AuditLog.id).where(
                    AuditLog.diff["seed_baseline"].as_string() == marker
                )
            )
        ).first()
        if exists is not None:
            continue
        diff: dict[str, Any] = {"seed_baseline": marker}
        if "reason" in spec:
            diff["reason"] = spec["reason"]
        if spec["key"] == "scan-cancel-update":
            # Mirrors the listener's status-transition diff for a user cancel.
            diff["previous_status"] = "running"
            diff["new_status"] = "cancelled"
        session.add(
            AuditLog(
                actor_user_id=super_admin.id if spec["actor"] else None,
                team_id=(frontend_team.id if (spec["team"] and frontend_team) else None),
                action=spec["action"],
                target_table=spec["target_table"],
                target_id=str(uuid.uuid4()),
                diff=diff,
            )
        )
    summary["audit_baseline_rows"] = len(_BASELINE_AUDIT_ROWS)

    await session.commit()
    return summary


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    # Primary gate — refuse before doing any DB work.
    _refuse_outside_safe_env()

    if args.dry_run:
        # The unit smoke test exercises this branch — APP_ENV guard +
        # argparse round-trip without touching the DB.
        print(json.dumps({"users": [], "projects": [], "ok": True, "dry_run": True}))
        return 0

    try:
        summary = asyncio.run(_seed(demo_only=args.demo_only))
    except SystemExit:
        # _refuse_outside_safe_env raises SystemExit(1); propagate.
        raise
    except Exception as exc:  # noqa: BLE001 — top-level CLI handler
        print(f"seed_demo failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
