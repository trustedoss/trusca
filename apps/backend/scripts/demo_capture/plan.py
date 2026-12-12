# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The capture plan: what the static demo bundle holds, and what it must not.

This module is the single list of requests the capture makes. Each entry
names a path template, where the ids in it come from, the query strings the
screens send, and the status each demo role must get. The capture fails when
an answer's status differs from the plan, so a broken screen does not ship
as a stored error.

Three more lists sit next to it, and tests/unit/test_demo_capture_contract.py
holds them against the frontend source and the OpenAPI document:

- ``EXCLUDED``: GET paths the app calls that are deliberately not captured,
  each with its reason. Every ``api.get`` path in apps/frontend/src is in
  ``CAPTURES`` or here.
- ``FORBIDDEN``: paths that may never be captured whatever the reason (a
  database backup, personal data exports, the anonymisation queue).
- ``SOURCES``: the list requests that supply ids for templated paths.

Query strings are the ones the screens send on first load. A request whose
key is not in the bundle is answered with 404 and a console error by the
static app, which is how a gap here shows up.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from models.security_check_vocab import CHECK_TYPE_VALUES
from scripts.demo_capture.datasets import DATA_PROJECT_SLUGS
from scripts.demo_capture.leak_check import has_foreign_email
from services.demo_scope import DEMO_ORG_SLUG
from services.scan_service import DEMO_SANDBOX_PROJECT_SLUG

# Folder names in the bundle; apps/frontend/src/lib/staticDemo.ts
# (STATIC_DEMO_ROLES) uses the same two.
ROLES: tuple[str, ...] = ("explore", "dev")

# The seeded account behind each role (scripts/seed_demo.py). `explore` is a
# super admin, `dev` a developer in the Backend group.
ACCOUNTS: Mapping[str, str] = {
    "explore": "explore@demo.trustedoss.dev",
    "dev": "dev@demo.trustedoss.dev",
}

# What `seed_demo --demo-only` creates (team_specs and project_specs in
# scripts/seed_demo.py; tests/unit/test_demo_capture_contract.py compares
# them). The bundle must show exactly these: a slug outside them is data the
# demo seed did not put there, such as the full seed's verification fixtures
# or a leftover from a reused database.
SEED_ORG_SLUG = DEMO_ORG_SLUG
SEED_GROUP_SLUGS = frozenset({"frontend", "backend", "security"})
SEED_PROJECT_SLUGS = frozenset(
    {"portal-web", "portal-mobile", "portal-api", "scan-pipeline", "vuln-feed"}
)

# The projects the bundle shows: the seed's and the ones the capture job adds
# with real scan data before it captures (``datasets``). The capture checks
# for exactly these, so the second set is what the data step created, not
# whatever else the database holds.
CAPTURED_PROJECT_SLUGS = SEED_PROJECT_SLUGS | DATA_PROJECT_SLUGS

# The seeded accounts' shared password when DEMO_SUPER_ADMIN_PASSWORD is not
# set (scripts/seed_demo.py, _DEV_DEMO_PASSWORD_DEFAULT).
SEED_DEFAULT_PASSWORD = "DemoTest2026!"  # noqa: S105 - public demo fixture credential

# The upload sandbox only makes sense on a live server. Owned by the write
# guard, which matches the sandbox by this slug.
SANDBOX_PROJECT_SLUG = DEMO_SANDBOX_PROJECT_SLUG


@dataclass(frozen=True)
class Source:
    """A list request whose items fill path placeholders.

    ``request`` may use placeholders bound by ``parent``. Each item of the
    list at ``items`` (dotted for a list inside each item, as in
    ``items.obligations``) becomes one binding: the parent's binding plus
    ``fields`` (placeholder name -> item key). ``where`` keeps only the items
    whose fields have the given values, for paths the server answers
    differently by the kind of item. A source may come back empty for a role
    only if ``may_be_empty`` says so; otherwise an empty list fails the
    capture, so a broken id source cannot leave a screen out without anyone
    noticing.
    """

    request: str
    items: str
    fields: Mapping[str, str]
    parent: str | None = None
    may_be_empty: bool = False
    where: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Capture:
    """One path template and the requests made from it.

    ``expect`` maps a role to the status it must get; a role not in it is not
    requested. A set of statuses is allowed only where the live server itself
    answers differently per id, and the note says why. ``queries`` are query
    templates (``""`` for none) and may use placeholders from the source too.
    ``blank`` lists JSON keys whose string values are emptied before writing
    (``blank_keys``), in addition to ``ALWAYS_BLANK``.
    """

    path: str
    expect: Mapping[str, int | frozenset[int]]
    source: str | None = None
    queries: tuple[str, ...] = ("",)
    blank: tuple[str, ...] = ()
    note: str = ""

    @property
    def blanked(self) -> tuple[str, ...]:
        """Every key this capture empties."""
        return self.blank + ALWAYS_BLANK


@dataclass(frozen=True)
class Sample:
    """A list query sent to the server to hold the browser's answer against.

    The static app filters, sorts and pages lists itself
    (``scripts.demo_capture.lists``); the server's answers to these queries
    are what its answers are compared with. ``min_items`` is the fewest rows
    the sample must return, summed over the roles and ids it runs for: a
    filter that matches nothing on both sides proves nothing.
    """

    query: str
    min_items: int = 1


# Keys emptied in every answer. A scan of an uploaded SBOM keeps the upload's
# place on the worker's disk in its metadata (``sbom_path``); the screens do
# not show it.
ALWAYS_BLANK: tuple[str, ...] = ("sbom_path",)

# The six security checks. The posture view reads each one's recent runs and
# the CI view its baseline designations.
CHECK_TYPES: tuple[str, ...] = CHECK_TYPE_VALUES


def both(status: int = 200) -> dict[str, int]:
    return {"explore": status, "dev": status}


# Admin screens: the super admin reads them, a developer gets the existence
# hiding 404 (require_super_admin_or_404). The difference is asserted on the
# finished bundle, so a capture that ran both roles with one token fails.
ADMIN = {"explore": 200, "dev": 404}

# Admin screens the read-only demo hides from everyone (the middleware's
# admin allow-list in core/middleware.py does not have them). The 403 carries
# the demo problem type, which the screens show as the demo notice.
DEMO_HIDDEN = both(403)

_PROJECT_COMPONENTS = "limit=100&offset=0&order=asc&sort=name"

SOURCES: Mapping[str, Source] = {
    "project": Source(
        request="/v1/projects?page=1&size=100",
        items="items",
        fields={"project_id": "id"},
    ),
    "project_scan": Source(
        parent="project",
        request="/v1/projects/{project_id}/scans?page=1&size=100",
        items="items",
        fields={"scan_id": "id"},
    ),
    # Uploaded SBOMs (the data step's scans) get a conformance verdict; the
    # seed's scans are source scans and do not.
    "project_sbom_scan": Source(
        parent="project",
        request="/v1/projects/{project_id}/scans?page=1&size=100",
        items="items",
        fields={"scan_id": "id"},
        where={"kind": "sbom"},
    ),
    "project_source_scan": Source(
        parent="project",
        request="/v1/projects/{project_id}/scans?page=1&size=100",
        items="items",
        fields={"scan_id": "id"},
        where={"kind": "source"},
    ),
    # The demo seed issues one evidence key (the DevSecOps history), and the
    # integrations screen asks each listed key for its refused uploads.
    "api_key": Source(
        request="/v1/api-keys?page=1&page_size=20",
        items="items",
        fields={"api_key_id": "id"},
        may_be_empty=True,
    ),
    "project_security_run": Source(
        parent="project",
        request="/v1/projects/{project_id}/security-checks/runs?limit=100",
        items="items",
        fields={"run_id": "run_id"},
    ),
    "project_component": Source(
        parent="project",
        request=f"/v1/projects/{{project_id}}/components?{_PROJECT_COMPONENTS}",
        items="items",
        # `id` is the component version the drawer and detail route use;
        # `component_id` the package the organisation verdict is keyed on.
        fields={"component_id": "id", "package_id": "component_id"},
        # The seed gives components to two of its projects only.
        may_be_empty=True,
    ),
    "project_vulnerability": Source(
        parent="project",
        request="/v1/projects/{project_id}/vulnerabilities?limit=100&offset=0&sort=priority&order=desc",
        items="items",
        fields={"finding_id": "id", "external_id": "cve_id"},
        may_be_empty=True,
    ),
    "project_license": Source(
        parent="project",
        request="/v1/projects/{project_id}/compliance?limit=100&offset=0&sort=category&order=desc",
        items="items",
        fields={"license_finding_id": "license_finding_id"},
        may_be_empty=True,
    ),
    "project_obligation": Source(
        parent="project",
        request=(
            "/v1/projects/{project_id}/compliance"
            "?limit=100&offset=0&sort=category&order=desc&has_obligations=true"
        ),
        items="items.obligations",
        fields={"obligation_id": "obligation_id"},
        may_be_empty=True,
    ),
    "inventory_component": Source(
        request="/v1/inventory/components?limit=50&offset=0&sort=project_count&order=desc",
        items="items",
        fields={"inventory_component_id": "component_id"},
        may_be_empty=True,
    ),
    "organization": Source(
        request="/v1/admin/organizations",
        items="items",
        fields={"organization_id": "id"},
    ),
    "group": Source(
        request="/v1/groups?page=1&page_size=50",
        items="items",
        fields={"group_id": "id"},
    ),
    "admin_user": Source(
        request="/v1/admin/users?page=1&page_size=50",
        items="items",
        fields={"user_id": "id"},
    ),
    "admin_team": Source(
        request="/v1/admin/teams?page=1&page_size=50",
        items="items",
        fields={"team_id": "id"},
    ),
    "approval": Source(
        request="/v1/approvals?status=pending,under_review&page=1&page_size=25",
        items="items",
        fields={"approval_id": "id"},
        may_be_empty=True,
    ),
    "about_document": Source(
        request="/v1/about",
        items="documents",
        fields={"document_id": "id"},
    ),
}

CAPTURES: tuple[Capture, ...] = (
    # Session and shell.
    Capture("/auth/me", both()),
    Capture("/v1/notifications/unread-count", both()),
    Capture("/v1/notifications", both(), queries=("page=1&page_size=20&unread_only=false",)),
    Capture("/v1/users/me/notification-prefs", both()),
    Capture("/v1/users/me/oauth-identities", both()),
    Capture("/v1/saved-searches", both()),
    Capture("/v1/transition-approvals", both()),
    # Dashboard.
    Capture("/v1/dashboard/summary", both()),
    Capture("/v1/dashboard/action-queue", both()),
    Capture("/v1/dashboard/portfolio", both()),
    Capture("/v1/dashboard/trends", both(), queries=("days=30",)),
    # Company-wide DevSecOps view: the failure list offers 7 and 30 days.
    Capture("/v1/dashboard/devsecops", both(), queries=("days=7", "days=30")),
    Capture("/v1/dashboard/evidence/iso-18974", both()),
    # About.
    Capture("/v1/about", both()),
    Capture("/v1/about/notices/{document_id}", both(), source="about_document"),
    # Projects and scans.
    Capture("/v1/projects", both(), queries=("page=1&size=100",)),
    Capture(
        "/v1/scans",
        both(),
        queries=(
            "page=1&size=10",
            "page=1&size=20",
            "page=1&size=1&status=queued",
            "page=1&size=1&status=running",
        ),
    ),
    Capture("/v1/projects/{project_id}", both(), source="project"),
    Capture("/v1/projects/{project_id}/overview", both(), source="project"),
    Capture("/v1/projects/{project_id}/governance", both(), source="project"),
    Capture("/v1/projects/{project_id}/gate-result", both(), source="project"),
    Capture(
        "/v1/projects/{project_id}/releases",
        both(),
        source="project",
        queries=("page=1&size=1", "page=1&size=50"),
    ),
    Capture(
        "/v1/projects/{project_id}/components",
        both(),
        source="project",
        queries=(_PROJECT_COMPONENTS,),
    ),
    Capture("/v1/projects/{project_id}/dependency-graph", both(), source="project"),
    Capture(
        "/v1/projects/{project_id}/vulnerabilities",
        both(),
        source="project",
        queries=("limit=100&offset=0&order=desc&sort=priority",),
    ),
    Capture(
        "/v1/projects/{project_id}/compliance",
        both(),
        source="project",
        queries=(
            "limit=100&offset=0&order=desc&sort=category",
            "has_obligations=true&limit=100&offset=0&order=desc&sort=category",
        ),
    ),
    Capture(
        "/v1/projects/{project_id}/remediation/pull-requests",
        both(),
        source="project",
    ),
    Capture(
        "/v1/projects/{project_id}/reports/history",
        both(),
        source="project",
        queries=("page=1&page_size=50",),
    ),
    Capture("/v1/projects/{project_id}/security-checks", both(), source="project"),
    Capture(
        "/v1/projects/{project_id}/security-checks/runs",
        both(),
        source="project",
        queries=(*(f"check_type={c}&limit=5" for c in CHECK_TYPES), "limit=20"),
    ),
    Capture(
        "/v1/projects/{project_id}/security-checks/runs/{run_id}/rules",
        both(),
        source="project_security_run",
        queries=("page=1&page_size=10",),
    ),
    *(
        Capture(
            f"/v1/projects/{{project_id}}/security-checks/{check}/baseline-keys",
            both(),
            source="project",
            queries=("page=1&page_size=20",),
        )
        for check in CHECK_TYPES
    ),
    Capture("/v1/projects/{project_id}/evidence/iso-18974", both(), source="project"),
    Capture(
        "/v1/projects/{project_id}/source-tree",
        both(404),
        source="project",
        queries=("size=500",),
        note=(
            "Neither the seeded scans nor the uploaded SBOMs keep source files; "
            "the tab shows its empty state."
        ),
    ),
    Capture(
        "/v1/projects/{project_id}/scans",
        both(),
        source="project",
        queries=("page=1&size=100",),
    ),
    Capture("/v1/scans/{scan_id}", both(), source="project_scan"),
    Capture("/v1/scans/{scan_id}/provenance", both(), source="project_scan"),
    Capture(
        "/v1/scans/{scan_id}/log",
        {"explore": frozenset({200, 404}), "dev": frozenset({200, 404})},
        source="project_scan",
        note=(
            "Seeded scans never ran and have no log (404); a scan that ran, an "
            "uploaded SBOM's included, keeps its scan.log until the workspace "
            "cleaner removes it (200)."
        ),
    ),
    # Drawers and detail pages opened from the lists above.
    Capture("/v1/components/{component_id}", both(), source="project_component"),
    Capture(
        "/v1/organization-verdicts/effective/{project_id}/{package_id}",
        both(),
        source="project_component",
    ),
    Capture(
        "/v1/inventory/vulnerabilities/{external_id}/projects",
        both(),
        source="project_vulnerability",
    ),
    Capture(
        "/v1/vulnerability_findings/{finding_id}",
        both(),
        source="project_vulnerability",
    ),
    Capture(
        "/v1/license_findings/{license_finding_id}",
        both(),
        source="project_license",
    ),
    Capture(
        "/v1/projects/{project_id}/obligations/{obligation_id}",
        both(),
        source="project_obligation",
    ),
    Capture("/v1/projects/{project_id}/assignable-members", both(), source="project"),
    Capture(
        "/v1/projects/{project_id}/vulnerabilities/upgrade-clusters",
        both(),
        source="project",
    ),
    Capture(
        "/v1/projects/{project_id}/scans/{scan_id}/conformance",
        both(),
        source="project_sbom_scan",
    ),
    Capture(
        "/v1/projects/{project_id}/scans/{scan_id}/conformance",
        both(404),
        source="project_source_scan",
        note="Only an uploaded SBOM gets a conformance verdict; the seed's scans are source scans.",
    ),
    Capture("/v1/gate-policies/effective/{project_id}", both(), source="project"),
    # Downloads on the Reports tab, in their default form (latest scan, no
    # policy profile).
    Capture(
        "/v1/projects/{project_id}/sbom",
        both(),
        source="project",
        queries=(
            "format=cyclonedx-json",
            "format=cyclonedx-xml",
            "format=spdx-json",
            "format=spdx-tv",
        ),
    ),
    *(
        Capture(
            f"/v1/projects/{{project_id}}/sbom/{segment}",
            both(404),
            source="project",
            note=(
                "No scan in the capture is signed (no signing key is set); "
                "the screen shows that as not applicable."
            ),
        )
        for segment in (
            "signature-bundle",
            "signature",
            "certificate",
            "attestation",
            "attestation-certificate",
            "public-key",
        )
    ),
    Capture(
        "/v1/projects/{project_id}/notice",
        both(),
        source="project",
        queries=(
            "download=true&format=text",
            "download=true&format=markdown",
            "download=true&format=html",
        ),
    ),
    Capture(
        "/v1/projects/{project_id}/vex",
        both(),
        source="project",
        queries=("format=openvex", "format=cyclonedx"),
    ),
    Capture("/v1/projects/{project_id}/vulnerability-report.xlsx", both(), source="project"),
    # Groups.
    Capture("/v1/groups", both(), queries=("page=1&page_size=50",)),
    Capture("/v1/groups/{group_id}", both(), source="group"),
    Capture(
        "/v1/groups",
        both(),
        source="group",
        queries=("page=1&page_size=100&parent_id={group_id}",),
    ),
    Capture("/v1/groups/{group_id}/members", both(), source="group"),
    # Inventory.
    Capture(
        "/v1/inventory/components",
        both(),
        queries=("limit=50&offset=0&order=desc&sort=project_count",),
    ),
    Capture(
        "/v1/inventory/components/{inventory_component_id}/projects",
        both(),
        source="inventory_component",
    ),
    # Approvals, policies, integrations.
    Capture("/v1/approvals", both(), queries=("page=1&page_size=25&status=pending,under_review",)),
    Capture("/v1/license-policies", both(), queries=("page=1&page_size=1", "page=1&page_size=50")),
    Capture(
        "/v1/license-policies/teams/{group_id}",
        both(404),
        source="group",
        note="No group overrides the organisation policy in the seed.",
    ),
    Capture(
        "/v1/gate-policies/teams/{group_id}",
        both(404),
        source="group",
        note="No group sets its own gate policy in the seed.",
    ),
    Capture("/v1/gate-policies/epss-availability", both()),
    Capture(
        "/v1/license-policies/org/{organization_id}",
        {"explore": 404},
        source="organization",
        note="The seed sets no organisation license policy; the built-in categories apply.",
    ),
    Capture(
        "/v1/organization-verdicts/org/{organization_id}",
        {"explore": 200},
        source="organization",
        queries=("page=1",),
    ),
    Capture("/v1/approvals/{approval_id}", both(), source="approval"),
    Capture(
        "/v1/intake-requests",
        both(404),
        note="Intake requests are off by default; the screen says so.",
    ),
    Capture(
        "/v1/service-accounts",
        {"explore": 200, "dev": 404},
        source="group",
        queries=("team_id={group_id}",),
        note="Service accounts are for group admins; a developer gets the hiding 404.",
    ),
    Capture("/v1/api-keys", both(), queries=("page=1&page_size=1", "page=1&page_size=20")),
    Capture("/v1/api-keys/{api_key_id}/upload-rejections", both(), source="api_key"),
    # Administration.
    Capture("/v1/admin/health", ADMIN),
    Capture("/v1/admin/disk", ADMIN, blank=("path",)),
    Capture("/v1/admin/trivy/health", ADMIN, blank=("cache_dir",)),
    Capture("/v1/admin/kev/health", ADMIN),
    Capture("/v1/admin/eol/health", ADMIN),
    Capture("/v1/admin/malicious/health", ADMIN),
    Capture("/v1/admin/scans", ADMIN, queries=("page=1&page_size=50&status=running",)),
    Capture("/v1/admin/teams", ADMIN, queries=("page=1&page_size=50", "page=1&page_size=200")),
    Capture("/v1/admin/teams/{team_id}", {"explore": 200}, source="admin_team"),
    Capture("/v1/admin/users", ADMIN, queries=("page=1&page_size=50",)),
    Capture("/v1/admin/users/{user_id}", {"explore": 200}, source="admin_user"),
    Capture("/v1/admin/audit", ADMIN, queries=("page=1&page_size=50",)),
    Capture("/v1/admin/backup", DEMO_HIDDEN),
)

# GET paths the app calls that the bundle deliberately leaves out. Paths are
# OpenAPI templates; the reason is shown when the contract test fails.
EXCLUDED: Mapping[str, str] = {
    "/health": "Answered by the static adapter itself.",
    "/auth/oauth/providers": "Answered by the static adapter itself.",
    "/v1/admin/backup/{name}/download": "Forbidden: a database backup.",
    "/v1/admin/users/export": "Forbidden: the user roster export.",
    "/v1/admin/audit/export.csv": "Forbidden: the audit log export.",
    "/v1/user-anonymisation/awaiting-execution": "Forbidden: the anonymisation queue.",
    "/v1/search": "Typed search; answers depend on the visitor's text (later PR).",
    "/v1/search/results": "Typed search; answers depend on the visitor's text (later PR).",
    "/v1/external-packages": "Package lookup by a typed name; asks outside registries.",
    "/v1/external-advisories/{advisory_id}": "Advisory lookup by a typed id; asks outside feeds.",
    "/v1/projects/{project_id}/diff": "Compares two chosen scans; each project has one.",
    "/v1/projects/{project_id}/source-file": "No scan in the capture kept a source tree to open.",
    "/v1/projects/{project_id}/vulnerability-report.pdf": (
        "The PDF draws its text as font glyph ids, so the leak check cannot read it."
    ),
    "/v1/projects/{project_id}/licenses": "No screen calls listLicenses; compliance replaced it.",
    "/v1/projects/{project_id}/obligations": (
        "No screen calls listObligations; compliance replaced it."
    ),
    "/v1/projects/{project_id}/components/export.csv": (
        "Filtered CSV export; filters are a later PR."
    ),
    "/v1/projects/{project_id}/vulnerabilities/export.csv": (
        "Filtered CSV export; filters are a later PR."
    ),
    "/v1/inventory/components/export.csv": "Filtered CSV export; filters are a later PR.",
    "/v1/projects/{project_id}/security-checks/upload-keys": (
        "Upload keys belong to the CI set-up view, which the read-only demo does not offer."
    ),
}

# Never captured, whatever the plan says. Matched against the path template
# and against every concrete path the capture requests.
FORBIDDEN: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/v1/admin/backup/[^/]+/download$"),
    re.compile(r"^/v1/admin/users/export$"),
    re.compile(r"^/v1/admin/audit/export\.csv$"),
    re.compile(r"^/v1/user-anonymisation(/.*)?$"),
)


def is_forbidden(path: str) -> bool:
    """True when *path* (a template or a concrete path) may not be captured."""
    bare = path.split("?", 1)[0]
    return any(pattern.match(bare) for pattern in FORBIDDEN)


def blank_keys(body: object, keys: tuple[str, ...]) -> object:
    """*body* with every string value under one of *keys* emptied, at any depth.

    For fields that name the capture host's directories. The value is emptied
    rather than replaced so the screen shows nothing instead of a made-up path.
    """
    if isinstance(body, dict):
        for name, value in body.items():
            if name in keys and isinstance(value, str):
                body[name] = ""
            else:
                blank_keys(value, keys)
    elif isinstance(body, list):
        for item in body:
            blank_keys(item, keys)
    return body


# The hosts whose advisory links the bundle keeps: vulnerability databases,
# code and package hosts, and the security trackers of open distributions.
# Trivy's references also link to vendors' own advisory pages; the public
# demo does not show vendors' names, so any host not listed here is dropped.
# A host matches itself and its subdomains.
REFERENCE_HOSTS = frozenset(
    {
        "nvd.nist.gov",
        "cve.org",
        "cve.mitre.org",
        "cwe.mitre.org",
        "cisa.gov",
        "kb.cert.org",
        "osv.dev",
        "go.dev",
        "googlesource.com",
        "rustsec.org",
        "pypi.org",
        "www.npmjs.com",
        "openwall.com",
        "seclists.org",
        "lists.apache.org",
        "python.org",
        "owasp.org",
        "debian.org",
        "ubuntu.com",
        "gentoo.org",
        "suse.com",
        "opensuse.org",
        "almalinux.org",
        "rockylinux.org",
        "redhat.com",
        "linux.oracle.com",
    }
)


# On github.com, only links to an advisory or to the change that fixed it.
# Other repository links (proofs of concept, write-ups, gists) are named
# after whoever published them, vendors included.
GITHUB_REFERENCE_PATH = re.compile(
    r"^/(?:advisories/|[^/]+/[^/]+/(?:security/advisories|commit|pull|issues|releases)/)"
)


def _listed_host(url: str) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host == "github.com":
        return GITHUB_REFERENCE_PATH.match(parts.path) is not None
    return any(host == known or host.endswith(f".{known}") for known in REFERENCE_HOSTS)


def _kept_reference(item: object) -> bool:
    url = item.get("url") if isinstance(item, dict) else item
    if not isinstance(url, str) or not _listed_host(url):
        return False
    return not has_foreign_email(json.dumps(item))


def clean_references(body: object) -> object:
    """*body* with each ``references`` list cut down to the links it may show.

    A link stays when its host is in ``REFERENCE_HOSTS`` and it holds no
    e-mail address. Advisories link to mailing list archives whose URLs hold
    the list's address (``.../package-announce@lists.example.org/...``); the
    leak check refuses any address outside the demo domain, as it should, so
    those links are left out rather than published. Each advisory has several
    links, so the rest still say where it comes from.
    """
    if isinstance(body, dict):
        for name, value in body.items():
            if name == "references" and isinstance(value, list):
                body[name] = [item for item in value if _kept_reference(item)]
            else:
                clean_references(value)
    elif isinstance(body, list):
        for item in body:
            clean_references(item)
    return body


def clean_body(body: object, blank: tuple[str, ...]) -> object:
    """*body* as the bundle stores it: *blank* keys emptied, references cut down."""
    return clean_references(blank_keys(body, blank))


def _sorts(keys: tuple[str, ...], *, extra: str = "", min_items: int = 1) -> tuple[Sample, ...]:
    """One sample per sort key and direction."""
    prefix = f"{extra}&" if extra else ""
    return tuple(
        Sample(f"{prefix}order={order}&sort={key}", min_items)
        for key in keys
        for order in ("asc", "desc")
    )


# Queries sent to the server for each list in lists.json, whose answers the
# browser's list engine must reproduce (``scripts.demo_capture.lists``). They
# cover every sort key in both directions, each filter the screens offer,
# paging past the first row, mixed-case names (the text order) and empty
# results. ``min_items=0`` marks a sample the demo data has no rows for; it
# still checks the envelope and summary fields of an empty answer.
SAMPLES: Mapping[str, tuple[Sample, ...]] = {
    "project-vulnerabilities": (
        *_sorts(
            (
                "severity",
                "cvss",
                "status",
                "discovered_at",
                "epss",
                "reachable",
                "component",
                "priority",
                "sla_due",
            ),
            extra="limit=100&offset=0",
        ),
        Sample("limit=3&offset=2&order=asc&sort=component"),
        Sample("limit=100&offset=0&severity=critical"),
        Sample("limit=100&offset=0&severity=high&severity=medium"),
        Sample("limit=100&offset=0&severity=bogus", 0),
        Sample("limit=100&offset=0&status=new"),
        Sample("limit=100&offset=0&status=fixed", 0),
        Sample("limit=100&offset=0&search=LODASH"),
        Sample("limit=100&offset=0&search=cve-2024-9900"),
        Sample("limit=100&offset=0&search=DJANGO"),
        Sample("limit=100&offset=0&search=%25", 0),
        Sample("limit=100&offset=0&license_category=unknown"),
        Sample("limit=100&offset=0&license_category=forbidden&license_category=allowed"),
        Sample("limit=100&offset=0&min_epss=0.1", 0),
        Sample("limit=100&offset=0&reachable=unknown"),
        Sample("limit=100&offset=0&reachable=true", 0),
        Sample("limit=100&offset=0&sla=ok"),
        Sample("limit=100&offset=0&sla=overdue", 0),
        Sample("limit=100&offset=0&assignee=unassigned"),
        Sample("limit=100&offset=0&assignee=me", 0),
        Sample("limit=100&offset=0&order=asc&severity=low&sort=component"),
    ),
    "project-components": (
        *_sorts(("name", "severity", "license"), extra="limit=100&offset=0"),
        Sample("limit=4&offset=3&order=desc&sort=name"),
        Sample("limit=100&offset=0&search=y"),
        Sample("limit=100&offset=0&search=PKG%3ANPM"),
        Sample("limit=100&offset=0&search=1.0.0", 0),
        Sample("limit=100&offset=0&severity=critical&severity=low"),
        Sample("limit=100&offset=0&severity=none"),
        Sample("limit=100&offset=0&license_category=allowed"),
        Sample("limit=100&offset=0&direct=true"),
        Sample("limit=100&offset=0&direct=false"),
        Sample("limit=100&offset=0&dependency_scope=unspecified"),
        Sample("limit=100&offset=0&dependency_scope=required"),
        Sample("limit=100&offset=0&eol=true"),
        Sample("limit=100&offset=0&outdated=true"),
        Sample("limit=100&offset=0&malicious=true", 0),
        Sample("limit=100&malicious=false&offset=0"),
        Sample("limit=100&offset=0&severity=bogus", 0),
    ),
    "project-compliance": (
        *_sorts(
            ("category", "license_name", "spdx_id", "affected_count"),
            extra="limit=100&offset=0",
        ),
        Sample("has_obligations=true&limit=100&offset=0&order=desc&sort=category"),
        Sample("has_obligations=false&limit=100&offset=0&order=desc&sort=category"),
        Sample("category=allowed&limit=100&offset=0"),
        Sample("category=forbidden&category=conditional&limit=100&offset=0"),
        Sample("category=bogus&limit=100&offset=0", 0),
        Sample("limit=100&offset=0&search=mit"),
        Sample("limit=100&offset=0&search=LICENSE"),
        Sample("limit=1&offset=1&order=asc&sort=license_name"),
        Sample("conflict=incompatible&limit=100&offset=0", 0),
    ),
    "inventory-components": (
        *_sorts(("name", "project_count", "severity", "license"), extra="limit=50&offset=0"),
        Sample("limit=3&offset=4&order=asc&sort=name"),
        Sample("limit=50&offset=0&q=a"),
        Sample("limit=50&offset=0&q=%20PYYAML%20"),
        Sample("limit=50&offset=0&q=pkg%3Apypi"),
        Sample("limit=50&offset=0&q=golang.org%2Fx"),
        Sample("limit=50&offset=0&package_type=npm"),
        Sample("limit=50&offset=0&package_type=maven&package_type=golang"),
        Sample("limit=50&offset=0&package_type=NPM", 0),
        Sample("limit=50&offset=0&severity=high"),
        Sample("limit=50&offset=0&license_category=allowed"),
        Sample("eol=true&limit=50&offset=0"),
        Sample("limit=50&offset=0&outdated=true"),
    ),
    "projects": (
        Sample("page=1&size=100"),
        Sample("page=2&size=2"),
        Sample("page=1&size=20&q=PORTAL"),
        Sample("page=1&size=20&q=api"),
        Sample("page=1&size=20&q=%20", 1),
        Sample("page=1&size=100&distribution_model=unset"),
        Sample("page=1&size=100&distribution_model=saas", 0),
        Sample("page=1&size=100&business_unit=nope", 0),
        Sample("include_archived=true&size=100"),
        Sample("q=feed&size=10"),
    ),
    "scans": (
        Sample("page=1&size=20"),
        Sample("page=1&size=10"),
        Sample("page=2&size=2"),
        Sample("page=1&size=20&status=succeeded"),
        Sample("page=1&size=1&status=running", 0),
        Sample("page=1&size=1&status=queued", 0),
        Sample("page=1&size=20&status=failed", 0),
    ),
    "approvals": (
        Sample("page=1&page_size=25&status=pending,under_review"),
        Sample("page=1&page_size=25"),
        Sample("page=1&page_size=25&status=pending"),
        Sample("page=1&page_size=25&status=approved", 0),
        Sample("page=2&page_size=25", 0),
        Sample("from_dt=2000-01-01&page=1&page_size=25"),
        Sample("page=1&page_size=25&to_dt=2000-01-01", 0),
    ),
    "notifications": (
        Sample("page=1&page_size=20&unread_only=false"),
        Sample("page=1&page_size=20&unread_only=true"),
        Sample("page=2&page_size=1&unread_only=false"),
        Sample("page=3&page_size=1&unread_only=true", 0),
    ),
    "admin-users": (
        Sample("page=1&page_size=50"),
        Sample("page=2&page_size=2"),
        Sample("page=1&page_size=50&role=super_admin"),
        Sample("active=true&page=1&page_size=50"),
        Sample("active=false&page=1&page_size=50", 0),
        Sample("page=1&page_size=50&search=EXPLORE"),
        Sample("page=1&page_size=20&search=demo"),
        # Only in a full name, never in an address.
        Sample("page=1&page_size=50&search=Explorer"),
        Sample("page=1&page_size=50&search=DEVELOPER"),
        Sample("page=1&page_size=50&search=%20%20", 1),
    ),
    "admin-teams": (
        Sample("page=1&page_size=50"),
        Sample("page=1&page_size=200"),
        Sample("page=2&page_size=1"),
        Sample("page=1&page_size=50&search=END"),
        Sample("page=1&page_size=50&search=zz", 0),
    ),
    "admin-audit": (
        # The data step's writes and the capture's own sign-ins.
        Sample("page=1&page_size=50"),
        Sample("page=1&page_size=25&target_table=projects"),
        Sample("action=create&action_match=exact&page=1&page_size=50"),
        Sample("action=project.create&action_match=exact&page=1&page_size=50", 0),
        Sample("from=2000-01-01T00:00&page=1&page_size=50&to=2100-01-01T00:00"),
    ),
    "admin-scans": (
        Sample("page=1&page_size=50", 1),
        Sample("page=1&page_size=50&status=running", 0),
        Sample("page=1&page_size=50&status=succeeded"),
        Sample("kind=source&page=1&page_size=50"),
        Sample("kind=sbom&page=1&page_size=50"),
        Sample("page=1&page_size=50&project=PORTAL"),
        Sample("page=2&page_size=2"),
    ),
}
