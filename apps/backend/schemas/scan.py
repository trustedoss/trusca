# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Project + Scan request/response schemas — Phase 2 PR #7.

Pydantic v2. The Project schemas are split into Create/Update/Public so:
  - inbound JSON cannot smuggle server-managed fields (`id`, `archived_at`,
    `latest_scan_id`, `created_*`);
  - mutating updates cannot rewrite identity fields (`team_id`, `slug`);
  - the public shape is the single response contract used by every endpoint.

Quality standard §4 (CLAUDE.md): validation failures here surface as 422
problem+json automatically via the RequestValidationError handler in
core.errors.

ENUM tuples (visibility, scan kind, scan status) come from `models.scan` so
the API and the DB ENUMs cannot drift.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_serializer,
    field_validator,
    model_validator,
)

from core.pii_mask import mask_git_url
from core.url_guard import GitUrlValidationError, validate_git_url
from schemas.group import GroupBreadcrumbEntry

# Schemas normally sit BELOW services, and this is the one import that runs the
# other way. It is safe because ``services.license_expression`` is a leaf: it
# depends on structlog and nothing else in the tree, so no cycle can form. The
# alternative — a second SPDX syntax check living in the schema layer — would
# be a copy of a hardened parser, which is worse than an unusual import.
from services.license_expression import validate_expression_syntax

# ---------------------------------------------------------------------------
# Constraints
# ---------------------------------------------------------------------------

# Project slug: lowercase letters, digits, dashes. 1-64 chars. No leading/
# trailing dash. The DB column already enforces 64 char max via String(64).
_SLUG_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")

# Reserved slugs that the schema rejects even though they match the pattern
# (BUG-011). ``organization`` is reserved for the Phase 3+ org-wide projects
# feature: an org-wide route/segment would collide with a project that owns the
# slug. Rejecting it at the schema layer keeps the guarantee next to the
# contract (the visibility validator below references the same reservation).
_RESERVED_SLUGS = frozenset({"organization"})

# Loose git URL guard. We accept:
#   - https://host/path(.git)
#   - http://host/path  (intranet HTTP — common in self-hosted GitLab)
#   - ssh://git@host/path
#   - git@host:path     (the SCP-like SSH form)
#   - git+ssh://...     (occasionally produced by package metadata)
# The objective is "filter out obvious junk while not rejecting legitimate
# enterprise URLs". The shape check below is paired with the SSRF guard in
# core.url_guard.validate_git_url, which enforces scheme allow-list and
# rejects RFC1918 / loopback / cloud-metadata hostnames.
_GIT_URL_PATTERN = re.compile(
    r"^(?:https?://|ssh://|git\+ssh://|git://|[A-Za-z0-9_.\-]+@[A-Za-z0-9_.\-]+:).+",
)

# default_branch is forwarded to the GitHub remediation-PR service (b3), where it
# is interpolated into GitHub API URL paths/queries and the PR `base` field. We
# restrict it to a git-ref-safe charset here at the API boundary (defence in
# depth — b3 re-validates too). The charset is letters/digits and the ref-safe
# punctuation `._/-`; we additionally reject `..` (path traversal) and a leading
# `/` (empty path segment) in the validator. This rejects control chars, spaces,
# `&`, `?`, `#` by construction (they are not in the charset).
_DEFAULT_BRANCH_PATTERN = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")


def _validate_default_branch(value: str | None) -> str | None:
    """Shared default_branch validator for ProjectCreate / ProjectUpdate.

    Returns ``None`` for an empty/blank value (the project falls back to the
    server default ``main``); otherwise enforces the git-ref-safe shape and
    rejects traversal / leading-slash. Raises ``ValueError`` (Pydantic → 422).
    """
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if (
        not _DEFAULT_BRANCH_PATTERN.match(stripped)
        or ".." in stripped
        or stripped.startswith("/")
    ):
        raise ValueError(
            "default_branch must be a git-ref-safe name (letters, digits, and"
            " '._/-' only; no spaces, control chars, '&', '?', '#', '..', or a"
            " leading '/')",
        )
    return stripped


# The outbound license a project declares (gap #27). Bounded to the column's
# 255 chars; the expression evaluator's own ceiling is far above that, so a
# value that fits the column always reaches the parser intact.
DECLARED_LICENSE_MAX_LENGTH = 255


def _validate_declared_license(value: str | None) -> str | None:
    """Shared ``declared_license`` validator for ProjectCreate / ProjectUpdate.

    Blank means "not declared" and normalises to ``None`` — the conflict
    service produces no verdict at all for a project without an outbound
    license, and an empty string must land in that same state rather than
    becoming an unparseable declaration.

    Otherwise the value must be a well-formed SPDX expression. Only the syntax
    is checked: a license nobody has heard of is a legitimate declaration (a
    ``LicenseRef-`` id, a company's own terms), and the conflict service says
    so honestly by reporting ``unknown``. What is rejected is input that cannot
    be parsed at all, because storing it would make every later verdict
    ``unknown`` with nothing on screen to explain why.
    """
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    warning = validate_expression_syntax(stripped)
    if warning is not None:
        raise ValueError(
            "declared_license must be a valid SPDX license expression"
            f" (parse error: {warning}) — e.g. 'Apache-2.0' or 'MIT OR Apache-2.0'",
        )
    return stripped


# The four scenarios, spelled out for the OpenAPI contract. The service holds
# the same tuple; ``test_catalog_contracts`` asserts the two agree, because a
# value accepted here and unknown there would be stored and then ignored.
AiUsageContext = Literal["internal", "product", "redistribute", "outputs-only"]
AI_USAGE_SCENARIOS: tuple[str, ...] = ("internal", "product", "redistribute", "outputs-only")


# How the software reaches the people who use it. A closed set, unlike the two
# free-text attributes beside it, because this is not an organizational label:
# it decides which licence obligations bind, and the difference between
# offering a network service and shipping a binary is the difference between
# AGPL section 13 applying and not. The service holds the same tuple and
# ``test_catalog_contracts`` asserts the two agree.
DistributionModel = Literal["internal", "saas", "binary", "source", "embedded"]
DISTRIBUTION_MODELS: tuple[str, ...] = (
    "internal",
    "saas",
    "binary",
    "source",
    "embedded",
)


def _validate_distribution_model(value: str | None) -> str | None:
    """Shared ``distribution_model`` validator for ProjectCreate / ProjectUpdate.

    Blank normalises to ``None``, which means "judged as though it ships every
    way" - the conservative reading, not an absence. Anything outside the set
    is rejected rather than dropped, for the reason the AI usage context is:
    a typo that silently became "unspecified" would leave the operator looking
    at a screen that says they narrowed nothing.
    """
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if stripped not in DISTRIBUTION_MODELS:
        raise ValueError(
            "distribution_model must be one of: " + ", ".join(DISTRIBUTION_MODELS)
        )
    return stripped


def _validate_org_attribute(value: str | None) -> str | None:
    """Trim a free-text organizational attribute, blank to ``None``.

    Stored trimmed so that "Platform" and "Platform " are one bucket in the
    filter rather than two that look identical on screen.
    """
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _validate_ai_usage_context(value: str | None) -> str | None:
    """Shared ``ai_usage_context`` validator for ProjectCreate / ProjectUpdate.

    Blank normalises to ``None``, which means "judge against the full terms" -
    the conservative reading, not an absence. Anything outside the four
    scenarios is rejected rather than dropped: a typo that silently became
    "no scenario" would quietly widen every verdict, and the operator would
    have no way to tell from the screen that their setting never took.
    """
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if stripped not in AI_USAGE_SCENARIOS:
        raise ValueError(
            "ai_usage_context must be one of: " + ", ".join(AI_USAGE_SCENARIOS)
        )
    return stripped


# ---------------------------------------------------------------------------
# Scan metadata bounds (M-2 — security review finding from PR #7)
# ---------------------------------------------------------------------------
#
# `ScanCreate.metadata` is a JSONB blob. Without bounds the API would let a
# client store an unbounded payload (or crash structlog on logging). We cap:
#   - Serialized JSON byte size at 16 KiB (compact form).
#   - Nested depth at 4 (matches the deepest legitimate shape we see in
#     practice: { ort: { rules: { ignore: [...] } } }).
#
# Both checks run inside `ScanCreate._validate_metadata`. Failures surface
# as 422 problem+json via the FastAPI RequestValidationError handler.
_SCAN_METADATA_MAX_BYTES = 16 * 1024
_SCAN_METADATA_MAX_DEPTH = 4

# feat/zip-upload: how the worker materialises the source tree.
#   - "git"    (default / backward-compatible): clone project.git_url
#   - "upload": extract a previously-uploaded zip identified by archive_id
_SCAN_SOURCE_TYPES = frozenset({"git", "upload"})

# Feature #18 Part A — version label. An optional ``metadata.release`` (e.g.
# "v1.2.3") names the shipped unit a scan corresponds to, so a user can map a
# release tag → its scan findings. Vocabulary note: "release" is a succeeded
# scan (see ``schemas.release_snapshot``); "version" is this label attached to
# one. The JSON key stays ``release`` — it is a published API field. We restrict
# it to the SAME git-ref-safe charset/length approach used for ``default_branch``
# (letters, digits, and the ref-safe punctuation ``._/-``), bounded at 100 chars
# (a generous cap for a version/ref label — well under the 16 KiB metadata cap).
# The label is descriptive-only metadata: it is never interpolated into a shell,
# a URL path, or a git ref, but we still validate it at the boundary so the
# stored value is predictable and the UI never has to defend against control
# chars / spaces / shell metacharacters. Empty / missing is allowed.
_SCAN_RELEASE_MAX_LEN = 100
_SCAN_RELEASE_PATTERN = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")

# Scan-log verbosity (feat/scan-log-verbosity) — an optional
# ``metadata.verbosity`` lets the user request a louder tool trace for a single
# scan. ``"normal"`` (the default when the key is absent) keeps the standard
# progress stream; ``"verbose"`` flips cdxgen / scancode / Trivy into their
# debug/verbose modes so the scan-log drawer renders a full diagnostic trace.
# It never reaches a shell — the worker maps it to fixed CLI flags — but we
# still validate it at the boundary so the stored value is predictable.
_SCAN_VERBOSITY_VALUES = frozenset({"normal", "verbose"})


def _measure_metadata_depth(value: Any, *, _level: int = 0) -> int:
    """Return the maximum nesting depth of `value` (scalars = 0)."""
    if _level > _SCAN_METADATA_MAX_DEPTH * 4:
        # Defensive guard against pathological recursion before pydantic
        # gets a chance to enforce the cap.
        return _level
    if isinstance(value, dict):
        if not value:
            return _level + 1
        return max(
            _measure_metadata_depth(v, _level=_level + 1) for v in value.values()
        )
    if isinstance(value, list):
        if not value:
            return _level + 1
        return max(
            _measure_metadata_depth(item, _level=_level + 1) for item in value
        )
    return _level

ProjectSlug = Annotated[
    str,
    StringConstraints(min_length=1, max_length=64, strip_whitespace=True),
]
ProjectName = Annotated[
    str,
    StringConstraints(min_length=1, max_length=255, strip_whitespace=True),
]

# Visibility values mirror models.scan.PROJECT_VISIBILITY_VALUES. We keep the
# Literal here local — drift would surface immediately as a mypy error in the
# service layer when it casts to the model column.
ProjectVisibility = Literal["team", "organization"]
ScanKind = Literal["source", "container", "sbom"]
ScanStatus = Literal["queued", "running", "succeeded", "failed", "cancelled"]


# ---------------------------------------------------------------------------
# Project — request / response
# ---------------------------------------------------------------------------


class ProjectCreate(BaseModel):
    """Inbound payload for POST /v1/projects."""

    model_config = ConfigDict(extra="forbid")

    team_id: uuid.UUID
    name: ProjectName
    slug: ProjectSlug
    description: str | None = Field(default=None, max_length=4000)
    git_url: str | None = Field(default=None, max_length=2048)
    default_branch: str | None = Field(default=None, max_length=255)
    # PR #7 only stores 'team'; 'organization' visibility is reserved for
    # Phase 3+ org-wide projects. The validator below rejects 'organization'
    # at the schema layer so the rejection lives next to the contract.
    visibility: ProjectVisibility = "team"
    declared_license: str | None = Field(
        default=None,
        max_length=DECLARED_LICENSE_MAX_LENGTH,
        description=(
            "SPDX id or expression the project itself is distributed under "
            "('Apache-2.0', 'MIT OR Apache-2.0'). Drives the outbound-license "
            "conflict verdicts on the Licenses tab. Omit or leave blank when "
            "the project does not declare one — no verdicts are produced, "
            "which is not the same as a clean result."
        ),
    )

    ai_usage_context: AiUsageContext | None = Field(
        default=None,
        description=(
            "How this project intends to use the AI models it carries. Narrows "
            "a model or dataset license to the conditions that bind that use "
            "('internal', 'product', 'redistribute', 'outputs-only'). Omit to "
            "judge against the full terms, which is the conservative reading."
        ),
    )


    business_unit: str | None = Field(
        default=None,
        max_length=120,
        description=(
            "Which part of the organization owns this project. Free text: a "
            "division, a cost centre and a squad are the same slot to "
            "different organizations. Used to narrow the portfolio list."
        ),
    )
    owner_contact: str | None = Field(
        default=None,
        max_length=255,
        description="Who to ask about this project. A name, a team alias or an address.",
    )
    distribution_model: DistributionModel | None = Field(
        default=None,
        description=(
            "How this software reaches the people who use it: 'internal', "
            "'saas', 'binary', 'source' or 'embedded'. Omit when it has not "
            "been decided, which is judged as though it ships every way."
        ),
    )

    @field_validator("declared_license")
    @classmethod
    def _validate_declared_license(cls, value: str | None) -> str | None:
        return _validate_declared_license(value)

    @field_validator("ai_usage_context", mode="before")
    @classmethod
    def _validate_ai_usage_context(cls, value: str | None) -> str | None:
        return _validate_ai_usage_context(value)

    @field_validator("business_unit", "owner_contact", mode="before")
    @classmethod
    def _validate_org_attribute(cls, value: str | None) -> str | None:
        return _validate_org_attribute(value)

    @field_validator("distribution_model", mode="before")
    @classmethod
    def _validate_distribution_model(cls, value: str | None) -> str | None:
        return _validate_distribution_model(value)

    @field_validator("slug")
    @classmethod
    def _validate_slug(cls, value: str) -> str:
        if not _SLUG_PATTERN.match(value):
            raise ValueError(
                "slug must be lowercase alphanumerics and dashes,"
                " 1-64 chars, no leading/trailing dash",
            )
        if value in _RESERVED_SLUGS:
            raise ValueError(f"slug {value!r} is reserved and cannot be used")
        return value

    @field_validator("git_url")
    @classmethod
    def _validate_git_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            return None
        if not _GIT_URL_PATTERN.match(stripped):
            raise ValueError(
                "git_url must look like an https://, ssh://, git@host: or"
                " git+ssh:// repository URL",
            )
        # SSRF guard (M-4): scheme allow-list + DNS-resolved IP is not in
        # any non-routable / metadata range. Raises GitUrlValidationError
        # (a ValueError subclass) — Pydantic surfaces it as 422.
        try:
            return validate_git_url(stripped)
        except GitUrlValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("default_branch")
    @classmethod
    def _validate_default_branch(cls, value: str | None) -> str | None:
        return _validate_default_branch(value)

    @field_validator("visibility")
    @classmethod
    def _enforce_team_visibility(cls, value: str) -> str:
        # Phase 3+ TODO: relax once organization-wide projects are reachable
        # from the list endpoint (cf. project_service.list_projects).
        if value != "team":
            raise ValueError(
                "visibility='organization' is not enabled in this release;"
                " only 'team' is currently supported",
            )
        return value


class ProjectUpdate(BaseModel):
    """
    Inbound payload for PATCH /v1/projects/{project_id}.

    `team_id` and `slug` are intentionally NOT updatable: changing the team
    would require re-scoping every audit log, scan, and finding; changing the
    slug would invalidate webhook URLs and CLI bookmarks. If the product ever
    needs slug rename, model it as a separate `POST /v1/projects/{id}:rename`
    operation that does the rewrite in one transaction.
    """

    model_config = ConfigDict(extra="forbid")

    name: ProjectName | None = None
    description: str | None = Field(default=None, max_length=4000)
    git_url: str | None = Field(default=None, max_length=2048)
    default_branch: str | None = Field(default=None, max_length=255)
    visibility: ProjectVisibility | None = None
    # Gap #27 — outbound license. A blank string clears the declaration (the
    # validator normalises it to None), which is how the settings form removes
    # one: unlike the write-only credential below, this value is readable, so
    # "set it to empty" is unambiguous and needs no separate clear flag.
    declared_license: str | None = Field(
        default=None,
        max_length=DECLARED_LICENSE_MAX_LENGTH,
        description=(
            "SPDX id or expression the project is distributed under. Send an "
            "empty string to remove an existing declaration; omit the field to "
            "leave it unchanged."
        ),
    )
    # Gap #28: intended use of the models this project carries. Same
    # empty-string-clears contract as declared_license above.
    ai_usage_context: AiUsageContext | None = Field(
        default=None,
        description=(
            "How this project intends to use its AI models ('internal', "
            "'product', 'redistribute', 'outputs-only'). Send an empty string "
            "to clear it and judge against the full terms; omit the field to "
            "leave it unchanged."
        ),
    )
    # N16 organizational attributes. Same empty-string-clears contract as
    # declared_license above: these are readable values, so "set it to empty"
    # is unambiguous and needs no separate clear flag.
    business_unit: str | None = Field(
        default=None,
        max_length=120,
        description=(
            "Which part of the organization owns this project. Send an empty "
            "string to clear it; omit the field to leave it unchanged."
        ),
    )
    owner_contact: str | None = Field(
        default=None,
        max_length=255,
        description=(
            "Who to ask about this project. Send an empty string to clear it; "
            "omit the field to leave it unchanged."
        ),
    )
    distribution_model: DistributionModel | None = Field(
        default=None,
        description=(
            "How this software reaches its users ('internal', 'saas', "
            "'binary', 'source', 'embedded'). Send an empty string to clear "
            "it and judge as though it ships every way; omit to leave it "
            "unchanged."
        ),
    )

    # Feature #18 Part B — private-repo git credential (WRITE-ONLY).
    #
    # `git_credential` is a plaintext PAT / deploy token. When provided and
    # non-empty the service encrypts it (core.crypto.encrypt_secret) and stores
    # the Fernet ciphertext in `projects.git_credential_encrypted`. It is NEVER
    # echoed back in any response (there is deliberately NO matching field on
    # ProjectPublic) — the read side only exposes the boolean `has_git_credential`.
    # An 8 KiB cap is a generous ceiling for a PAT / deploy token (GitHub PATs are
    # ~40-93 chars; an SSH key is a future step) while bounding the encrypt input.
    #
    # `clear_git_credential` is the explicit way to remove a stored credential
    # (set the column back to NULL). We use a dedicated boolean flag rather than
    # overloading `git_credential=""`/`null`, because the field is write-only and
    # "unset vs explicit-null" under PATCH semantics is ambiguous for a secret —
    # a boolean flag makes the caller's intent unambiguous and is self-documenting
    # in the OpenAPI schema. Setting both `git_credential` (non-empty) AND
    # `clear_git_credential=true` in one request is rejected (422) by the
    # validator below as a contradictory payload.
    git_credential: str | None = Field(
        default=None,
        max_length=8192,
        description=(
            "Write-only plaintext git credential (PAT / deploy token) for cloning "
            "a private repo. Encrypted at rest; NEVER returned in any response. "
            "Provide a non-empty value to set/rotate it. Omit to leave it "
            "unchanged. Use `clear_git_credential: true` to remove it."
        ),
    )
    clear_git_credential: bool = Field(
        default=False,
        description=(
            "Set true to remove a stored git credential (column → NULL). "
            "Cannot be combined with a non-empty `git_credential`."
        ),
    )

    @model_validator(mode="after")
    def _validate_credential_intent(self) -> ProjectUpdate:
        """Reject a contradictory credential payload (set AND clear in one request).

        A non-empty `git_credential` means "set/rotate"; `clear_git_credential`
        means "remove". Asking for both at once is ambiguous, so we 422 rather
        than silently picking one.
        """
        if (
            self.clear_git_credential
            and self.git_credential is not None
            and self.git_credential.strip() != ""
        ):
            raise ValueError(
                "git_credential and clear_git_credential are mutually exclusive:"
                " provide a non-empty git_credential to set it, OR"
                " clear_git_credential=true to remove it, not both",
            )
        return self

    @field_validator("git_url")
    @classmethod
    def _validate_git_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            return None
        if not _GIT_URL_PATTERN.match(stripped):
            raise ValueError(
                "git_url must look like an https://, ssh://, git@host: or"
                " git+ssh:// repository URL",
            )
        try:
            return validate_git_url(stripped)
        except GitUrlValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("default_branch")
    @classmethod
    def _validate_default_branch(cls, value: str | None) -> str | None:
        return _validate_default_branch(value)

    @field_validator("declared_license")
    @classmethod
    def _validate_declared_license(cls, value: str | None) -> str | None:
        return _validate_declared_license(value)

    @field_validator("ai_usage_context", mode="before")
    @classmethod
    def _validate_ai_usage_context(cls, value: str | None) -> str | None:
        return _validate_ai_usage_context(value)

    @field_validator("business_unit", "owner_contact", mode="before")
    @classmethod
    def _validate_org_attribute(cls, value: str | None) -> str | None:
        return _validate_org_attribute(value)

    @field_validator("distribution_model", mode="before")
    @classmethod
    def _validate_distribution_model(cls, value: str | None) -> str | None:
        return _validate_distribution_model(value)

    @field_validator("visibility")
    @classmethod
    def _enforce_team_visibility(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value != "team":
            raise ValueError(
                "visibility='organization' is not enabled in this release;"
                " only 'team' is currently supported",
            )
        return value


class LicenseCategorySummary(BaseModel):
    """Per-project license-category counts for the project-list license axis.

    Mirrors :class:`SeveritySummary` but indexed by license category instead
    of CVE severity. Counts are the number of *components* (component_versions)
    whose worst license-category rank lands in each bucket, over the project's
    latest **succeeded** scan. Buckets follow the dashboard's rank ordering:
    ``forbidden`` (worst) → ``conditional`` → ``allowed`` → ``unknown``. The
    Projects-page "License classification" card collapses each project's
    counts to its worst non-zero bucket; the segment-click filter narrows the
    project list to projects whose worst bucket matches.
    """

    model_config = ConfigDict(from_attributes=True)

    forbidden: int = Field(default=0, ge=0)
    conditional: int = Field(default=0, ge=0)
    allowed: int = Field(default=0, ge=0)
    unknown: int = Field(default=0, ge=0)


class SeveritySummary(BaseModel):
    """Per-project vulnerability-severity counts for the project-list risk badge.

    Counts are the number of *components* (component_versions) landing in each
    severity bucket — the worst CVE finding per component — within the project's
    latest **succeeded** scan (resolved via
    ``services.scan_resolution.latest_succeeded_scan_id``, the same anchor the
    overview / build-gate use). Only the four risk-bearing buckets are surfaced
    (``info`` / ``none`` are not actionable on a list-row indicator). A project
    with a succeeded scan but no CVE findings yields all-zero counts; a project
    that has never succeeded a scan surfaces ``severity_summary = null`` instead
    (see ``ProjectPublic.severity_summary``).
    """

    model_config = ConfigDict(from_attributes=True)

    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)


class ProjectPublic(BaseModel):
    """Outbound shape for every project-bearing response."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    team_id: uuid.UUID
    name: str
    slug: str
    description: str | None
    git_url: str | None
    default_branch: str | None
    visibility: ProjectVisibility
    declared_license: str | None = Field(
        default=None,
        description=(
            "The SPDX id or expression the project is distributed under, or "
            "null when none is declared. Null means outbound-license conflicts "
            "are not assessed at all."
        ),
    )
    ai_usage_context: AiUsageContext | None = Field(
        default=None,
        description=(
            "The intended use of this project's AI models, or null. Unlike "
            "declared_license, null does not disable the axis, it judges "
            "against the full license terms."
        ),
    )
    business_unit: str | None = Field(
        default=None,
        description="Which part of the organization owns this project, or null.",
    )
    owner_contact: str | None = Field(
        default=None, description="Who to ask about this project, or null."
    )
    distribution_model: DistributionModel | None = Field(
        default=None,
        description=(
            "How this software reaches its users, or null. Like "
            "ai_usage_context, null does not disable an axis: it is judged as "
            "though the software ships every way."
        ),
    )

    @field_serializer("git_url")
    def _mask_git_url(self, value: str | None) -> str | None:
        """Strip any embedded credential (userinfo) from git_url on the wire (C-2).

        A private repo may legitimately carry a PAT as ``https://<token>@host/...``
        (the documented inline-credential mechanism the clone path honours). The
        token must never leave the API though, so we redact the userinfo segment
        on every outbound serialization — read responses, the project list, and
        anything that embeds ``ProjectPublic``. Applied at serialization so even
        rows persisted before this fix are masked on read. Scheme-aware: only
        http/https userinfo is stripped, so ``ssh://git@host`` stays accurate.
        """
        return mask_git_url(value)
    archived_at: datetime | None
    created_by_user_id: uuid.UUID | None
    latest_scan_id: uuid.UUID | None
    # Feature #18 Part B — read-only "is a private-repo credential configured?"
    # flag. This is the ONLY thing the read side exposes about the credential:
    # the plaintext and the ciphertext are NEVER returned. Derived from the
    # `Project.has_git_credential` computed property (true iff
    # `git_credential_encrypted` is non-null) so `from_attributes` picks it up
    # without the schema ever touching the ciphertext column.
    has_git_credential: bool = False
    # #25 — project-list status badge + risk indicator. These two fields are
    # populated ONLY on the list endpoint (GET /v1/projects), which enriches each
    # page row in TWO batched queries (no N+1). On single-project responses
    # (GET/POST/PATCH /v1/projects/{id}) they default to null — the detail UI
    # reads status / severity from the richer overview endpoint instead.
    latest_scan_status: ScanStatus | None = Field(
        default=None,
        description=(
            "Status of the project's latest scan *attempt* (the scan pointed at "
            "by `latest_scan_id`): queued|running|succeeded|failed|cancelled. "
            "`null` when the project has never been scanned — the UI renders an "
            "'Idle' badge. This tracks the attempt timeline, NOT the current SCA "
            "posture (a failed latest attempt still shows `failed` here while "
            "`severity_summary` reflects the last succeeded scan)."
        ),
    )
    severity_summary: SeveritySummary | None = Field(
        default=None,
        description=(
            "Vulnerability-severity component counts from the project's latest "
            "*succeeded* scan (the same anchor the overview / build-gate use). "
            "`null` when the project has no succeeded scan. Drives the per-row "
            "risk indicator. Note this can be non-null even when "
            "`latest_scan_status` is 'failed' — the last *attempt* failed but an "
            "earlier scan succeeded and its findings remain the current posture."
        ),
    )
    license_category_summary: LicenseCategorySummary | None = Field(
        default=None,
        description=(
            "License-category component counts from the project's latest "
            "*succeeded* scan (same anchor as severity_summary). `null` when "
            "the project has no succeeded scan. Drives the Projects-page "
            "by-project license distribution card + segment-click filter; the "
            "FE collapses each project's counts to its worst non-zero bucket. "
            "Populated only on the list endpoint (defaults to null on single-"
            "project responses)."
        ),
    )
    created_by_user_name: str | None = Field(
        default=None,
        description=(
            "Display label for the project's creator — the user's "
            "``full_name`` when set, otherwise the email. ``null`` when the "
            "creator's user row was deleted (the FK column is preserved for "
            "audit, but the name can no longer be resolved). Populated only "
            "on the list endpoint (a single batched ``SELECT FROM users WHERE "
            "id IN (...)`` over the page); single-project responses default "
            "to null. The FE list table renders this in a Created-by column."
        ),
    )
    team_name: str | None = Field(
        default=None,
        description=(
            "The owning team's display name. `null` when the team row is "
            "gone (the FK is preserved for audit but the name can no longer "
            "be resolved). Populated only on the list endpoint (one batched "
            "`SELECT FROM teams WHERE id IN (...)` over the page's distinct "
            "team_ids); single-project responses default to null. The FE "
            "list row renders `{team_name} / {name}` so a cross-team view "
            "(no active-team filter, e.g. the super admin's) does not read "
            "as one flat list of identical-looking rows."
        ),
    )
    # Group-hierarchy Phase 4 PR 4-A: the project's owning group's ancestor
    # chain, root-first, INCLUDING the group itself as the last entry. `null`
    # when the group row could not be resolved (should not happen, the FK is
    # RESTRICT, kept nullable defensively rather than 500ing a list page over
    # one row). Populated only on the list endpoint (one batched pass over the
    # page's distinct owning-group ids, see
    # `services.project_list_enrichment.group_path_map`); single-project
    # responses default to null. Each entry is the narrow
    # `GroupBreadcrumbEntry` (id/name/slug only, see `schemas.group`'s module
    # docstring for why nothing wider is allowed to ride along here).
    group_path: list[GroupBreadcrumbEntry] | None = Field(
        default=None,
        description=(
            "The owning group's ancestor chain, root-first, including the "
            "group itself as the last entry. `null` on single-project "
            "responses and when the chain could not be resolved."
        ),
    )
    # W3 #30 — list-row discoverability aggregates. Populated ONLY on the list
    # endpoint (GET /v1/projects), which fills them via one batched GROUP BY
    # query alongside the status / severity maps. On single-project responses
    # (GET/POST/PATCH /v1/projects/{id}) they default to 0 / 0 / null — those
    # surfaces read the richer overview endpoint instead.
    scan_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Total scan attempts for the project (any status). Populated only "
            "on the list endpoint; defaults to 0 on single-project responses."
        ),
    )
    release_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Count of succeeded scans (the 'release' model: every succeeded "
            "scan IS a release snapshot). Populated only on the list endpoint; "
            "defaults to 0 on single-project responses."
        ),
    )
    last_scan_at: datetime | None = Field(
        default=None,
        description=(
            "Timestamp of the most recent scan *attempt* (any status). `null` "
            "when the project has never been scanned. Populated only on the "
            "list endpoint; defaults to null on single-project responses."
        ),
    )
    created_at: datetime
    updated_at: datetime


class ProjectListResponse(BaseModel):
    """Page of projects + total count for client-side paging UI."""

    items: list[ProjectPublic]
    total: int
    page: int
    size: int


# ---------------------------------------------------------------------------
# Scan — request / response
# ---------------------------------------------------------------------------


class ScanCreate(BaseModel):
    """
    Inbound payload for POST /v1/projects/{project_id}/scans.

    `kind` selects the scan pipeline (source = cdxgen + ORT + DT;
    container = Trivy). All scan inputs (git_ref, image_ref, ORT options)
    travel inside `metadata` so the schema does not have to grow a field
    every time the pipeline learns a new knob.
    """

    model_config = ConfigDict(extra="forbid")

    kind: ScanKind = "source"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Bound the metadata blob in two dimensions (M-2) + validate source_type.

        - Serialized JSON byte size must be <= 16 KiB. We measure with
          ``json.dumps(..., separators=(",", ":"))`` (compact form) so the
          number we cap on matches what gets stored on disk most closely.
        - Nested depth must be <= 4. Walk the tree once to compute the max
          level; cheap for any reasonable input.
        - ``source_type`` (feat/zip-upload) selects how the worker fetches the
          source. Defaults to ``"git"`` for backward compatibility (existing
          callers omit the key entirely). When ``"upload"`` is given, an
          ``archive_id`` string is required so the worker knows which uploaded
          zip to extract.
        """
        # Depth check first — a shallow but huge dict still gets caught by
        # the size check, but a deeply nested attacker payload should fail
        # fast before we attempt to serialize it.
        depth = _measure_metadata_depth(value)
        if depth > _SCAN_METADATA_MAX_DEPTH:
            raise ValueError(
                f"metadata nests {depth} levels deep; the maximum allowed is"
                f" {_SCAN_METADATA_MAX_DEPTH}",
            )

        # source_type / archive_id contract. Absent key == "git" so legacy
        # payloads keep working without change.
        source_type = value.get("source_type", "git")
        if source_type not in _SCAN_SOURCE_TYPES:
            raise ValueError(
                "metadata.source_type must be one of"
                f" {sorted(_SCAN_SOURCE_TYPES)}; got {source_type!r}",
            )
        if source_type == "upload":
            archive_id = value.get("archive_id")
            if not isinstance(archive_id, str) or not archive_id.strip():
                raise ValueError(
                    "metadata.archive_id (str) is required when"
                    " source_type == 'upload'",
                )

        # Feature #18 Part A — optional version label. Absent / blank is
        # allowed (the scan simply carries no version). When present it must be a
        # short, ref-safe label (same charset as default_branch). This rejects
        # spaces, control chars, and shell metacharacters (`;`, `&`, `|`, ...)
        # by construction — they are not in the charset.
        # Scan-log verbosity. Absent == "normal" (legacy payloads keep working).
        verbosity = value.get("verbosity")
        if verbosity is not None and verbosity not in _SCAN_VERBOSITY_VALUES:
            raise ValueError(
                "metadata.verbosity must be one of"
                f" {sorted(_SCAN_VERBOSITY_VALUES)}; got {verbosity!r}",
            )

        release = value.get("release")
        if release is not None:
            if not isinstance(release, str):
                raise ValueError("metadata.release must be a string when present")
            stripped_release = release.strip()
            if stripped_release and (
                len(stripped_release) > _SCAN_RELEASE_MAX_LEN
                or not _SCAN_RELEASE_PATTERN.match(stripped_release)
            ):
                raise ValueError(
                    "metadata.release must be a short version/ref-safe label"
                    " (letters, digits, and '._/-' only; no spaces, control"
                    f" chars, or shell metacharacters; max {_SCAN_RELEASE_MAX_LEN}"
                    " chars)",
                )

        try:
            encoded = json.dumps(value, separators=(",", ":"), default=str)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"metadata is not JSON-serializable: {exc}",
            ) from exc

        size = len(encoded.encode("utf-8"))
        if size > _SCAN_METADATA_MAX_BYTES:
            raise ValueError(
                f"metadata is {size} bytes; the maximum allowed is"
                f" {_SCAN_METADATA_MAX_BYTES} bytes",
            )

        return value

    @model_validator(mode="after")
    def _require_image_ref_for_container_scans(self) -> ScanCreate:
        """A container scan without an image has nothing to scan — say so now.

        The worker resolves ``metadata.image_ref`` and marks the scan failed
        when it is missing, which meant the caller got a 202, waited for a
        worker slot, and only then learned the request had never been viable.
        The CI clients had no way to supply it at all, so every container scan
        they triggered took that path.

        Rejecting at trigger time cannot break a caller that used to succeed:
        the same input has always ended as a failed scan.
        """
        if self.kind != "container":
            return self
        image_ref = self.metadata.get("image_ref")
        if not isinstance(image_ref, str) or not image_ref.strip():
            raise ValueError(
                "metadata.image_ref (str) is required when kind == 'container'",
            )

        # ER3. Reject a registry the operator has not allowed at trigger time,
        # for the same reason the emptiness check above moved here: the worker
        # rejects it too, and without this the caller gets a 202, waits for a
        # slot, and only then learns the request was never viable. The worker
        # check is the one that protects the pull; this one is the one that
        # gives a person something to act on.
        #
        # Imported here rather than at module scope: this schema is imported by
        # the CI action's contract tests and other tooling that must not pull
        # in the service layer.
        from services.registry_allowlist import (
            allowed_registries,
            is_registry_allowed,
            shown_registry,
        )

        allowed = allowed_registries()
        if not is_registry_allowed(image_ref, allowed):
            shown = shown_registry(image_ref)
            if shown is None:
                # user:token@host: the "host" carries the credential, and this
                # message is returned to the caller; state the rule instead.
                raise ValueError(
                    "the registry part of metadata.image_ref carries credentials "
                    "(user@host); remove them, and ask an operator to add the "
                    "registry to CONTAINER_SCAN_ALLOWED_REGISTRIES if it is not allowed",
                )
            raise ValueError(
                f"registry {shown!r} is not allowed for "
                "container scans on this deployment; ask an operator to add it "
                "to CONTAINER_SCAN_ALLOWED_REGISTRIES",
            )
        return self


class ScanPublic(BaseModel):
    """Outbound shape for every scan-bearing response."""

    # `from_attributes=True` lets us construct directly from a `Scan` ORM row;
    # the `metadata` alias below remaps the ORM attribute (`scan_metadata`,
    # renamed because `metadata` clashes with `DeclarativeBase.metadata`) onto
    # the API field `metadata`.
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    project_id: uuid.UUID
    kind: ScanKind
    status: ScanStatus
    progress_percent: int
    current_step: str | None
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    requested_by_user_id: uuid.UUID | None
    celery_task_id: str | None
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        # Pull from the ORM attribute name (Scan.scan_metadata) which is
        # renamed off the DB column `metadata`.
        validation_alias="scan_metadata",
        serialization_alias="metadata",
    )
    # Feature #18 Part A — convenience surfacing of the version label that
    # rides inside `metadata` (the canonical store). It is derived from
    # `metadata.get("release")` in the `_derive_release` validator below so a
    # client never has to dig into the metadata blob to map a release → findings.
    # `null` when the scan carried no release. The value is still present in
    # `metadata` too; this is a read-only mirror, not a second source of truth.
    release: str | None = None
    # P1 #5 — denormalized project name/slug surfaced on every scan row so the
    # cross-project Scans queue and project-deeplinking UIs don't have to issue
    # a second round-trip per row. Both are nullable: the listing endpoints
    # eager-load `Scan.project` (selectinload) but a defensive `None` is the
    # safe fallback for any code path that constructs a ScanPublic directly
    # from a Scan without the relationship loaded.
    project_name: str | None = None
    project_slug: str | None = None
    # scan-retention: the normalized ref this scan targeted (``main``, ``pr-12``,
    # ``v1.2.3``, ...) and the retire timestamp. ``superseded_at`` is non-null
    # when a newer same-ref succeeded scan replaced this one as the live
    # snapshot; the Releases tab / list enrichment hide superseded scans, but
    # the field is surfaced so detail views can label a historical scan.
    ref: str | None = None
    superseded_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_scan(cls, scan: Any) -> ScanPublic:
        """Build a ScanPublic from a Scan ORM row, populating project_name /
        project_slug from the loaded ``Scan.project`` relationship.

        Callers MUST have eager-loaded the relationship (selectinload) — this
        helper does not lazy-load (a lazy load would trip the async greenlet
        guard). When the relationship is not loaded the two fields default to
        None so the response stays well-formed.
        """
        pub = cls.model_validate(scan)
        # `scan.project` may not be loaded; access via __dict__ so we never
        # trigger a lazy-load that would crash under asyncpg.
        project = scan.__dict__.get("project")
        if project is not None:
            pub.project_name = project.name
            pub.project_slug = project.slug
        return pub

    @model_validator(mode="after")
    def _derive_release(self) -> ScanPublic:
        """Populate `release` from the metadata blob (the canonical store).

        Runs after field population so `self.metadata` is already remapped off the
        ORM `scan_metadata` attribute. A non-string / blank stored value collapses
        to `None` (defensive — the inbound validator already enforces the shape,
        but a row written before this feature, or by a future code path, must not
        surface a non-string here).
        """
        raw = self.metadata.get("release") if isinstance(self.metadata, dict) else None
        if isinstance(raw, str) and raw.strip():
            self.release = raw.strip()
        else:
            self.release = None
        return self


class SourceArchiveUploadResponse(BaseModel):
    """Outbound shape for POST /v1/projects/{project_id}/source-archive.

    The opaque ``archive_id`` is later echoed into ``ScanCreate.metadata`` as
    ``{"source_type": "upload", "archive_id": "<id>"}`` to scan the uploaded
    source instead of cloning a git URL.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"archive_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479"},
        },
    )

    archive_id: str


class ScanListResponse(BaseModel):
    """Page of scans for a project."""

    items: list[ScanPublic]
    total: int
    page: int
    size: int


# ---------------------------------------------------------------------------
# Scan provenance (gap #31) — what a scan read, and what it was handed
# ---------------------------------------------------------------------------
#
# Served by its own endpoint rather than riding on ``ScanPublic``: an inventory
# can list hundreds of manifests, and ``ScanPublic`` is the shape every scan
# LIST response repeats per row. A reader wants this for one scan at a time.


class InputManifestEntry(BaseModel):
    """One dependency manifest or lockfile the scanned tree carried."""

    path: str
    size: int
    #: None when the file was too large to hash or could not be read. Its
    #: presence in the list is the answer; the hash is a convenience.
    sha256: str | None = None


class InputManifests(BaseModel):
    """What a source scan could read. NULL on scans that have no tree."""

    files: list[InputManifestEntry]
    count: int
    #: True when the walk hit its entry ceiling. A list that stopped without
    #: saying so would read as a complete answer.
    truncated: bool


class InputDocumentTool(BaseModel):
    """A generator the uploaded document names as having produced it."""

    name: str
    version: str | None = None


class InputDocument(BaseModel):
    """What an uploaded document says about itself.

    Every field is the document's own claim. A generator can write a timestamp
    that is wrong and name a supplier that is nobody; the claim is still what a
    reader compares the scan's results against.
    """

    format: str
    spec_version: str | None = None
    serial_number: str | None = None
    subject: str | None = None
    subject_version: str | None = None
    #: The timestamp the document carries, not when we ingested it.
    created: str | None = None
    tools: list[InputDocumentTool] = Field(default_factory=list)
    authors: list[str] = Field(default_factory=list)
    supplier: str | None = None
    component_count: int
    byte_size: int | None = None
    original_filename: str | None = None


class ScanProvenance(BaseModel):
    """Where a scan's results came from.

    Both halves are nullable and the two nulls mean the same thing — not
    recorded — for different reasons. A source scan has no document; an ingest
    has no tree; every scan from before the feature has neither. An empty
    inventory would instead mean the scan looked and found nothing, which is a
    different answer and is represented as ``count: 0``.
    """

    model_config = ConfigDict(from_attributes=True)

    scan_id: uuid.UUID
    kind: ScanKind
    manifests: InputManifests | None = None
    document: InputDocument | None = None


__all__ = [
    "ProjectCreate",
    "ProjectListResponse",
    "ProjectPublic",
    "ProjectUpdate",
    "ProjectVisibility",
    "ScanCreate",
    "ScanKind",
    "ScanListResponse",
    "ScanProvenance",
    "ScanPublic",
    "ScanStatus",
    "SeveritySummary",
]
