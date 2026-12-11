# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Policy gate response schemas — Phase 5 PR #17.

The policy gate is the build-blocking decision the CI pipeline asks the
portal to make: based on the project's most recent successful scan, should
this build pass or fail?

Two HTTP shapes live here:

- :class:`GateResultResponse` — body of
  ``GET /v1/projects/{project_id}/gate-result``. Mirrors
  :class:`services.policy_gate.GateResult` but carries datetimes in ISO-8601
  rather than Python ``datetime`` objects so OpenAPI documents the wire
  format precisely.

- :class:`PostPRCommentRequest` / :class:`PostPRCommentResponse` — request +
  response for ``POST /v1/scans/{scan_id}/post-pr-comment``. The endpoint
  posts (or updates) a Markdown comment on a GitHub PR; the request carries
  the SCM context the CI runner already knows.

Closed-enum mirrors are kept in lock-step with
:data:`services.policy_gate.GateOutcome`.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

GateOutcome = Literal["pass", "fail"]


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/gate-result
# ---------------------------------------------------------------------------


class GateResultResponse(BaseModel):
    """Build-gate verdict for the project's latest successful scan."""

    model_config = ConfigDict(from_attributes=True)

    gate: GateOutcome = Field(
        description="Overall outcome. ``pass`` when no critical CVEs and no "
        "forbidden licenses are present, otherwise ``fail``.",
    )
    reason: str | None = Field(
        default=None,
        description="Human-readable explanation when ``gate == 'fail'``. ``null`` "
        "for passing builds.",
    )
    critical_cve_count: int = Field(
        ge=0,
        description="Number of open critical-severity findings on the evaluated "
        "scan. Open = status not in (not_affected, fixed, false_positive).",
    )
    forbidden_license_count: int = Field(
        ge=0,
        description="Distinct component_versions on the evaluated scan that carry "
        "at least one forbidden-classification license.",
    )
    epss_gate_count: int = Field(
        default=0,
        ge=0,
        description="Number of open findings on the evaluated scan whose CVE has an "
        "EPSS score at or above ``epss_threshold``. Always 0 when the EPSS gate is "
        "disabled (``epss_threshold == null``).",
    )
    epss_threshold: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="The active EPSS gate threshold in [0, 1], read from the "
        "``GATE_EPSS_THRESHOLD`` environment variable at evaluation time. ``null`` "
        "when the EPSS gate is disabled (unset/unparseable env), in which case the "
        "gate behaves exactly as the critical-CVE + forbidden-license gate.",
    )
    malicious_component_count: int = Field(
        default=0,
        ge=0,
        description="Distinct components on the evaluated scan that the vendored "
        "OSV MAL- snapshot lists as known-malicious. These block regardless of "
        "severity: a malicious package was published to attack whoever installs "
        "it, so the response is removal plus rotating the credentials the build "
        "could reach, not an upgrade. Not a vulnerability count — these never "
        "appear in ``critical_cve_count`` or any severity total.",
    )
    malicious_scan_assessed: bool = Field(
        default=False,
        description=(
            "Whether this scan's components actually carry malicious verdicts. "
            "``false`` means the scan predates the feature, ran with flagging "
            "off, or hit a snapshot problem — so ``malicious_component_count`` "
            "of 0 says nothing was checked rather than nothing was found. "
            "``true`` on a scan with no components at all (there was nothing "
            "to check)."
        ),
    )
    component_outcome: str | None = Field(
        default=None,
        description=(
            "What the evaluated scan's SBOM contained. `components_found` is "
            "the ordinary case. `empty_no_manifests` and `empty_with_manifests` "
            "both mean the scan produced no components, so a `pass` here is the "
            "absence of anything to judge rather than a clean result, and a CI "
            "consumer must say so instead of printing an all-clear. `null` on a "
            "scan predating this capture: unknown, not either answer."
        ),
    )
    epss_outcome: str = Field(
        default="not_configured",
        description=(
            "What the EPSS axis was able to judge on the evaluated scan. "
            "`not_configured`: no threshold is set, so the axis is off by "
            "choice and `epss_gate_count` of 0 means what it says. "
            "`evaluated`: a threshold is set and every open finding carries a "
            "score, so the count is a complete answer. `partial`: some open "
            "findings carry no score, so a count of 0 does not mean nothing "
            "would have tripped the threshold. `no_data`: not one open "
            "finding carries a score, so the axis decided nothing at all and "
            "a `pass` here is the absence of a verdict rather than a clean "
            "one. A consumer must not print an all-clear for the EPSS axis on "
            "`no_data`, and should qualify it on `partial`."
        ),
    )
    epss_on_missing_data: str = Field(
        default="allow",
        description=(
            "What `GATE_EPSS_ON_MISSING_DATA` told the gate to do when the "
            "EPSS axis decided nothing. `allow` (the default) lets the build "
            "through, which is the historical behaviour; `block` fails it, so "
            "a configured threshold cannot be ignored in silence. `block` "
            "applies to `no_data` only and deliberately not to `partial`: "
            "gaps in EPSS coverage are normal, and an option that fires on a "
            "normal state is one nobody can leave switched on."
        ),
    )
    kev_gate_count: int = Field(
        default=0,
        description=(
            "Open findings whose CVE is listed in the CISA Known Exploited "
            "Vulnerabilities catalog. Always 0 when the KEV axis is off "
            "(`GATE_KEV_ENABLED` unset, the default). Read `kev_outcome` "
            "before treating a 0 as an all-clear."
        ),
    )
    kev_gate_enabled: bool = Field(
        default=False,
        description=(
            "Whether the KEV axis was switched on for this evaluation. When "
            "false, `kev_gate_count` is 0 because nothing was asked, not "
            "because nothing is exploited."
        ),
    )
    kev_outcome: str = Field(
        default="not_configured",
        description=(
            "What the KEV axis was able to judge. `not_configured`: the axis "
            "is off by choice. `evaluated`: every open finding has been "
            "through a KEV catalog sync. `partial`: some findings were "
            "discovered after the last successful sync, so their `kev` flag "
            "is the column default rather than an answer. `no_data`: the KEV "
            "catalog has never synced on this deployment, so every flag is a "
            "default and the axis decided nothing at all."
        ),
    )
    kev_on_missing_data: str = Field(
        default="allow",
        description=(
            "What `GATE_KEV_ON_MISSING_DATA` told the gate to do when the KEV "
            "axis decided nothing. `allow` (default) lets the build through; "
            "`block` fails it. As with EPSS, `block` applies to `no_data` "
            "only, never to `partial`."
        ),
    )
    eol_gate_count: int = Field(
        default=0,
        description=(
            "Components on the evaluated scan whose release line is past end "
            "of life. Always 0 when the EOL axis is off (`GATE_EOL_ENABLED` "
            "unset, the default)."
        ),
    )
    eol_gate_enabled: bool = Field(
        default=False,
        description="Whether the end-of-life axis was switched on for this evaluation.",
    )
    eol_outcome: str = Field(
        default="not_configured",
        description=(
            "What the end-of-life axis was able to judge. `not_configured`: "
            "off by choice. `evaluated`: every component on the scan has a "
            "lifecycle answer. `partial`: some components were never matched "
            "against the lifecycle catalog, which is the ordinary state, "
            "because the catalog covers a curated set of runtimes and "
            "frameworks rather than every dependency. `no_data`: not one "
            "component has an answer, so the axis decided nothing."
        ),
    )
    eol_on_missing_data: str = Field(
        default="allow",
        description=(
            "What `GATE_EOL_ON_MISSING_DATA` told the gate to do when the "
            "end-of-life axis decided nothing. Same semantics as the KEV and "
            "EPSS equivalents."
        ),
    )
    incomplete_scan_gate_enabled: bool = Field(
        default=False,
        description=(
            "Whether the incomplete-scan axis was switched on for this evaluation "
            "(`GATE_INCOMPLETE_SCAN_ENABLED`, off by default)."
        ),
    )
    incomplete_scan_outcome: str = Field(
        default="not_configured",
        description=(
            "What the scan said about its own completeness, by the same rules the "
            "SBOM export uses for its component list. `not_configured`: the axis is "
            "off. `complete`: no recorded failure could have dropped a component. "
            "`incomplete`: build preparation or the CocoaPods fill-in degraded, the "
            "scan found nothing although manifests were present. `unknown`: the scan "
            "cannot vouch for itself (a scan from before the stage record, an "
            "uploaded SBOM, a source with no manifests)."
        ),
    )
    incomplete_scan_basis: str | None = Field(
        default=None,
        description=(
            "Why the outcome is what it is, for example `stage_degraded:prep` or "
            "`empty_with_manifests`. `null` when the axis is off."
        ),
    )
    incomplete_scan_on_unknown: str = Field(
        default="allow",
        description=(
            "What `GATE_INCOMPLETE_SCAN_ON_UNKNOWN` told the gate to do with an "
            "`unknown` outcome: `allow` (default) or `block`. An `incomplete` "
            "outcome fails the build whenever the axis is on."
        ),
    )
    malicious_gate_enforced: bool = Field(
        default=True,
        description="Whether the known-malicious axis was active for this "
        "evaluation (``GATE_MALICIOUS_ENABLED``, on by default). When ``false`` "
        "the count is 0 because nothing was checked, NOT because nothing was "
        "found — consumers must not render that as a clean result.",
    )
    reachable_critical_cve_count: int = Field(
        default=0,
        ge=0,
        description="Subset of the open critical findings on the evaluated scan "
        "that an analyser has additionally proven REACHABLE (reachable IS TRUE) — "
        "a v2.3 priority signal. Always populated; ``0`` when no finding is proven "
        "reachable or no reachability analysis has run. By default this does NOT "
        "change the verdict (it is informational), unless the reachable-only "
        "critical mode is enabled (see ``reachable_gate_enforced``).",
    )
    reachable_gate_enforced: bool = Field(
        default=False,
        description="Whether the opt-in reachable-only critical mode "
        "(``GATE_REACHABLE_CRITICAL_ONLY`` env) was active for this evaluation. "
        "When ``false`` (default) every open critical counts — the legacy "
        "behaviour. When ``true`` the relaxation is requested, but it is "
        "applied SAFELY: it takes effect only on scans actually "
        "reachability-analysed (reachability is Go-only today), and even then it "
        "excludes ONLY criticals PROVEN unreachable — criticals not yet analysed "
        "(reachable IS NULL) keep blocking. On a scan with no reachability "
        "analysis the gate falls back to counting every open critical, so the "
        "flag never silently disables the gate for un-analysed ecosystems.",
    )
    project_id: uuid.UUID
    scan_id: uuid.UUID | None = Field(
        default=None,
        description="ID of the scan the verdict was computed against. ``null`` "
        "when the project has never had a successful scan, in which case "
        "``gate == 'pass'`` is returned by convention (no signal = no block).",
    )
    evaluated_at: datetime = Field(
        description="Server timestamp at which the verdict was computed (UTC, " "ISO-8601).",
    )


# ---------------------------------------------------------------------------
# POST /v1/scans/{scan_id}/post-pr-comment
# ---------------------------------------------------------------------------


# GitHub repository slugs are "owner/repo" with each segment composed of
# letters, digits, hyphen, underscore, dot. We pin a defensive pattern so
# attackers cannot inject path traversal or encoded URLs into the call we
# make to api.github.com.
_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"

#: GitHub is always ``owner/repo``: exactly two segments, and a third would be
#: a path this service has no business constructing.
_GITHUB_SLUG_PATTERN = re.compile(rf"^{_SEGMENT}/{_SEGMENT}$")

#: GitLab projects live under groups that nest, so ``group/subgroup/project``
#: is ordinary and the depth is not fixed. Capped at eight segments: deeper
#: than any real hierarchy, and a bound is what keeps this from being "any
#: number of slashes".
_GITLAB_PATH_PATTERN = re.compile(rf"^{_SEGMENT}(?:/{_SEGMENT}){{1,7}}$")

#: Kept as one name per provider rather than one loose pattern. Widening the
#: GitHub rule to allow more slashes would let ``a/b/c`` through on the GitHub
#: path, where it is not a repository and the request should be refused.
_SLUG_PATTERNS = {
    "github": _GITHUB_SLUG_PATTERN,
    "gitlab": _GITLAB_PATH_PATTERN,
}


class PostPRCommentRequest(BaseModel):
    """CI-side input for ``POST /v1/scans/{scan_id}/post-pr-comment``."""

    provider: Literal["github", "gitlab"] = Field(
        default="github",
        description=(
            "Which forge to comment on. Defaults to `github`, which is what "
            "every caller was before GitLab existed here, so an existing "
            "integration keeps working unchanged. The response says when the "
            "default was used: a GitLab pipeline that omits this field would "
            "otherwise get a GitHub error about a project it never named."
        ),
    )
    repo_full_name: str = Field(
        min_length=3,
        max_length=140,
        description=(
            "The project's full path. The name says `repo` because the whole "
            "surface speaks GitHub, down to `post-pr-comment` in the path; the "
            "format is the provider's. GitHub takes `owner/repo` and nothing "
            "longer. GitLab takes the full path including any groups it nests "
            "under, such as `group/subgroup/project`. Validated per provider "
            "so the service never builds an API path out of a segment count it "
            "did not expect."
        ),
    )
    pr_number: int = Field(
        ge=1,
        le=10_000_000,
        description=(
            "The pull request number on GitHub, or the merge request IID on "
            "GitLab. The IID is the per-project number in the MR's URL, not "
            "the instance-wide `id`."
        ),
    )
    dry_run: bool = Field(
        default=False,
        description="When ``true`` the endpoint builds the Markdown comment but "
        "does not call GitHub. Useful for local CI rehearsals and used by the "
        "default integration tests so they do not require network access.",
    )

    @model_validator(mode="after")
    def _validate_path_for_provider(self) -> PostPRCommentRequest:
        """Check the path against the provider's own shape, not a union of both.

        A single pattern permissive enough for GitLab would accept ``a/b/c`` on
        the GitHub path, which is not a repository, and the service would build
        a request to a URL that means something else.
        """
        pattern = _SLUG_PATTERNS[self.provider]
        if not pattern.match(self.repo_full_name):
            expected = (
                "'owner/repo'"
                if self.provider == "github"
                else "'group/project', with any number of nested groups up to eight segments"
            )
            raise ValueError(
                f"repo_full_name must look like {expected} for provider "
                f"'{self.provider}', with [A-Za-z0-9._-] segments"
            )
        return self


class PostPRCommentResponse(BaseModel):
    """Outcome of a PR-comment post."""

    model_config = ConfigDict(from_attributes=True)

    status: Literal["posted", "updated", "dry_run"]
    comment_id: int | None = Field(
        default=None,
        description="GitHub issue-comment id. ``null`` for ``dry_run`` and on "
        "transport errors that we choose not to surface to the caller.",
    )
    comment_url: str | None = Field(
        default=None,
        description=(
            "Link to the comment: GitHub's `html_url`, or GitLab's `web_url`."
        ),
    )
    provider: Literal["github", "gitlab"] = Field(
        default="github",
        description="Which forge the comment went to.",
    )
    provider_assumed: bool = Field(
        default=False,
        description=(
            "True when the request did not name a provider and `github` was "
            "used. Reported rather than left silent: a GitLab pipeline that "
            "omits the field otherwise receives a GitHub error naming a "
            "project it never mentioned, and nothing says why. The assumption "
            "is fine; an unstated one is not."
        ),
    )
    body_preview: str = Field(
        description="The first 280 characters of the rendered comment body. The "
        "full body is never returned because it can grow large; the preview "
        "is enough for the CI runner to log a sanity check.",
    )
    gate: GateOutcome = Field(
        description="Echo of the gate verdict the comment reports. Lets the CI "
        "runner branch on the build-blocking decision in a single round-trip.",
    )


__all__ = [
    "GateOutcome",
    "GateResultResponse",
    "PostPRCommentRequest",
    "PostPRCommentResponse",
]
