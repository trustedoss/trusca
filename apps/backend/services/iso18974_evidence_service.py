# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the portal can show for each ISO/IEC 18974 item (plan, "ISO/IEC 18974 증적 연결").

The items, their summaries and the rule each one is judged by live in the
catalog ``iso18974_evidence.json``. This module holds the code of each rule and
reads the records the rules need, for one project or for every project a
caller can see, in a fixed number of queries.

A project's state per item is one of four:

* ``recorded``: the portal keeps the records the item asks for.
* ``partial``: it keeps some of them.
* ``none``: it keeps none.
* ``out_of_scope``: the item is met by organization documents (policy, roles,
  awareness, the public reporting channel), which the portal does not hold.

Rules, per project:

* ``regular_vulnerability_scans`` (4.1.5.1): the procedure itself is a
  document, so the best the portal can show is ``partial``: the SCA or the
  container check is ``covered`` (it ran within its window).
* ``sbom_continuity`` (4.3.1.1): a scan schedule fires, and succeeded scans
  carry at least ``min_release_snapshots`` distinct release labels. Both is
  ``recorded``, one of the two ``partial``.
* ``release_sbom`` (4.3.1.2): a succeeded scan with a release label keeps a
  SBOM per release (``recorded``); a current succeeded scan without one still
  gives a SBOM to download (``partial``).
* ``vulnerability_detection_history`` (4.3.2.1): the SCA or container check has
  succeeded on record (``covered`` or ``stale``), and a succeeded scan was
  matched again against newer vulnerability data. Both is ``recorded``.
* ``vulnerability_action_records`` (4.3.2.2): a finding was given a status
  (``recorded``); a current succeeded scan whose findings can be exported as
  VEX is ``partial``. Records of actions on other checks come in stage 2.
* ``not_yet_measured`` (4.1.4.2): metrics arrive with stage 5, ``none`` until then.
* ``organization_document``: always ``out_of_scope``.

SAST, IaC and DAST runs count toward no item: the Trusted OSS mapping treats
them as hardening beyond the standard. Secret detection is in neither of the
mapping's lists, so it is shown separately, as having no linked item in the
mapping (decision D1-18).

Across projects, an item is ``recorded`` when every project's state is
``recorded``, ``none`` when no project has even a part, and ``partial``
otherwise.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import String, and_, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import CurrentUser
from models import Project, Scan, VulnerabilityFinding
from schemas.iso18974_evidence import (
    EvidenceLink,
    EvidenceNotice,
    EvidenceStateTotals,
    OrganizationDocument,
    OrganizationEvidence,
    OrganizationEvidenceItem,
    OrganizationOtherCheck,
    OtherCheck,
    ProjectEvidence,
    ProjectEvidenceItem,
    ProjectEvidenceRecords,
)
from services.coverage_service import GateCoverage, ProjectCoverage, coverage_for_projects
from services.dashboard_service import _accessible_project_ids
from services.dashboard_service import _among as among

log = structlog.get_logger("iso18974_evidence.service")

CATALOG_PATH = Path(__file__).with_name("iso18974_evidence.json")

#: States that say a check has run, as maturity counts them.
_APPLIED = ("covered", "stale")


@lru_cache(maxsize=1)
def evidence_catalog() -> dict[str, Any]:
    catalog: dict[str, Any] = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return catalog


@dataclass(frozen=True)
class EvidenceFacts:
    """The records of one project that the rules read."""

    gates: dict[str, GateCoverage]
    schedule_active: bool
    release_snapshot_count: int
    latest_scan_at: datetime | None
    last_rematched_at: datetime | None
    last_analyzed_at: datetime | None

    def state_of(self, check_type: str) -> str:
        return self.gates[check_type].state


def _graded(both: bool, either: bool) -> str:
    if both:
        return "recorded"
    return "partial" if either else "none"


def _regular_vulnerability_scans(facts: EvidenceFacts, _params: dict[str, Any]) -> str:
    regular = any(facts.state_of(c) == "covered" for c in ("sca", "container"))
    return "partial" if regular else "none"


def _sbom_continuity(facts: EvidenceFacts, params: dict[str, Any]) -> str:
    releases = facts.release_snapshot_count >= int(params["min_release_snapshots"])
    any_release = facts.release_snapshot_count > 0
    return _graded(facts.schedule_active and releases, facts.schedule_active or any_release)


def _release_sbom(facts: EvidenceFacts, _params: dict[str, Any]) -> str:
    if facts.release_snapshot_count > 0:
        return "recorded"
    return "partial" if facts.latest_scan_at is not None else "none"


def _vulnerability_detection_history(facts: EvidenceFacts, _params: dict[str, Any]) -> str:
    history = any(facts.state_of(c) in _APPLIED for c in ("sca", "container"))
    rematched = facts.last_rematched_at is not None
    return _graded(history and rematched, history or rematched)


def _vulnerability_action_records(facts: EvidenceFacts, _params: dict[str, Any]) -> str:
    if facts.last_analyzed_at is not None:
        return "recorded"
    return "partial" if facts.latest_scan_at is not None else "none"


def _not_yet_measured(_facts: EvidenceFacts, _params: dict[str, Any]) -> str:
    return "none"


def _organization_document(_facts: EvidenceFacts, _params: dict[str, Any]) -> str:
    return "out_of_scope"


Rule = Callable[[EvidenceFacts, dict[str, Any]], str]

#: Code of each catalog rule. A unit test holds these keys to the catalog.
RULES: dict[str, Rule] = {
    "organization_document": _organization_document,
    "not_yet_measured": _not_yet_measured,
    "regular_vulnerability_scans": _regular_vulnerability_scans,
    "sbom_continuity": _sbom_continuity,
    "release_sbom": _release_sbom,
    "vulnerability_detection_history": _vulnerability_detection_history,
    "vulnerability_action_records": _vulnerability_action_records,
}

#: Records each rule reads, as links a screen can follow.
RULE_LINKS: dict[str, tuple[tuple[str, str | None], ...]] = {
    "organization_document": (),
    "not_yet_measured": (),
    "regular_vulnerability_scans": (
        ("security_check_runs", "sca"),
        ("security_check_runs", "container"),
    ),
    "sbom_continuity": (("scan_schedule", None), ("release_snapshots", None)),
    "release_sbom": (("release_snapshots", None), ("sbom_export", None)),
    "vulnerability_detection_history": (
        ("security_check_runs", "sca"),
        ("security_check_runs", "container"),
        ("vulnerabilities", None),
    ),
    "vulnerability_action_records": (("vulnerabilities", None), ("vex_export", None)),
}


def link_href(kind: str, project_id: uuid.UUID, check_type: str | None = None) -> str:
    project = f"/v1/projects/{project_id}"
    if kind == "security_check_runs":
        return f"{project}/security-checks/runs?check_type={check_type}"
    return {
        "scan_schedule": f"/v1/scan-schedules/effective/{project_id}",
        "release_snapshots": f"{project}/releases",
        "sbom_export": f"{project}/sbom",
        "vulnerabilities": f"{project}/vulnerabilities",
        "vex_export": f"{project}/vex",
    }[kind]


def judge_item(item: dict[str, Any], facts: EvidenceFacts) -> str:
    catalog = evidence_catalog()
    params = catalog.get("rule_parameters", {}).get(item["rule"], {})
    return RULES[item["rule"]](facts, params)


def _notice() -> EvidenceNotice:
    notice = evidence_catalog()["notice"]
    return EvidenceNotice(code=notice["code"], en=notice["en"], ko=notice["ko"])


def _documents(item: dict[str, Any]) -> list[OrganizationDocument]:
    return [OrganizationDocument(**entry) for entry in item.get("organization_documents", [])]


def _other_check_categories() -> list[tuple[str, str]]:
    catalog = evidence_catalog()
    return [(c, "no_linked_item") for c in catalog["unmapped_checks"]] + [
        (c, "beyond_standard") for c in catalog["beyond_standard_checks"]
    ]


# ---------------------------------------------------------------------------
# Reading the records
# ---------------------------------------------------------------------------


async def load_facts(
    session: AsyncSession,
    coverage: dict[uuid.UUID, ProjectCoverage],
) -> dict[uuid.UUID, EvidenceFacts]:
    """Two queries for any number of projects, on top of their coverage."""
    project_ids = list(coverage)
    scans: dict[uuid.UUID, tuple[int, datetime | None, datetime | None]] = {}
    analyzed: dict[uuid.UUID, datetime] = {}
    if project_ids:
        # Current scans only: succeeded and not superseded. This keeps both
        # reads on the scans a project still has. Nothing the rules need is
        # lost: a superseded scan is reclaimed after a grace period, a
        # labelled scan is superseded only by a newer scan of the same label,
        # and triage verdicts (with their analyzed_at) are carried onto the
        # newer scan's findings.
        current = and_(
            among(Scan.project_id, project_ids),
            cast(Scan.status, String) == "succeeded",
            Scan.superseded_at.is_(None),
        )
        release = Scan.scan_metadata["release"]
        label = func.btrim(release.astext)
        labelled = and_(func.jsonb_typeof(release) == "string", label != "")
        rows = await session.execute(
            select(
                Scan.project_id,
                func.count(func.distinct(label)).filter(labelled),
                func.max(Scan.created_at),
                func.max(Scan.last_rematched_at),
            )
            .where(current)
            .group_by(Scan.project_id)
        )
        for project_id, releases, latest, rematched in rows.all():
            scans[project_id] = (int(releases or 0), latest, rematched)
        # Through ix_vuln_findings_scan_id, for the current scans only.
        current_scans = select(Scan.id, Scan.project_id).where(current).subquery()
        findings = await session.execute(
            select(current_scans.c.project_id, func.max(VulnerabilityFinding.analyzed_at))
            .join(VulnerabilityFinding, VulnerabilityFinding.scan_id == current_scans.c.id)
            .where(VulnerabilityFinding.analyzed_at.is_not(None))
            .group_by(current_scans.c.project_id)
        )
        analyzed = {project_id: moment for project_id, moment in findings.all()}
    facts: dict[uuid.UUID, EvidenceFacts] = {}
    for project_id, project_coverage in coverage.items():
        releases, latest, rematched = scans.get(project_id, (0, None, None))
        facts[project_id] = EvidenceFacts(
            gates=project_coverage.gates,
            schedule_active=project_coverage.schedule.fires,
            release_snapshot_count=releases,
            latest_scan_at=latest,
            last_rematched_at=rematched,
            last_analyzed_at=analyzed.get(project_id),
        )
    return facts


# ---------------------------------------------------------------------------
# One project
# ---------------------------------------------------------------------------


def build_project_evidence(
    project_id: uuid.UUID, facts: EvidenceFacts, *, now: datetime
) -> ProjectEvidence:
    catalog = evidence_catalog()
    items = []
    for item in catalog["items"]:
        items.append(
            ProjectEvidenceItem(
                id=item["id"],
                summary=item["summary"],
                rule=item["rule"],
                state=judge_item(item, facts),  # type: ignore[arg-type]
                links=[
                    EvidenceLink(
                        kind=kind,  # type: ignore[arg-type]
                        href=link_href(kind, project_id, check_type),
                        check_type=check_type,
                    )
                    for kind, check_type in RULE_LINKS[item["rule"]]
                ],
                organization_documents=_documents(item),
            )
        )
    return ProjectEvidence(
        project_id=project_id,
        standard=catalog["standard"],
        catalog_version=catalog["version"],
        generated_at=now,
        notice=_notice(),
        records=ProjectEvidenceRecords(
            sca_state=facts.state_of("sca"),
            container_state=facts.state_of("container"),
            schedule_active=facts.schedule_active,
            release_snapshot_count=facts.release_snapshot_count,
            latest_scan_at=facts.latest_scan_at,
            last_rematched_at=facts.last_rematched_at,
            last_analyzed_at=facts.last_analyzed_at,
        ),
        items=items,
        other_checks=[
            OtherCheck(check_type=c, category=category, state=facts.state_of(c))  # type: ignore[arg-type]
            for c, category in _other_check_categories()
        ],
    )


async def project_evidence(
    session: AsyncSession, project: Project, *, now: datetime | None = None
) -> ProjectEvidence:
    """Callers have authorized the project already."""
    moment = now or datetime.now(tz=UTC)
    coverage = await coverage_for_projects(session, [project.id], now=moment)
    facts = await load_facts(session, coverage)
    return build_project_evidence(project.id, facts[project.id], now=moment)


# ---------------------------------------------------------------------------
# Every project the caller can see
# ---------------------------------------------------------------------------


def build_organization_evidence(
    facts: Iterable[EvidenceFacts], *, now: datetime
) -> OrganizationEvidence:
    catalog = evidence_catalog()
    projects = list(facts)
    totals = dict.fromkeys(catalog["evidence_states"], 0)
    items: list[OrganizationEvidenceItem] = []
    for item in catalog["items"]:
        states = [judge_item(item, f) for f in projects]
        if item["rule"] == "organization_document":
            state = "out_of_scope"
            recorded = partial = target = None
        else:
            recorded = states.count("recorded")
            partial = states.count("partial")
            target = len(projects)
            if target and recorded == target:
                state = "recorded"
            elif recorded + partial == 0:
                state = "none"
            else:
                state = "partial"
        totals[state] += 1
        items.append(
            OrganizationEvidenceItem(
                id=item["id"],
                summary=item["summary"],
                rule=item["rule"],
                state=state,  # type: ignore[arg-type]
                recorded_project_count=recorded,
                partial_project_count=partial,
                target_project_count=target,
                organization_documents=_documents(item),
            )
        )
    return OrganizationEvidence(
        standard=catalog["standard"],
        catalog_version=catalog["version"],
        generated_at=now,
        notice=_notice(),
        project_count=len(projects),
        state_totals=EvidenceStateTotals(**totals),
        items=items,
        other_checks=[
            OrganizationOtherCheck(
                check_type=c,
                category=category,  # type: ignore[arg-type]
                applied_project_count=sum(1 for f in projects if f.state_of(c) in _APPLIED),
                project_count=len(projects),
            )
            for c, category in _other_check_categories()
        ],
    )


async def visible_project_ids(session: AsyncSession, actor: CurrentUser) -> list[uuid.UUID]:
    """The caller's projects that exist and are not archived, read again after
    the scope so a project archived or removed in between is left out. The
    dashboard counts the same set."""
    project_ids = await _accessible_project_ids(session, actor=actor)
    if not project_ids:
        return []
    rows = await session.execute(
        select(Project.id).where(among(Project.id, project_ids), Project.archived_at.is_(None))
    )
    return list(rows.scalars())


async def organization_evidence(
    session: AsyncSession, actor: CurrentUser, *, now: datetime | None = None
) -> OrganizationEvidence:
    """Scoped like the other dashboard routes: the caller's identity is the scope."""
    moment = now or datetime.now(tz=UTC)
    project_ids = await visible_project_ids(session, actor)
    coverage = await coverage_for_projects(session, project_ids, now=moment)
    facts = await load_facts(session, coverage)
    log.info(
        "iso18974_evidence.organization.built",
        actor_id=str(actor.id),
        project_count=len(facts),
    )
    return build_organization_evidence(facts.values(), now=moment)


__all__ = [
    "CATALOG_PATH",
    "RULES",
    "RULE_LINKS",
    "EvidenceFacts",
    "build_organization_evidence",
    "build_project_evidence",
    "evidence_catalog",
    "judge_item",
    "link_href",
    "load_facts",
    "organization_evidence",
    "project_evidence",
    "visible_project_ids",
]
