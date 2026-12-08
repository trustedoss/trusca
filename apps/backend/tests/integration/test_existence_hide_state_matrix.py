"""
Existence-hide × resource-state matrix — testing-standards rule: a security
assertion must be parametrized over the permission × state combination, and
the permission denial (404 existence-hide / 403) must ALWAYS fire before any
state-derived 409.

Why this file exists (validation campaign, 2026-06): recheck §4-1 found that
a non-member cancelling another team's FINISHED scan got the terminal 409
before the team gate's 404 — confirming the scan exists cross-team. We had a
"other team → 404" test and a "terminal → 409" test, but never their cross
product; the defect lived exactly at the intersection. This file pins the
ordering for every service surface where a cross-team caller could otherwise
reach a state-derived 409:

  - scan delete   × active scan        → ScanNotFound  (not ScanDeleteConflict)
  - scan trigger  × scan-in-progress   → ScanForbidden (not ScanInProgressConflict)
  - sbom-ingest   × scan-in-progress   → ScanForbidden (not ScanInProgressConflict)
  - sbom-ingest   × archived project   → ScanForbidden (not ScanArchivedConflict)
  - vuln status   × stale if_match     → VulnerabilityNotFound (not VulnerabilityConflict)
  - vuln status   × approval required   → VulnerabilityNotFound (not
                                          VulnerabilityApprovalRequired)
  - transition request × already open   → ApprovalNotFound (not ApprovalAlreadyOpen)
  - transition decide  × decided        → ApprovalNotFound (not ApprovalAlreadyDecided)
  - org verdict list   × outsider       → VerdictNotFound (not a readable list)
  - effective verdict  × outsider       → VerdictNotFound (not the project's answer)
  - key issuance × unowned service account → ServiceAccountNotFound (not
                                          ServiceAccountUnowned)
  - approval      × terminal state     → ApprovalNotFound (not ApprovalTerminalState /
                                          ApprovalInvalidTransition)
  - gate policy write × stale If-Match / If-None-Match on a row
                                       → GatePolicyForbidden / GatePolicyScopeNotFound
                                          (not GatePolicyConflict)
  - sarif upload      × archived project, run_key reuse
                                       → UploadProjectNotFound /
                                          UploadRoleInsufficient (not
                                          UploadProjectArchived /
                                          UploadRunKeyConflict)
  - baseline key write × archived project, already designated, already revoked
                                       → ProjectNotVisible / RoleInsufficient (not
                                          DesignationProjectArchived /
                                          BaselineKeyAlreadyDesignated /
                                          DesignationAlreadyRevoked)
  - gate policy read  × team with no row, for a stranger
                                       → GatePolicyScopeNotFound (not the
                                          "not set" answer a member gets)

The two sbom-ingest rows pin the NEW 409 surfaces this feature introduces
(``POST /v1/projects/{id}/sbom-ingest``): the endpoint reuses
``prepare_scan_target`` + the partial-unique-index flush, so an active scan
(409 ScanInProgressConflict) and an archived project (409 ScanArchivedConflict)
are both state-derived 409s that MUST sit behind the ScanForbidden (403)
permission gate for a non-member — exactly the intersection the campaign found
unguarded for cancel.

scan cancel × terminal is covered where it was fixed:
``tests/unit/services/test_user_cancel_scan_service.py::
test_other_team_terminal_scan_is_404_not_409`` (#370).

Whether the permission denial renders as 404 (existence-hide) or 403 follows
each domain's existing contract — the property under test is "permission
beats state", not the specific 4xx.

Runs against real Postgres (the ordering lives in service code that loads
rows and locks them).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.security import CurrentUser
from models import Team, VulnerabilityFinding
from services.gate_policy_service import WritePrecondition
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_loaded_from_db,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.audit import install_audit_listeners
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    async with factory() as session:
        yield session
    await engine.dispose()


async def _outsider_and_resource_team(db_session: AsyncSession):
    """Seed two teams; return (outsider developer principal, owning team)."""
    org = await make_organization(db_session)
    owning_team = await make_team(db_session, organization=org)
    other_team = await make_team(db_session, organization=org)

    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=other_team, role="developer")
    actor = await principal_loaded_from_db(db_session, user=outsider)
    return actor, owning_team


# ---------------------------------------------------------------------------
# scan delete × active scan
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("active_status", ["queued", "running"])
async def test_delete_other_team_active_scan_is_404_not_409(
    db_session: AsyncSession, active_status: str
) -> None:
    """An ACTIVE scan would 409 (scan_active) for a member — an outsider must
    get the same 404 as for a missing scan, never that 409."""
    from services.scan_service import ScanNotFound, delete_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status=active_status)

    with pytest.raises(ScanNotFound):
        await delete_scan(db_session, scan_id=scan.id, actor=actor)


# ---------------------------------------------------------------------------
# scan trigger × scan already in progress
# ---------------------------------------------------------------------------


async def test_trigger_on_other_team_busy_project_is_permission_denial_not_409(
    db_session: AsyncSession,
) -> None:
    """A project with an active scan would 409 (ScanInProgressConflict) for a
    member triggering a duplicate — an outsider must hit the permission gate
    (403 per this domain's contract) before any in-progress probe."""
    from schemas.scan import ScanCreate
    from services.scan_service import ScanForbidden, trigger_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=project, status="running")

    with pytest.raises(ScanForbidden):
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source"),
            actor=actor,
        )


@pytest.mark.parametrize("active_status", ["queued", "running"])
async def test_outsider_never_learns_the_active_scan_id(
    db_session: AsyncSession, active_status: str
) -> None:
    """The 409's ``active_scan_id`` must not reach a non-member.

    That extension exists so a CI client can attach to the scan already holding
    its ref. It is a real scan id, so the permission gate has to fire first —
    otherwise a 409 would hand an outsider both the project's existence and a
    live id from it. This is the same intersection recheck §4-1 found unguarded
    for cancel, re-pinned for the field this feature adds.
    """
    from schemas.scan import ScanCreate
    from services.scan_service import ScanForbidden, ScanInProgressConflict, trigger_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=project, status=active_status)

    with pytest.raises(ScanForbidden) as raised:
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source"),
            actor=actor,
        )

    # Belt and braces: the denial carries no extensions at all, so no future
    # edit can leak the id by widening what ScanForbidden reports.
    assert not isinstance(raised.value, ScanInProgressConflict)
    assert getattr(raised.value, "extensions", {}) == {}


# ---------------------------------------------------------------------------
# scan trigger × team-at-capacity (NEW 429 state surface, S7)
#
# S7 (concurrency-scaling-plan-2026-08-22.md §3.2/§4) adds an
# ``estimated_wait_seconds`` field to the 429 ``ConcurrentScanLimitExceeded``
# body. Hardening rule 1: a new state surface must have its own row in this
# matrix. ``prepare_scan_target`` runs the team-access check (403) BEFORE the
# concurrency-cap check (429) - see its own docstring's "Guard order" list -
# so an outsider triggering a scan against a team that is AT its cap must
# still get the existing permission denial, never a peek at the team's
# capacity state via a 429.
# ---------------------------------------------------------------------------


async def test_trigger_on_other_team_at_capacity_is_permission_denial_not_429(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A team at its concurrency cap would 429 (ConcurrentScanLimitExceeded)
    for a member - an outsider must hit the permission gate (403) first, on a
    project with no active scan at all (so ScanInProgressConflict cannot be
    what fires instead)."""
    monkeypatch.setenv("SCAN_CONCURRENCY_CAP_PER_TEAM", "1")

    from schemas.scan import ScanCreate
    from services.scan_service import ConcurrentScanLimitExceeded, ScanForbidden, trigger_scan

    actor, owning_team = await _outsider_and_resource_team(db_session)
    # Puts the OWNING team at its cap via a different project - the outsider's
    # target project below has no scan of its own, so only the team-wide cap
    # (not the per-project active-scan index) could produce a 429 here.
    capacity_holder = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=capacity_holder, status="running")
    project = await make_project(db_session, team=owning_team)

    with pytest.raises(ScanForbidden) as raised:
        await trigger_scan(
            db_session,
            project_id=project.id,
            payload=ScanCreate(kind="source"),
            actor=actor,
        )

    assert not isinstance(raised.value, ConcurrentScanLimitExceeded)
    # Same belt-and-braces as the in-progress case above: the denial must not
    # carry the new field (or any extension) that would confirm the team is
    # at capacity.
    assert getattr(raised.value, "extensions", {}) == {}
    assert not hasattr(raised.value, "estimated_wait_seconds")


# ---------------------------------------------------------------------------
# sbom-ingest × scan already in progress / archived  (NEW 409 surfaces)
#
# POST /v1/projects/{id}/sbom-ingest reuses prepare_scan_target + the
# partial-unique-index flush, so it introduces TWO new state-derived 409
# surfaces (active-scan conflict, archived project). Both must sit behind the
# permission gate: a non-member uploading to a busy/archived project must hit
# ScanForbidden (403, this domain's contract — NOT existence-hiding 404, mirror
# of scan-trigger) BEFORE any 409 that would confirm the project + its state.
#
# The guard order is verified at the SERVICE layer: prepare_scan_target raises
# ScanForbidden before ingest_sbom ever reads the upload body, so we can pass a
# throwaway (never-read) UploadFile.
# ---------------------------------------------------------------------------


def _throwaway_upload() -> object:
    """A minimal CycloneDX UploadFile that the permission gate rejects BEFORE
    the body is ever read (prepare_scan_target runs first)."""
    import io

    from starlette.datastructures import Headers, UploadFile

    return UploadFile(
        file=io.BytesIO(b'{"bomFormat":"CycloneDX","specVersion":"1.5"}'),
        filename="bom.cdx.json",
        headers=Headers({"content-type": "application/json"}),
    )


@pytest.mark.parametrize("active_status", ["queued", "running"])
async def test_sbom_ingest_other_team_busy_project_is_permission_denial_not_409(
    db_session: AsyncSession, active_status: str
) -> None:
    """An active scan would 409 (ScanInProgressConflict) for a member ingesting
    a duplicate — an outsider must hit ScanForbidden (403) before any
    in-progress probe."""
    from services.sbom_ingest_service import ingest_sbom
    from services.scan_service import ScanForbidden

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    await make_scan(db_session, project=project, status=active_status)

    with pytest.raises(ScanForbidden):
        await ingest_sbom(
            db_session,
            project_id=project.id,
            upload=_throwaway_upload(),  # type: ignore[arg-type]
            actor=actor,
        )


async def test_sbom_ingest_other_team_archived_project_is_permission_denial_not_409(
    db_session: AsyncSession,
) -> None:
    """An archived project would 409 (ScanArchivedConflict) for a member — an
    outsider must hit ScanForbidden (403) before the archived-state check."""
    from datetime import UTC, datetime

    from services.sbom_ingest_service import ingest_sbom
    from services.scan_service import ScanForbidden

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    project.archived_at = datetime.now(tz=UTC)
    await db_session.commit()

    with pytest.raises(ScanForbidden):
        await ingest_sbom(
            db_session,
            project_id=project.id,
            upload=_throwaway_upload(),  # type: ignore[arg-type]
            actor=actor,
        )


# ---------------------------------------------------------------------------
# vulnerability status × stale if_match
# ---------------------------------------------------------------------------


async def test_vuln_status_other_team_stale_ifmatch_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """A stale if_match would 409 (VulnerabilityConflict) for a member — an
    outsider must get the existence-hiding 404 before the if_match compare."""
    from datetime import UTC, datetime

    from models import Component, ComponentVersion, Vulnerability, VulnerabilityFinding
    from services.vulnerability_service import (
        VulnerabilityNotFound,
        update_vulnerability_status,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status="succeeded")

    suffix = uuid.uuid4().hex[:10]
    component = Component(
        purl=f"pkg:npm/matrix-{suffix}", name=f"matrix-{suffix}", package_type="npm"
    )
    db_session.add(component)
    await db_session.flush()
    cv = ComponentVersion(
        component_id=component.id,
        version="1.0.0",
        purl_with_version=f"pkg:npm/matrix-{suffix}@1.0.0",
    )
    db_session.add(cv)
    await db_session.flush()
    # The whole suffix, not the first four characters. `external_id` carries a
    # global unique constraint, and four hex digits is a space of 65,536 — the
    # birthday bound puts a collision past even odds a few hundred rows into a
    # shared test database. It failed exactly that way on 2026-08-02, on a
    # commit that touched nothing near this file. Every other integration test
    # that mints a CVE id uses the full suffix; this line was the outlier.
    vuln = Vulnerability(
        external_id=f"CVE-2026-{suffix.upper()}", source="trivy", severity="high"
    )
    db_session.add(vuln)
    await db_session.flush()
    finding = VulnerabilityFinding(
        scan_id=scan.id,
        component_version_id=cv.id,
        vulnerability_id=vuln.id,
        status="new",
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    stale_snapshot = datetime(2000, 1, 1, tzinfo=UTC)  # guaranteed mismatch
    with pytest.raises(VulnerabilityNotFound):
        await update_vulnerability_status(
            db_session,
            finding_id=finding.id,
            actor=actor,
            target_status="analyzing",
            if_match=stale_snapshot,
        )


# ---------------------------------------------------------------------------
# approval transition × terminal state
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("terminal_status", ["approved", "rejected"])
async def test_approval_transition_other_team_terminal_is_404_not_409(
    db_session: AsyncSession, terminal_status: str
) -> None:
    """A terminal approval would 409 for a member — an outsider must get the
    existence-hiding 404 before the terminal/transition checks."""
    from models import Component
    from models.component_approval import ComponentApproval
    from services.component_approval_service import (
        ApprovalNotFound,
        transition_approval,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)

    suffix = uuid.uuid4().hex[:10]
    component = Component(
        purl=f"pkg:npm/appr-{suffix}", name=f"appr-{suffix}", package_type="npm"
    )
    db_session.add(component)
    await db_session.flush()
    from datetime import UTC, datetime

    approval = ComponentApproval(
        component_id=component.id,
        project_id=project.id,
        team_id=owning_team.id,
        status=terminal_status,
        decided_at=datetime.now(UTC),
    )
    db_session.add(approval)
    await db_session.commit()
    await db_session.refresh(approval)

    with pytest.raises(ApprovalNotFound):
        await transition_approval(
            db_session,
            actor,
            approval.id,
            action="approve",
            decision_note=None,
            if_match=approval.version,
        )


# ---------------------------------------------------------------------------
# transition approvals × the four 409s the two-person control introduces
# ---------------------------------------------------------------------------


async def _gated_finding(
    db_session: AsyncSession, *, statuses: list[str]
) -> tuple[CurrentUser, Team, VulnerabilityFinding]:
    """An outsider, plus a finding in a team whose policy gates ``statuses``."""
    from models import Component, ComponentVersion, GatePolicy, Vulnerability

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    scan = await make_scan(db_session, project=project, status="succeeded")
    db_session.add(
        GatePolicy(
            organization_id=owning_team.organization_id,
            team_id=None,
            approval_required_statuses=statuses,
        )
    )

    suffix = uuid.uuid4().hex[:10]
    component = Component(
        purl=f"pkg:npm/gate-{suffix}", name=f"gate-{suffix}", package_type="npm"
    )
    db_session.add(component)
    await db_session.flush()
    cv = ComponentVersion(
        component_id=component.id,
        version="1.0.0",
        purl_with_version=f"pkg:npm/gate-{suffix}@1.0.0",
    )
    db_session.add(cv)
    await db_session.flush()
    vuln = Vulnerability(
        external_id=f"CVE-2026-{suffix.upper()}", source="trivy", severity="high"
    )
    db_session.add(vuln)
    await db_session.flush()
    finding = VulnerabilityFinding(
        scan_id=scan.id,
        component_version_id=cv.id,
        vulnerability_id=vuln.id,
        status="analyzing",
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)
    return actor, owning_team, finding


async def test_vuln_status_other_team_gated_status_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """A member would get the approval-required 409. An outsider must not.

    The 409 says the organization gates this status, which is a fact about a
    team the caller does not belong to.
    """
    from services.vulnerability_service import (
        VulnerabilityNotFound,
        update_vulnerability_status,
    )

    actor, _team, finding = await _gated_finding(db_session, statuses=["suppressed"])

    with pytest.raises(VulnerabilityNotFound):
        await update_vulnerability_status(
            db_session,
            finding_id=finding.id,
            actor=actor,
            target_status="suppressed",
            justification="accepted for this release",
        )


async def test_request_transition_other_team_ungated_status_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """The not-required 409 would tell an outsider what the policy does not gate."""
    from services.transition_approval_service import (
        ApprovalNotFound,
        request_transition,
    )

    actor, _team, finding = await _gated_finding(db_session, statuses=["not_affected"])

    with pytest.raises(ApprovalNotFound):
        await request_transition(
            db_session,
            actor,
            finding_id=finding.id,
            target_status="suppressed",
            justification="accepted for this release",
        )


async def test_request_transition_other_team_already_open_is_404_not_409(
    db_session: AsyncSession,
) -> None:
    """The already-open 409 would confirm somebody else is working on it."""
    from services.transition_approval_service import (
        ApprovalNotFound,
        open_request,
        request_transition,
    )
    from tests._helpers import principal_for

    actor, team, finding = await _gated_finding(db_session, statuses=["suppressed"])
    insider = await make_user(db_session)
    await open_request(
        db_session,
        principal_for(insider, team_ids=[team.id], role="group_admin"),
        finding_id=finding.id,
        team_id=team.id,
        target_status="suppressed",
        justification="accepted for this release",
    )

    with pytest.raises(ApprovalNotFound):
        await request_transition(
            db_session,
            actor,
            finding_id=finding.id,
            target_status="suppressed",
            justification="accepted for this release",
        )


@pytest.mark.parametrize("decided_state", ["approved", "rejected"])
async def test_decide_other_team_decided_request_is_404_not_409(
    db_session: AsyncSession, decided_state: str
) -> None:
    """The already-decided 409 would confirm the request exists at all."""
    from services.transition_approval_service import (
        ApprovalNotFound,
        decide_and_apply,
        open_request,
    )
    from tests._helpers import principal_for

    actor, team, finding = await _gated_finding(db_session, statuses=["suppressed"])
    insider = await make_user(db_session)
    row = await open_request(
        db_session,
        principal_for(insider, team_ids=[team.id], role="group_admin"),
        finding_id=finding.id,
        team_id=team.id,
        target_status="suppressed",
        justification="accepted for this release",
    )
    row.state = decided_state
    await db_session.commit()

    with pytest.raises(ApprovalNotFound):
        await decide_and_apply(
            db_session,
            actor,
            approval_id=row.id,
            approve=True,
            note=None,
        )


# ---------------------------------------------------------------------------
# organization verdicts × an outsider reaching across an organization
# ---------------------------------------------------------------------------


async def test_listing_another_organizations_verdicts_is_404(
    db_session: AsyncSession,
) -> None:
    """Both endpoints take an id from the URL, which is the shape that leaks.

    404 rather than 403 for the same reason as everywhere else here: whether
    an organization exists is not something an outsider gets to probe for by
    reading status codes.

    A separate organization on purpose. ``_outsider_and_resource_team`` puts
    its two teams in one organization, and that caller is a legitimate reader
    here: rulings are organization-wide, so anybody inside may see them. The
    boundary this pins is the organization, not the team.
    """
    from services.organization_verdict_service import VerdictNotFound, list_verdicts

    their_org = await make_organization(db_session)
    my_org = await make_organization(db_session)
    my_team = await make_team(db_session, organization=my_org)
    outsider = await make_user(db_session)
    await make_membership(db_session, user=outsider, team=my_team, role="developer")
    actor = await principal_loaded_from_db(db_session, user=outsider)

    with pytest.raises(VerdictNotFound):
        await list_verdicts(db_session, actor, organization_id=their_org.id)


async def test_reading_another_projects_effective_verdict_is_404(
    db_session: AsyncSession,
) -> None:
    """An inherited answer is still the other team's business."""
    from models import Component
    from services.organization_verdict_service import (
        VerdictNotFound,
        resolve_for_project,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    project = await make_project(db_session, team=owning_team)
    suffix = uuid.uuid4().hex[:10]
    component = Component(
        purl=f"pkg:npm/hide-{suffix}", name=f"hide-{suffix}", package_type="npm"
    )
    db_session.add(component)
    await db_session.commit()
    await db_session.refresh(component)

    with pytest.raises(VerdictNotFound):
        await resolve_for_project(
            db_session,
            project_id=project.id,
            component_id=component.id,
            actor=actor,
        )


# ---------------------------------------------------------------------------
# service account × unowned, for somebody who cannot see it
# ---------------------------------------------------------------------------


async def test_an_outsider_asking_about_an_unowned_account_gets_404(
    db_session: AsyncSession,
) -> None:
    """The 409 says an account exists and is unattended.

    That is a useful sentence for the team that owns it and a disclosure to
    anybody else: it confirms the id is real and that nobody is watching it.
    The permission answer has to come first.
    """
    from services.service_account_service import (
        ServiceAccountNotFound,
        assert_may_issue_for,
        create_service_account,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)
    owner = await make_user(db_session)
    await make_membership(
        db_session, user=owner, team=owning_team, role="group_admin"
    )
    owner_principal = await principal_loaded_from_db(db_session, user=owner)
    account = await create_service_account(
        db_session,
        owner_principal,
        team_id=owning_team.id,
        slug=f"ci-{uuid.uuid4().hex[:8]}",
        display_name="Nightly build",
    )
    # Unowned, which is the state that produces the 409 for an insider.
    account.managed_by_user_id = None
    await db_session.commit()

    with pytest.raises(ServiceAccountNotFound):
        await assert_may_issue_for(db_session, actor, account.id)


# ---------------------------------------------------------------------------
# gate policy write × stale precondition
# ---------------------------------------------------------------------------

_GATE_STATES = ("stale_if_match", "create_only_on_existing_row", "if_match_on_no_row")


async def _gate_policy_scene(
    db_session: AsyncSession, *, caller: str, state: str
) -> tuple[CurrentUser, uuid.UUID, WritePrecondition]:
    """A team, its policy row in ``state``, and a caller of kind ``caller``.

    Returns the caller, the team id to write, and the precondition that would
    be refused with 409 for the team's own administrator.
    """
    from schemas.gate_policy import GatePolicyUpsertIn
    from services.gate_policy_service import WritePrecondition, upsert_team_policy

    org = await make_organization(db_session)
    owning_team = await make_team(db_session, organization=org)
    other_team = await make_team(db_session, organization=org)
    admin_user = await make_user(db_session)
    await make_membership(db_session, user=admin_user, team=owning_team, role="group_admin")
    admin = await principal_loaded_from_db(db_session, user=admin_user)

    if state != "if_match_on_no_row":
        await upsert_team_policy(
            db_session,
            admin,
            team_id=owning_team.id,
            payload=GatePolicyUpsertIn(epss_threshold=0.5),
        )

    precondition = (
        WritePrecondition(if_none_match_any=True)
        if state == "create_only_on_existing_row"
        else WritePrecondition(if_match=("0",))
    )

    if caller == "team_admin":
        return admin, owning_team.id, precondition
    if caller == "unknown_team":
        return admin, uuid.uuid4(), precondition
    user = await make_user(db_session)
    if caller == "viewer_member":
        await make_membership(db_session, user=user, team=owning_team, role="viewer")
    elif caller == "other_team_admin":
        await make_membership(db_session, user=user, team=other_team, role="group_admin")
    else:
        await make_membership(db_session, user=user, team=other_team, role="developer")
    return await principal_loaded_from_db(db_session, user=user), owning_team.id, precondition


@pytest.mark.parametrize("state", _GATE_STATES)
@pytest.mark.parametrize(
    ("caller", "expected"),
    [
        ("outsider_developer", "GatePolicyForbidden"),
        ("other_team_admin", "GatePolicyForbidden"),
        ("viewer_member", "GatePolicyForbidden"),
        ("unknown_team", "GatePolicyScopeNotFound"),
        # The control: for the team's own administrator the same state IS the
        # 409. Without it every row above could pass because the state never
        # produced a conflict at all.
        ("team_admin", "GatePolicyConflict"),
    ],
)
async def test_gate_policy_write_answers_permission_before_the_precondition(
    db_session: AsyncSession, caller: str, expected: str, state: str
) -> None:
    """A refused precondition says the row exists (or not) and has moved on.

    That is the owner's business. A caller who may not write must get the same
    answer whatever tag it sent, or the 409 becomes a way to learn whether a
    team has a policy and when it last changed.
    """
    from schemas.gate_policy import GatePolicyUpsertIn
    from services import gate_policy_service

    actor, team_id, precondition = await _gate_policy_scene(
        db_session, caller=caller, state=state
    )

    with pytest.raises(gate_policy_service.GatePolicyError) as raised:
        await gate_policy_service.upsert_team_policy(
            db_session,
            actor,
            team_id=team_id,
            payload=GatePolicyUpsertIn(epss_threshold=0.9),
            precondition=precondition,
        )
    assert type(raised.value).__name__ == expected


async def test_gate_policy_org_write_answers_permission_before_the_precondition(
    db_session: AsyncSession,
) -> None:
    """The organization default: only a super admin, whatever the tag says."""
    from schemas.gate_policy import GatePolicyUpsertIn
    from services.gate_policy_service import (
        GatePolicyForbidden,
        WritePrecondition,
        upsert_org_policy,
    )

    actor, owning_team = await _outsider_and_resource_team(db_session)

    with pytest.raises(GatePolicyForbidden):
        await upsert_org_policy(
            db_session,
            actor,
            organization_id=owning_team.organization_id,
            payload=GatePolicyUpsertIn(epss_threshold=0.9),
            precondition=WritePrecondition(if_match=("0",)),
        )


@pytest.mark.parametrize("caller", ["outsider_developer", "unknown_team"])
async def test_gate_policy_read_of_a_rowless_team_hides_the_team_first(
    db_session: AsyncSession, caller: str
) -> None:
    """"No row yet" is a fact about a team, so only somebody who sees it hears it.

    The router turns ``None`` into the not-set problem type and a scope miss
    into the plain 404. A stranger has to reach the second, or the distinct
    type confirms the team exists.
    """
    from services.gate_policy_service import GatePolicyScopeNotFound, get_team_policy

    actor, team_id, _ = await _gate_policy_scene(
        db_session, caller=caller, state="if_match_on_no_row"
    )

    with pytest.raises(GatePolicyScopeNotFound):
        await get_team_policy(db_session, actor, team_id=team_id)


async def test_gate_policy_read_of_a_rowless_team_is_none_for_a_member(
    db_session: AsyncSession,
) -> None:
    """The control for the test above: a member does get the "no row" answer."""
    from services.gate_policy_service import get_team_policy

    actor, team_id, _ = await _gate_policy_scene(
        db_session, caller="viewer_member", state="if_match_on_no_row"
    )

    assert await get_team_policy(db_session, actor, team_id=team_id) is None


# ---------------------------------------------------------------------------
# SARIF upload x archived project / run_key reuse (security_check, P1-3a)
#
# Two 409 surfaces: security-check-project-archived and
# security-check-run-key-conflict. The ordering lives in the route handler
# (authorize, then read the body, then authorize again, then state), so the
# unregistered router is mounted on a test app. The second authorization is
# the one next to the 409s, so two cases lose access while the body arrives.
# The full actor list is in tests/integration/test_security_check_upload.py.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["archived", "run-key-conflict"])
@pytest.mark.parametrize(
    ("actor_kind", "when", "status"),
    [
        ("outsider", "before", 404),
        ("viewer", "before", 403),
        ("member-removed", "during-body", 404),
        ("member-demoted", "during-body", 403),
        ("member", "before", 409),
    ],
)
async def test_sarif_upload_permission_beats_both_409s(
    db_session: AsyncSession,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    actor_kind: str,
    when: str,
    status: int,
) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import delete, update

    from models import Membership, Project
    from tests._security_check_upload import (
        SARIF,
        BodyProbe,
        build_body,
        jwt_for,
        post_upload,
        seed_run,
        upload_client,
    )

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    caller = await make_user(db_session)
    where, role = {
        "outsider": (elsewhere, "group_admin"),
        "viewer": (team, "viewer"),
    }.get(actor_kind, (team, "developer"))
    await make_membership(db_session, user=caller, team=where, role=role)
    project_id, caller_id = project.id, caller.id
    caller_token = jwt_for(caller)
    fields = {"check_type": "sast", "run_key": "k"}
    # A run_key belongs to its uploader: the stored run is the caller's own,
    # from when (for some of these actors) they could still upload.
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    await seed_run(factory, project_id=project_id, principal=caller_id, run_key="k")
    if state == "archived":
        await db_session.execute(
            update(Project).where(Project.id == project_id).values(archived_at=datetime.now(tz=UTC))
        )
        await db_session.commit()

    async with upload_client() as (client, _app):

        async def lose_access() -> None:
            mine = Membership.user_id == caller_id
            if actor_kind == "member-removed":
                await db_session.execute(delete(Membership).where(mine))
            else:
                await db_session.execute(update(Membership).where(mine).values(role="viewer"))
            await db_session.commit()

        probe = BodyProbe(
            build_body(fields, SARIF.replace(b'"t"', b'"u"')),
            on_start=lose_access if when == "during-body" else None,
        )
        response = await post_upload(client, project_id, caller_token, probe)

    assert probe.errors == []
    assert response.status_code == status, response.text
    if status == 409:
        slug = "project-archived" if state == "archived" else "run-key-conflict"
        assert response.json()["type"].endswith(slug)
    else:
        assert "run_id" not in response.json()
        assert "archived" not in response.text
        assert "run-key" not in response.text


@pytest.mark.parametrize("actor_kind", ["outsider", "developer"])
@pytest.mark.parametrize(
    "surface", ["designate-archived", "designate-again", "replace-revoked", "revoke-revoked"]
)
async def test_baseline_key_conflicts_stay_behind_the_permission_gate(
    db_session: AsyncSession, actor_kind: str, surface: str
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router
    from tests._security_check_upload import build_app, designate, issue_key, jwt_for

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    admin = await make_user(db_session)
    await make_membership(db_session, user=admin, team=team, role="group_admin")
    caller = await make_user(db_session)
    # Both callers pass the route's floor role (group_admin somewhere), so the
    # per-project check is what answers them.
    await make_membership(db_session, user=caller, team=elsewhere, role="group_admin")
    if actor_kind == "developer":
        await make_membership(db_session, user=caller, team=team, role="developer")
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    key_id, _ = await issue_key(factory, issuer=admin, project_id=project.id)
    designation_id = await designate(
        factory,
        project_id=project.id,
        api_key_id=key_id,
        revoked=surface in ("replace-revoked", "revoke-revoked"),
    )
    if surface == "designate-archived":
        project.archived_at = datetime.now(tz=UTC)
        await db_session.commit()
    url = f"/v1/projects/{project.id}/security-checks/sast/baseline-keys"
    body = {
        "api_key_id": str(key_id),
        "declared_default_branch": True,
        "declared_full_scope": True,
        "declared_unfiltered": True,
        "replaces": str(designation_id) if surface == "replace-revoked" else None,
    }

    app = build_app()
    app.include_router(router)
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who in (caller, admin):
            headers = {"authorization": f"Bearer {jwt_for(who)}"}
            if surface == "revoke-revoked":
                response = await client.post(
                    f"{url}/{designation_id}/revoke", json={"reason": "x"}, headers=headers
                )
            else:
                response = await client.post(url, json=body, headers=headers)
            answers[who.id] = response.status_code
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert answers[caller.id] == (403 if actor_kind == "developer" else 404)
    # The state really is a conflict for someone allowed to act.
    assert answers[admin.id] == 409


@pytest.mark.parametrize("actor_kind", ["outsider", "developer"])
async def test_declaration_on_an_archived_project_stays_behind_the_permission_gate(
    db_session: AsyncSession, actor_kind: str
) -> None:
    from datetime import UTC, datetime

    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router
    from tests._security_check_upload import build_app, jwt_for

    org = await make_organization(db_session)
    team = await make_team(db_session, organization=org)
    elsewhere = await make_team(db_session, organization=org)
    project = await make_project(db_session, team=team)
    admin = await make_user(db_session)
    await make_membership(db_session, user=admin, team=team, role="group_admin")
    caller = await make_user(db_session)
    await make_membership(db_session, user=caller, team=elsewhere, role="group_admin")
    if actor_kind == "developer":
        await make_membership(db_session, user=caller, team=team, role="developer")
    project.archived_at = datetime.now(tz=UTC)
    await db_session.commit()

    app = build_app()
    app.include_router(router)
    answers = {}
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for who in (caller, admin):
            response = await client.put(
                f"/v1/projects/{project.id}/security-checks/iac/settings",
                json={"not_applicable": True, "reason": "x"},
                headers={"authorization": f"Bearer {jwt_for(who)}"},
            )
            answers[who.id] = response.status_code
    if getattr(app.state, "engine", None) is not None:
        await app.state.engine.dispose()

    assert answers[caller.id] == (403 if actor_kind == "developer" else 404)
    assert answers[admin.id] == 409
