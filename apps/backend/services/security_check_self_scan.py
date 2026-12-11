# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security check run records for the portal's own scans.

A succeeded scan leaves one ``security_check_runs`` row: source and SBOM scans
for the ``sca`` check, container scans for ``container``. The row holds the
open finding counts at that moment and nothing else. The findings themselves
stay in ``vulnerability_findings``, and the row is never baseline evidence.
Failed and cancelled scans leave none.

Writing the same scan twice is a no-op (partial unique index on ``scan_id``).
"""

from __future__ import annotations

import uuid

from sqlalchemy import String, case, cast, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from models import Scan, SecurityCheckRun, Vulnerability, VulnerabilityFinding
from models.scan import VULN_SEVERITY_VALUES
from services.policy_gate import _CLOSED_FINDING_STATUSES

#: Both the ``source`` of the row and its one ineligibility reason code.
SELF_SCAN = "self_scan"

CHECK_TYPE_BY_SCAN_KIND: dict[str, str] = {
    "source": "sca",
    "sbom": "sca",
    "container": "container",
}


def _open_finding_counts(session: Session, scan: Scan) -> dict[str, int]:
    rows = session.execute(
        select(cast(Vulnerability.severity, String), func.count())
        .select_from(VulnerabilityFinding)
        .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
        .where(
            VulnerabilityFinding.scan_id == scan.id,
            cast(VulnerabilityFinding.status, String).notin_(_CLOSED_FINDING_STATUSES),
        )
        .group_by(Vulnerability.severity)
    ).all()
    return {str(severity): int(count) for severity, count in rows}


def record_self_scan_run(session: Session, scan: Scan) -> bool:
    """Write the run for a succeeded ``scan``; ``False`` when it already has one.

    The caller passes only succeeded scans and owns the transaction.
    """
    check_type = CHECK_TYPE_BY_SCAN_KIND[scan.kind]
    counts = _open_finding_counts(session, scan)
    statement = (
        insert(SecurityCheckRun)
        .values(
            project_id=scan.project_id,
            check_type=check_type,
            source=SELF_SCAN,
            scan_id=scan.id,
            ref=scan.ref,
            # The scan's own times, so a record written later for an old scan
            # does not read as a recent run.
            executed_at=scan.created_at,
            received_at=scan.completed_at or scan.created_at,
            processing_status="completed",
            baseline_eligible=False,
            baseline_ineligible_reasons=[SELF_SCAN],
            result_count=sum(counts.values()),
            uploaded_by_user_id=scan.requested_by_user_id,
            **{f"{severity}_count": counts.get(severity, 0) for severity in VULN_SEVERITY_VALUES},
        )
        .on_conflict_do_nothing(
            index_elements=[SecurityCheckRun.scan_id],
            index_where=SecurityCheckRun.scan_id.is_not(None),
        )
        .returning(SecurityCheckRun.id)
    )
    return session.execute(statement).first() is not None


def _latest_succeeded_scan_ids(session: Session) -> list[uuid.UUID]:
    """The newest succeeded scan of every project, one per check type."""
    check_type = case((cast(Scan.kind, String) == "container", "container"), else_="sca")
    statement = (
        select(Scan.id)
        .where(
            Scan.status == "succeeded",
            cast(Scan.kind, String).in_(tuple(CHECK_TYPE_BY_SCAN_KIND)),
        )
        .distinct(Scan.project_id, check_type)
        .order_by(
            Scan.project_id,
            check_type,
            Scan.completed_at.desc().nulls_last(),
            Scan.created_at.desc(),
        )
    )
    return list(session.execute(statement).scalars())


def backfill_self_scan_runs(session: Session) -> int:
    """Record the latest succeeded scans that have no run yet; return how many.

    Older history is not filled in. Commits after each row, so an interrupted
    run keeps what it wrote and the next one writes the rest.
    """
    written = 0
    for scan_id in _latest_succeeded_scan_ids(session):
        scan = session.get(Scan, scan_id)
        if scan is not None and record_self_scan_run(session, scan):
            written += 1
        session.commit()
    return written


__all__ = [
    "CHECK_TYPE_BY_SCAN_KIND",
    "SELF_SCAN",
    "backfill_self_scan_runs",
    "record_self_scan_run",
]
