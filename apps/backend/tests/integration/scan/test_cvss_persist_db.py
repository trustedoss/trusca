# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``persist_trivy_findings`` writes the CVSS v3 pair onto the catalog row.

Before this, nothing wrote ``vulnerabilities.cvss_score`` / ``cvss_vector``,
so the CVSS column, the ``sort=cvss`` ordering, the exports and the reports
all read NULL on every Trivy-fed row.

These run the real persist against Postgres and read the committed columns
back. The fixtures are unmodified Trivy output (see
``tests/fixtures/trivy/PROVENANCE.md``), three recordings because no single
one exercises every step of the rule:

* npm lockfile: NVD disagrees with the vendor Trivy took the severity from,
  and one NVD score is the integer ``10``.
* centos7 rpm SBOM: no NVD V3 rating, and the severity vendor disagrees with
  the vendor that sorts first by name; CVEs rated only in CVSS v2.
* hugo Go SBOM (Trivy 0.76.1): fifty findings, an advisory rated only in
  CVSS v4.0.

The expected value for every row is read off the recording by an independent
rule written out below, not by calling the code under test.
"""

from __future__ import annotations

import asyncio
import copy
import json
import uuid
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, event, select, update
from sqlalchemy.orm import Session, sessionmaker

from models import (
    Component,
    ComponentVersion,
    Scan,
    ScanComponent,
    Vulnerability,
)
from services.vulnerability_matching import (
    _build_purl,
    _purl_from_identifier,
    persist_trivy_findings,
)
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent.parent
FIXTURES = BACKEND_ROOT / "tests" / "fixtures" / "trivy"

pytestmark = pytest.mark.integration

# Per recording: how many findings persist, how many catalog rows get a pair,
# and CVEs whose stored score pins one step of the rule by value. Each pin is
# re-checked against the recording in ``test_recordings_still_pin_each_step``
# so a fixture refresh that loses a case fails instead of passing vacuously.
CASES: dict[str, dict[str, Any]] = {
    "npm-lockfile-source-report.json": {
        "findings": 34,
        "filled": 33,  # one finding carries no CVSS at all
        # nvd 9.9, severity vendor ghsa 4.8, redhat 7.0
        "pins": {"CVE-2025-62718": Decimal("9.9"), "CVE-2026-42043": Decimal("10.0")},
    },
    "centos7-rpm-sbom-report.json": {
        "findings": 12,
        "filled": 9,
        # no nvd; severity vendor redhat 7.5, julia (first by name) 9.1
        "pins": {"CVE-2026-8927": Decimal("7.5"), "CVE-2015-3153": None},
    },
    "hugo-gobinary-sbom-report.json": {
        "findings": 50,
        "filled": 48,  # one has no CVSS, one is v4.0 only
        # ghsa rates it in CVSS v4.0 only
        "pins": {"GHSA-w67g-5rqw-f597": None},
    },
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def factory() -> Iterator[sessionmaker[Session]]:
    from core.config import database_url_sync

    engine = create_engine(database_url_sync(), pool_pre_ping=True, future=True)
    try:
        yield sessionmaker(bind=engine, expire_on_commit=False, future=True)
    finally:
        engine.dispose()


def _expected_pair(vuln: dict[str, Any]) -> tuple[Decimal, str] | None:
    """The documented rule, written independently of the implementation:
    NVD's V3 pair, else the severity vendor's, else the first vendor by name
    that has one. V2 and V4.0 never count."""
    ratings = vuln.get("CVSS") or {}
    order = ["nvd"]
    if vuln.get("SeveritySource") and vuln["SeveritySource"] not in order:
        order.append(vuln["SeveritySource"])
    order += sorted(k for k in ratings if k not in order)
    for vendor in order:
        rating = ratings.get(vendor) or {}
        if "V3Score" in rating and "V3Vector" in rating:
            return Decimal(str(rating["V3Score"])).quantize(Decimal("0.1")), rating["V3Vector"]
    return None


def _namespaced_report(name: str, suffix: str) -> dict[str, Any]:
    """The recording with per-run package names and advisory ids.

    ``component_versions.purl_with_version`` and ``vulnerabilities.external_id``
    are global, so without a namespace a second run would meet the first
    run's catalog rows. Only identifiers move; ratings stay as recorded.
    """
    report: dict[str, Any] = json.loads((FIXTURES / name).read_text())
    for result in report["Results"]:
        for vuln in result.get("Vulnerabilities") or []:
            pkg = vuln["PkgName"]
            vuln["PkgName"] = f"{pkg}-{suffix}"
            ident = vuln.get("PkgIdentifier") or {}
            if isinstance(ident.get("PURL"), str):
                ident["PURL"] = ident["PURL"].replace(f"/{pkg}@", f"/{pkg}-{suffix}@")
            vuln["VulnerabilityID"] = f"{vuln['VulnerabilityID']}-{suffix}"
    return report


def _entries(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [v for r in report["Results"] for v in (r.get("Vulnerabilities") or [])]


def _seed_scan(kind: str = "source", status: str = "succeeded") -> uuid.UUID:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from core.config import database_url

    async def _build() -> uuid.UUID:
        engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
        sf = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        async with sf() as s:
            org = await make_organization(s)
            team = await make_team(s, organization=org)
            user = await make_user(s)
            await make_membership(s, user=user, team=team, role="developer")
            project = await make_project(s, team=team)
            scan = Scan(
                project_id=project.id,
                kind=kind,
                status=status,
                progress_percent=100,
                requested_by_user_id=user.id,
                scan_metadata={},
            )
            s.add(scan)
            await s.commit()
            scan_id = scan.id
        await engine.dispose()
        return scan_id

    return asyncio.run(_build())


def _seed_components(session: Session, scan_id: uuid.UUID, report: dict[str, Any]) -> None:
    """One component per package the recording names, under the PURL the
    persist lookup derives for it."""
    purls: set[str] = set()
    for result in report["Results"]:
        for vuln in result.get("Vulnerabilities") or []:
            purl = _build_purl(
                result.get("Type"), vuln["PkgName"], vuln["InstalledVersion"]
            ) or _purl_from_identifier(vuln)
            assert purl is not None
            purls.add(purl)
    for purl in sorted(purls):
        base, version = purl.rsplit("@", 1)
        package_type = base.split(":", 1)[1].split("/", 1)[0]
        component = Component(purl=base, package_type=package_type, name=base.rsplit("/", 1)[-1])
        session.add(component)
        session.flush()
        cv = ComponentVersion(component_id=component.id, version=version, purl_with_version=purl)
        session.add(cv)
        session.flush()
        session.add(
            ScanComponent(scan_id=scan_id, component_version_id=cv.id, direct=True, raw_data={})
        )


@pytest.fixture(params=sorted(CASES))
def seeded(
    request: pytest.FixtureRequest, factory: sessionmaker[Session]
) -> tuple[uuid.UUID, dict[str, Any], str, dict[str, Any]]:
    name: str = request.param
    suffix = uuid.uuid4().hex[:8]
    report = _namespaced_report(name, suffix)
    scan_id = _seed_scan()
    with factory() as session:
        _seed_components(session, scan_id, report)
        session.commit()
    return scan_id, report, suffix, CASES[name]


def _persist(factory: sessionmaker[Session], scan_id: uuid.UUID, report: dict[str, Any]) -> int:
    with factory() as session:
        count = persist_trivy_findings(session, scan_uuid=scan_id, trivy_report=report)
        session.commit()
    return count


def _stored(
    factory: sessionmaker[Session], ids: list[str]
) -> dict[str, tuple[Decimal | None, str | None]]:
    with factory() as session:
        rows = session.execute(
            select(
                Vulnerability.external_id,
                Vulnerability.cvss_score,
                Vulnerability.cvss_vector,
            ).where(Vulnerability.external_id.in_(ids))
        ).all()
    return {r.external_id: (r.cvss_score, r.cvss_vector) for r in rows}


def test_recordings_still_pin_each_step() -> None:
    def by_id(name: str) -> dict[str, dict[str, Any]]:
        report = json.loads((FIXTURES / name).read_text())
        return {v["VulnerabilityID"]: v for v in _entries(report)}

    npm = by_id("npm-lockfile-source-report.json")["CVE-2025-62718"]
    assert npm["SeveritySource"] == "ghsa"
    assert npm["CVSS"]["nvd"]["V3Score"] != npm["CVSS"]["ghsa"]["V3Score"]
    assert (
        by_id("npm-lockfile-source-report.json")["CVE-2026-42043"]["CVSS"]["nvd"]["V3Score"] == 10
    )

    rpm = by_id("centos7-rpm-sbom-report.json")
    assert "nvd" not in rpm["CVE-2026-8927"]["CVSS"]
    assert rpm["CVE-2026-8927"]["SeveritySource"] == "redhat"
    assert sorted(rpm["CVE-2026-8927"]["CVSS"])[0] == "julia"
    assert all("V3Score" not in r for r in rpm["CVE-2015-3153"]["CVSS"].values())
    assert any("V2Score" in r for r in rpm["CVE-2015-3153"]["CVSS"].values())

    hugo = by_id("hugo-gobinary-sbom-report.json")["GHSA-w67g-5rqw-f597"]["CVSS"]
    assert all("V3Score" not in r for r in hugo.values())
    assert any("V40Score" in r for r in hugo.values())


Seeded = tuple[uuid.UUID, dict[str, Any], str, dict[str, Any]]


def _expected_all(report: dict[str, Any]) -> dict[str, tuple[Any, Any]]:
    out: dict[str, tuple[Any, Any]] = {}
    for v in _entries(report):
        pair = _expected_pair(v)
        out[v["VulnerabilityID"]] = pair if pair is not None else (None, None)
    return out


def test_first_persist_stores_the_rule_pair_on_every_catalog_row(
    factory: sessionmaker[Session], seeded: Seeded
) -> None:
    scan_id, report, suffix, case = seeded
    assert _persist(factory, scan_id, report) == case["findings"]

    expected = _expected_all(report)
    stored = _stored(factory, list(expected))
    assert set(stored) == set(expected)
    mismatches = {vid: (stored[vid], want) for vid, want in expected.items() if stored[vid] != want}
    assert mismatches == {}

    # By value too, so a wrong order cannot agree with a rule that shares it.
    for cve, score in case["pins"].items():
        assert stored[f"{cve}-{suffix}"][0] == score, cve
    assert sum(1 for s, _ in stored.values() if s is not None) == case["filled"]


def test_rescan_fills_rows_written_before_the_fix(
    factory: sessionmaker[Session], seeded: Seeded
) -> None:
    """Rows already in the catalog with NULL CVSS (everything persisted
    before this change) fill on the next scan or rematch."""
    scan_id, report, _, case = seeded
    _persist(factory, scan_id, report)
    expected = _expected_all(report)
    with factory() as session:
        session.execute(
            update(Vulnerability)
            .where(Vulnerability.external_id.in_(list(expected)))
            .values(cvss_score=None, cvss_vector=None)
        )
        session.commit()
    assert all(s is None for s, _ in _stored(factory, list(expected)).values())

    _persist(factory, scan_id, report)

    stored = _stored(factory, list(expected))
    assert stored == expected
    assert sum(1 for s, _ in stored.values() if s is not None) == case["filled"]


def test_payload_without_cvss_does_not_clear_a_stored_pair(
    factory: sessionmaker[Session], seeded: Seeded
) -> None:
    scan_id, report, _, case = seeded
    _persist(factory, scan_id, report)
    ids = list(_expected_all(report))
    before = _stored(factory, ids)
    assert sum(1 for s, _ in before.values() if s is not None) == case["filled"]

    stripped = copy.deepcopy(report)
    for vuln in _entries(stripped):
        vuln.pop("CVSS", None)
    _persist(factory, scan_id, stripped)

    assert _stored(factory, ids) == before


_OTHER_VECTOR = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L"


def _other_vendor_report(report: dict[str, Any]) -> dict[str, Any]:
    """The same CVEs as another team's scan would see them: a different
    vendor is the severity source and its rating differs from the stored
    one. Built per entry so every row that has a stored pair is offered a
    different one."""
    other = copy.deepcopy(report)
    for vuln in _entries(other):
        vuln["SeveritySource"] = "other-vendor"
        vuln["CVSS"] = {"other-vendor": {"V3Score": 1.1, "V3Vector": _OTHER_VECTOR}}
    return other


def _filled_where_empty(
    first: dict[str, tuple[Any, Any]], later: dict[str, tuple[Any, Any]]
) -> dict[str, tuple[Any, Any]]:
    return {vid: pair if pair[0] is not None else later[vid] for vid, pair in first.items()}


def _seed_other_project_scan(factory: sessionmaker[Session], scan_a: uuid.UUID) -> uuid.UUID:
    """A second project's scan over the same component versions."""
    scan_b = _seed_scan()
    with factory() as session:
        for sc in session.execute(
            select(ScanComponent).where(ScanComponent.scan_id == scan_a)
        ).scalars():
            session.add(
                ScanComponent(
                    scan_id=scan_b,
                    component_version_id=sc.component_version_id,
                    direct=True,
                    raw_data={},
                )
            )
        session.commit()
    return scan_b


def test_rescored_payload_does_not_replace_a_trivy_pair(
    factory: sessionmaker[Session], seeded: Seeded
) -> None:
    """A Trivy-sourced row keeps its pair; only an empty one is filled."""
    scan_id, report, _, case = seeded
    _persist(factory, scan_id, report)
    expected = _expected_all(report)

    other = _other_vendor_report(report)
    _persist(factory, scan_id, other)

    stored = _stored(factory, list(expected))
    assert stored == _filled_where_empty(expected, _expected_all(other))
    kept = {vid: stored[vid] for vid, want in expected.items() if want[0] is not None}
    assert len(kept) == case["filled"]
    assert all(kept[vid] == expected[vid] for vid in kept)


def test_catalog_pair_is_stable_across_teams_scanning_the_same_cves(
    factory: sessionmaker[Session], seeded: Seeded
) -> None:
    """Project A scans, project B scans the same CVEs with a different vendor
    rating, A rescans: the stored pair is the one A's first scan set."""
    scan_a, report, _, case = seeded
    expected = _expected_all(report)
    other = _other_vendor_report(report)
    # Non-vacuous: B's payload really offers a different pair on every row A filled.
    offered = _expected_all(other)
    assert all(offered[vid] != want for vid, want in expected.items() if want[0] is not None)

    _persist(factory, scan_a, report)
    scan_b = _seed_other_project_scan(factory, scan_a)
    assert _persist(factory, scan_b, other) == case["findings"]
    after_b = _stored(factory, list(expected))
    _persist(factory, scan_a, report)
    after_a = _stored(factory, list(expected))

    # Rows A left empty (no usable V3 rating) take B's pair; the rest keep A's.
    want = _filled_where_empty(expected, offered)
    assert after_b == want
    assert after_a == want
    assert {vid: after_a[vid] for vid in expected if expected[vid][0] is not None} == {
        vid: pair for vid, pair in expected.items() if pair[0] is not None
    }


def test_stale_row_takes_the_payload_pair(factory: sessionmaker[Session], seeded: Seeded) -> None:
    """A pre-Trivy row (``source`` not ``trivy``) is replaced, the same way
    the stale-refresh path replaces its severity and summary."""
    scan_id, report, _, _ = seeded
    _persist(factory, scan_id, report)
    expected = _expected_all(report)
    targets = [vid for vid, want in expected.items() if want[0] is not None]
    with factory() as session:
        session.execute(
            update(Vulnerability)
            .where(Vulnerability.external_id.in_(targets))
            .values(source="NVD", cvss_score=Decimal("1.1"), cvss_vector=_OTHER_VECTOR)
        )
        session.commit()

    _persist(factory, scan_id, report)

    assert _stored(factory, list(expected)) == expected


def test_existing_rows_are_updated_in_external_id_order(
    factory: sessionmaker[Session], seeded: Seeded
) -> None:
    """Existing catalog rows are written after the loop, sorted by
    ``external_id``, so concurrent scans take row locks in one order."""
    scan_id, report, _, case = seeded
    _persist(factory, scan_id, report)
    expected = _expected_all(report)
    with factory() as session:
        session.execute(
            update(Vulnerability)
            .where(Vulnerability.external_id.in_(list(expected)))
            .values(cvss_score=None, cvss_vector=None)
        )
        session.commit()

    report_order = [vid for vid in dict.fromkeys(v["VulnerabilityID"] for v in _entries(report))]
    with_pair = [vid for vid in report_order if expected[vid][0] is not None]
    assert with_pair != sorted(with_pair)  # the report order is not already sorted

    written: list[str] = []

    def _capture(
        conn: Any, cursor: Any, statement: str, params: Any, context: Any, many: bool
    ) -> None:
        if (
            statement.lstrip().upper().startswith("UPDATE VULNERABILITIES")
            and "cvss_score" in statement
        ):
            for row in params if many else [params]:
                written.append(row["b_external_id"])

    with factory() as session:
        engine = session.get_bind()
        event.listen(engine, "before_cursor_execute", _capture)
        try:
            persist_trivy_findings(session, scan_uuid=scan_id, trivy_report=report)
            session.commit()
        finally:
            event.remove(engine, "before_cursor_execute", _capture)

    assert written == sorted(with_pair)
    assert len(written) == case["filled"]
    assert _stored(factory, list(expected)) == expected


def test_container_path_fills_existing_rows(factory: sessionmaker[Session]) -> None:
    """The container persist stages and flushes the same way (its own call
    site of the shared upsert)."""
    from tasks.scan_container import _persist_trivy_report

    suffix = uuid.uuid4().hex[:8]
    report: dict[str, Any] = json.loads((FIXTURES / "alpine-3.19-image-report.json").read_text())
    for vuln in _entries(report):
        vuln["VulnerabilityID"] = f"{vuln['VulnerabilityID']}-{suffix}"
    expected = _expected_all(report)
    assert sum(1 for s, _ in expected.values() if s is not None) == 3

    with factory() as session:
        _persist_trivy_report(session, scan_uuid=_seed_scan("container", "queued"), report=report)
        session.commit()
    assert _stored(factory, list(expected)) == expected

    with factory() as session:
        session.execute(
            update(Vulnerability)
            .where(Vulnerability.external_id.in_(list(expected)))
            .values(cvss_score=None, cvss_vector=None)
        )
        session.commit()
    with factory() as session:
        _persist_trivy_report(session, scan_uuid=_seed_scan("container", "queued"), report=report)
        session.commit()
    assert _stored(factory, list(expected)) == expected
