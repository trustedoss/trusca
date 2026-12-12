# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security check runs for seeded projects, made by the upload's own functions.

``seed_demo`` and ``seed_e2e_user --with-security-checks`` give their projects
DevSecOps history with this module, so the project tab, the company-wide
matrix and the evidence screen have something to show on a demo or a visual
test stack. Nothing here writes a run row by hand:

1. A seeded succeeded scan gets its ``sca`` run from
   :func:`services.security_check_self_scan.record_self_scan_run`, the link a
   scan that really ran goes through.
2. "Not applicable" declarations go through
   :func:`services.security_check_settings_service.set_applicability`, and an
   evidence key through ``issue_api_key`` and ``designate``.
3. Each run is a recorded tool output from ``tests/fixtures/sarif`` (provenance
   in that folder's README), validated with ``validate_upload_fields``, read
   through ``DocumentSink``, authorized with ``authorize_upload``, accepted
   with ``accept_upload`` and processed by the ingest task body
   (``tasks.security_check_ingest.run_ingest``) in this process.

The one step a real upload does not take: between acceptance and processing
the run's ``received_at`` and ``executed_at`` are moved back by the run's age,
by the database's clock. Covered, stale and failed depend on how old the
newest success is (``DEVSECOPS_APPLIED_WINDOW_DAYS``), so a seed made of runs
received at seed time would show every check as covered. Runs are processed
oldest first, as they would have arrived.

A run that fails on purpose is a CI job that merged two tools' outputs into
one document. The normalizer refuses it (``multiple_tool_families``), which is
the failure such a job really gets.

Idempotent: every run carries a ``run_key``, so seeding again replays the
accepted runs instead of adding new ones, and the declarations, the key and
its designations are looked up before they are made. Ages are relative to the
first seed.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from core.security import CurrentUser
    from models import Project

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "sarif"

# Recorded outputs (tests/fixtures/sarif/README.md).
GITLEAKS_PR = "gitleaks-8.30.1_git_pr-branch.sarif"
GITLEAKS_SQUASH = "gitleaks-8.30.1_git_main-after-squash.sarif"
GITLEAKS_SHIFT = "gitleaks-8.30.1_git_main-line-shift.sarif"
GITLEAKS_SWAP = "gitleaks-8.30.1_git_main-value-swap.sarif"
GITLEAKS_DIR = "gitleaks-8.30.1_dir_main-line-shift.sarif"
SEMGREP = "semgrep-1.187.0_p-python_base.sarif"
SEMGREP_SHIFT = "semgrep-1.187.0_p-python_line-shift.sarif"
SEMGREP_PARSE_ERROR = "semgrep-1.187.0_p-python_parse-error.sarif"
CHECKOV = "checkov-3.4.11_terraform_base.sarif"
CHECKOV_SHIFT = "checkov-3.4.11_terraform_line-shift.sarif"
TRIVY_IMAGE = "trivy-0.76.1_image_default-scanners_direct.trimmed.sarif"
GRYPE_IMAGE = "grype-0.121.0_image_nofilter.trimmed.sarif"
GRYPE_DIR = "grype-0.121.0_dir_samples_by-cve.sarif"
ZAP = "zap-2.17.0_af-sarif-json_baseline.sarif.json"

#: Name of the project key the seed designates as an evidence key.
EVIDENCE_KEY_NAME = "CI evidence upload"
EVIDENCE_KEY_NOTE = "Default branch pipeline, protected CI variable."
SEED_REF = "refs/heads/main"


@dataclass(frozen=True)
class SeedRun:
    """One upload. Two or more ``documents`` are merged into one SARIF file,
    which the normalizer refuses, so ``expect`` is then ``failed``."""

    check_type: str
    documents: tuple[str, ...]
    days_ago: float
    trigger: str = "push"
    reported_outcome: str = "passed"
    evidence_key: bool = False

    @property
    def expect(self) -> str:
        return "failed" if len(self.documents) > 1 else "completed"


@dataclass(frozen=True)
class SeedProject:
    """What one project gets. ``not_applicable`` maps a check to its reason;
    ``evidence_checks`` are the checks the evidence key is designated for."""

    runs: tuple[SeedRun, ...] = ()
    not_applicable: Mapping[str, str] = field(default_factory=dict)
    evidence_checks: tuple[str, ...] = ()
    self_scan: bool = True


@dataclass
class SeedReport:
    """Counts for the seed's summary line."""

    runs_created: int = 0
    runs_replayed: int = 0
    runs_failed: int = 0
    self_scan_runs: int = 0
    not_applicable: int = 0
    designations: int = 0
    by_project: dict[str, list[str]] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "runs_created": self.runs_created,
            "runs_replayed": self.runs_replayed,
            "runs_failed": self.runs_failed,
            "self_scan_runs": self.self_scan_runs,
            "not_applicable": self.not_applicable,
            "designations": self.designations,
        }


#: What ``seed_e2e_user --with-security-checks`` gives its first two projects,
#: for the visual and accessibility gates: between them every state the matrix
#: draws (covered, stale, failed, never, not applicable) and both a level 3
#: with a declaration and a level 2.
E2E_SECURITY_CHECKS: tuple[SeedProject, ...] = (
    SeedProject(
        runs=(
            SeedRun("secret_detection", (GITLEAKS_SQUASH,), 2),
            SeedRun("sast", (SEMGREP,), 3),
            SeedRun("container", (TRIVY_IMAGE,), 2),
            SeedRun("dast", (ZAP,), 4, trigger="schedule"),
        ),
        not_applicable={"iac": "No infrastructure code in this repository."},
    ),
    SeedProject(
        runs=(
            SeedRun("secret_detection", (GITLEAKS_SHIFT,), 1),
            SeedRun("sast", (SEMGREP,), 10),
            SeedRun("sast", (SEMGREP_SHIFT, CHECKOV), 1, reported_outcome="failed"),
            SeedRun("container", (GRYPE_IMAGE,), 40),
        ),
    ),
)


def fixtures_available(plans: Iterable[SeedProject]) -> bool:
    """Whether every document the plan names is on disk. An image built
    without ``tests/`` has none, and the caller then skips this part."""
    names = {name for project in plans for run in project.runs for name in run.documents}
    return all((FIXTURES_DIR / name).is_file() for name in names)


def storage_writable() -> bool:
    """Whether the upload storage (``SECURITY_CHECK_STORAGE_PATH``) can be
    written here. The default path is not writable without its volume, as on
    a test runner, and every upload would then be refused."""
    from services.security_check_files import incoming_directory

    directory = incoming_directory()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False
    return os.access(directory, os.W_OK)


def document_bytes(names: tuple[str, ...]) -> bytes:
    """The recorded file unchanged, or several merged into one document."""
    if len(names) == 1:
        return (FIXTURES_DIR / names[0]).read_bytes()
    loaded = [json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8")) for name in names]
    merged = {
        "$schema": loaded[0].get("$schema"),
        "version": loaded[0]["version"],
        "runs": [run for document in loaded for run in document["runs"]],
    }
    return json.dumps(merged).encode("utf-8")


async def current_user(session: AsyncSession, user_id: uuid.UUID) -> CurrentUser:
    """The principal the request path would build for this user."""
    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from core.security import CurrentUser, highest_role
    from models import User

    user = (
        await session.execute(
            select(User).where(User.id == user_id).options(selectinload(User.memberships))
        )
    ).scalar_one()
    memberships = list(user.memberships)
    return CurrentUser(
        id=user.id,
        email=user.email,
        role=highest_role([m.role for m in memberships], is_superuser=bool(user.is_superuser)),
        team_ids=[m.team_id for m in memberships],
        team_roles={m.team_id: m.role for m in memberships},
        is_active=bool(user.is_active),
        is_superuser=bool(user.is_superuser),
    )


async def _record_self_scan(session: AsyncSession, project: Project) -> int:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from models import Scan
    from services.security_check_self_scan import record_self_scan_run

    scans = (
        (
            await session.execute(
                select(Scan).where(
                    Scan.project_id == project.id,
                    Scan.status == "succeeded",
                    Scan.kind.in_(("source", "sbom", "container")),
                )
            )
        )
        .scalars()
        .all()
    )

    def record(sync: Session) -> int:
        return sum(1 for scan in scans if record_self_scan_run(sync, scan))

    written = await session.run_sync(record)
    await session.commit()
    return written


async def _declare(
    session: AsyncSession, actor: CurrentUser, project: Project, reasons: Mapping[str, str]
) -> int:
    from models import ProjectSecurityCheckSetting
    from schemas.security_check_read import SecurityCheckSettingUpdate
    from services.security_check_settings_service import set_applicability

    made = 0
    for check_type, reason in reasons.items():
        row = await session.get(ProjectSecurityCheckSetting, (project.id, check_type))
        if row is not None and row.not_applicable:
            continue
        await set_applicability(
            session,
            actor,
            project,
            check_type,
            SecurityCheckSettingUpdate(not_applicable=True, reason=reason),
        )
        made += 1
    return made


async def _evidence_key(
    session: AsyncSession, actor: CurrentUser, project: Project, checks: tuple[str, ...]
) -> tuple[Any, int]:
    """The project's evidence key, designated for ``checks``."""
    from sqlalchemy import select

    from models import APIKey, ProjectSecurityCheckBaselineKey
    from schemas.security_check_read import BaselineKeyCreate
    from services.api_key_service import issue_api_key
    from services.security_check_baseline_service import designate

    key = (
        await session.execute(
            select(APIKey).where(
                APIKey.project_id == project.id,
                APIKey.name == EVIDENCE_KEY_NAME,
                APIKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if key is None:
        # The plaintext is dropped: nothing uses the key from outside.
        key, _plaintext = await issue_api_key(
            session,
            actor,
            name=EVIDENCE_KEY_NAME,
            scope="project",
            team_id=None,
            project_id=project.id,
            permission_breadth="read_write",
        )
    designated = 0
    for check_type in checks:
        active = (
            await session.execute(
                select(ProjectSecurityCheckBaselineKey.id).where(
                    ProjectSecurityCheckBaselineKey.project_id == project.id,
                    ProjectSecurityCheckBaselineKey.check_type == check_type,
                    ProjectSecurityCheckBaselineKey.api_key_id == key.id,
                    ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if active is not None:
            continue
        await designate(
            session,
            actor,
            project,
            check_type,
            BaselineKeyCreate(
                api_key_id=key.id,
                declared_default_branch=True,
                declared_full_scope=True,
                declared_unfiltered=True,
                declaration_note=EVIDENCE_KEY_NOTE,
            ),
        )
        designated += 1
    return key, designated


def _commit_sha(run_key: str) -> str:
    return hashlib.sha256(run_key.encode("utf-8")).hexdigest()[:40]


async def _upload(
    session: AsyncSession,
    uploader: Any,
    project: Project,
    run: SeedRun,
    run_key: str,
) -> tuple[uuid.UUID, str, bool]:
    """Accept one run, backdate it, process it. Returns its id, final status
    and whether it was already there."""
    from sqlalchemy import text

    from core.config import security_check_document_max_bytes
    from services.security_check_access import authorize_upload
    from services.security_check_fields import validate_upload_fields
    from services.security_check_multipart import DocumentSink, ParsedUpload
    from services.security_check_upload_service import accept_upload
    from tasks.security_check_ingest import run_ingest

    fields = validate_upload_fields(
        {
            "check_type": run.check_type,
            "trigger": run.trigger,
            "reported_outcome": run.reported_outcome,
            "run_key": run_key,
            "ref": SEED_REF,
            "commit_sha": _commit_sha(run_key),
        }
    )
    sink = DocumentSink(security_check_document_max_bytes())
    sink.write(document_bytes(run.documents))
    upload = ParsedUpload(fields=fields, document=sink.finish(), ignored_fields=())
    access = await authorize_upload(session, uploader, project.id)
    outcome = await accept_upload(session, access, upload)
    run_id = outcome.run.id
    if not outcome.replayed:
        await session.execute(
            text(
                "UPDATE security_check_runs "
                "SET received_at = now() - make_interval(secs => :age), "
                "executed_at = now() - make_interval(secs => :age + 360) "
                "WHERE id = :id"
            ),
            {"age": run.days_ago * 86400, "id": run_id},
        )
        await session.commit()
    status = outcome.run.processing_status
    if status in ("queued", "processing"):
        result = await asyncio.to_thread(run_ingest, run_id)
        status = str(result.get("status"))
    return run_id, status, outcome.replayed


async def seed_project_checks(
    session: AsyncSession,
    project: Project,
    actor_user_id: uuid.UUID,
    plan: SeedProject,
    report: SeedReport,
    *,
    run_key_prefix: str,
) -> None:
    """Give ``project`` the runs, declarations and evidence key of ``plan``.

    ``actor_user_id`` uploads the JWT runs and makes the declarations; it must
    be a member of the project's group (group admin for the evidence key).
    Raises ``RuntimeError`` when a run does not end as the plan says.
    """
    from services.security_check_access import Uploader, uploader_for_key

    lines = report.by_project.setdefault(project.slug, [])
    if plan.self_scan:
        report.self_scan_runs += await _record_self_scan(session, project)
    actor = await current_user(session, actor_user_id)
    report.not_applicable += await _declare(session, actor, project, plan.not_applicable)
    key_uploader = None
    if plan.evidence_checks:
        key, designated = await _evidence_key(session, actor, project, plan.evidence_checks)
        report.designations += designated
        key_uploader = await uploader_for_key(session, key)
        if key_uploader is None:
            raise RuntimeError(f"{project.slug}: the evidence key cannot upload")
    jwt_uploader = Uploader(user=actor)

    ordered = sorted(enumerate(plan.runs), key=lambda item: -item[1].days_ago)
    for index, run in ordered:
        uploader = key_uploader if run.evidence_key else jwt_uploader
        if uploader is None:
            raise RuntimeError(f"{project.slug}: run {index} needs the evidence key")
        run_key = f"{run_key_prefix}:{project.slug}:{run.check_type}:{index}"
        _run_id, status, replayed = await _upload(session, uploader, project, run, run_key)
        if status != run.expect:
            raise RuntimeError(
                f"{project.slug}: the {run.check_type} run {index} ended {status}, "
                f"expected {run.expect}"
            )
        if replayed:
            report.runs_replayed += 1
        else:
            report.runs_created += 1
        if status == "failed":
            report.runs_failed += 1
        lines.append(f"{run.check_type}:{status}:{run.days_ago:g}d")


__all__ = [
    "E2E_SECURITY_CHECKS",
    "EVIDENCE_KEY_NAME",
    "FIXTURES_DIR",
    "SeedProject",
    "SeedReport",
    "SeedRun",
    "current_user",
    "document_bytes",
    "fixtures_available",
    "seed_project_checks",
    "storage_writable",
]
