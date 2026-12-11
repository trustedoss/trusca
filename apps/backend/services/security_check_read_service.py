# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Reads of the project-side security check API.

Callers have already authorized the project (:mod:`services.security_check_project_access`);
every query here still filters on ``project_id``, so a run or result id from
another project finds nothing.

The summary and the lists run a fixed number of queries whatever the number of
runs, results or rejections. The one exception is the upload key list, which
asks :func:`can_key_upload` per key: ``can_upload`` has to be the upload path's
own answer, not a second copy of its rules. The list is capped for that reason.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

import structlog
from sqlalchemy import String, and_, case, cast, func, literal, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import super_admin_group_filter
from core.config import devsecops_applied_window_days, group_cascade_enabled
from core.pagination import PageParams
from core.security import CurrentUser
from models import (
    APIKey,
    Project,
    ProjectSecurityCheckBaselineKey,
    ProjectSecurityCheckSetting,
    SecurityCheckResult,
    SecurityCheckRule,
    SecurityCheckRun,
    SecurityCheckUploadRejection,
    User,
)
from models.auth import Group
from models.scan import VULN_SEVERITY_VALUES
from models.security_check_vocab import CHECK_TYPE_VALUES, TRIGGER_VALUES
from schemas.security_check_read import (
    BaselineUnit,
    GateSummary,
    KeyUploadRejections,
    MaturityRead,
    NotApplicableDeclaration,
    ProjectSecuritySummary,
    RejectionCount,
    RuleCount,
    RunPage,
    SecurityCheckRunItem,
    SeverityCounts,
    UploadKeyItem,
    UploadKeyList,
)
from services.api_key_service import _can_view_key
from services.coverage_service import project_coverage
from services.group_service import group_scoped_subquery_predicate
from services.scan_service import normalize_ref
from services.security_check_access import can_key_upload
from services.security_check_files import (
    CleanedCopyMissing,
    CleanedCopyRejected,
    read_cleaned_copy,
)
from services.security_check_project_errors import (
    ApiKeyNotFound,
    DocumentFailedVerification,
    DocumentUnavailable,
    InvalidCursor,
    RunNotInProject,
)
from services.security_check_units import unit_counts_statement, unit_warnings

log = structlog.get_logger("security_check.read")

#: "Runs in the last 30 days" of the summary.
RECENT_RUN_DAYS = 30
#: Hour buckets that make up "the last 24 hours" of upload rejections.
REJECTION_WINDOW_HOURS = 24
UPLOAD_KEY_DEFAULT_LIMIT = 50
#: Verdict units listed per check in the summary; the count is not capped.
BASELINE_UNIT_LIMIT = 50
UPLOAD_KEY_MAX_LIMIT = 100


def _counts_of(run: SecurityCheckRun) -> SeverityCounts:
    return SeverityCounts(**{s: getattr(run, f"{s}_count") for s in VULN_SEVERITY_VALUES})


def run_item(run: SecurityCheckRun) -> SecurityCheckRunItem:
    return SecurityCheckRunItem(
        run_id=run.id,
        check_type=run.check_type,
        source=run.source,
        tool_name=run.tool_name,
        tool_version=run.tool_version,
        tool_family=run.tool_family,
        scan_target=run.scan_target,
        trigger=run.trigger,
        ref=run.ref,
        commit_sha=run.commit_sha,
        ci_run_url=run.ci_run_url,
        reported_outcome=run.reported_outcome,
        executed_at=run.executed_at,
        received_at=run.received_at,
        processing_status=run.processing_status,
        processing_error=run.processing_error,
        baseline_eligible=run.baseline_eligible,
        baseline_ineligible_reasons=list(run.baseline_ineligible_reasons),
        tool_execution_failed=run.tool_execution_failed,
        truncated=run.truncated,
        rules_listing=run.rules_listing,
        result_count=run.result_count,
        counts=_counts_of(run),
        tool_notification_count=run.tool_notification_count,
        has_document=run.document_path is not None,
    )


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


async def _runs_by_trigger(
    session: AsyncSession, project_id: uuid.UUID, since: datetime
) -> dict[str, dict[str, int]]:
    rows = await session.execute(
        select(SecurityCheckRun.check_type, SecurityCheckRun.trigger, func.count())
        .where(
            SecurityCheckRun.project_id == project_id,
            SecurityCheckRun.received_at >= since,
        )
        .group_by(SecurityCheckRun.check_type, SecurityCheckRun.trigger)
    )
    out = {c: dict.fromkeys(TRIGGER_VALUES, 0) for c in CHECK_TYPE_VALUES}
    for check_type, trigger, count in rows.all():
        out[check_type][trigger] = int(count)
    return out


async def _last_runs(
    session: AsyncSession, project_id: uuid.UUID
) -> dict[str, SecurityCheckRun]:
    rows = await session.execute(
        select(SecurityCheckRun)
        .where(SecurityCheckRun.project_id == project_id)
        .distinct(SecurityCheckRun.check_type)
        .order_by(
            SecurityCheckRun.check_type,
            SecurityCheckRun.received_at.desc(),
            SecurityCheckRun.id.desc(),
        )
    )
    return {run.check_type: run for run in rows.scalars()}


async def _tools(
    session: AsyncSession, project_id: uuid.UUID
) -> dict[str, tuple[str, str | None]]:
    rows = await session.execute(
        select(
            SecurityCheckRun.check_type,
            SecurityCheckRun.tool_name,
            SecurityCheckRun.tool_version,
        )
        .where(
            SecurityCheckRun.project_id == project_id,
            SecurityCheckRun.tool_name.is_not(None),
        )
        .distinct(SecurityCheckRun.check_type)
        .order_by(SecurityCheckRun.check_type, SecurityCheckRun.received_at.desc())
    )
    return {check_type: (name, version) for check_type, name, version in rows.all()}


async def _baseline_counts(
    session: AsyncSession, project_id: uuid.UUID
) -> dict[str, tuple[int, SeverityCounts, list[BaselineUnit]]]:
    """Per check: how many verdict units have a baseline run, the summed counts
    of the newest one of each, and which run that is (upload contract 5.3, order key
    ``(e, received_at, id)``). The commit rule of 5.3 belongs to the stage 2
    resolution and is not applied to a display total."""
    run = SecurityCheckRun
    order_time = case(
        (and_(run.executed_at.is_not(None), run.executed_at <= run.received_at), run.executed_at),
        else_=run.received_at,
    )
    columns = [getattr(run, f"{s}_count").label(f"{s}_count") for s in VULN_SEVERITY_VALUES]
    newest = (
        select(
            run.check_type,
            run.tool_family,
            run.scan_target,
            run.id.label("run_id"),
            run.ref,
            run.commit_sha,
            run.received_at,
            *columns,
        )
        .where(run.project_id == project_id, run.baseline_eligible.is_(True))
        .distinct(run.check_type, run.tool_family, run.scan_target)
        .order_by(
            run.check_type,
            run.tool_family,
            run.scan_target,
            order_time.desc(),
            run.received_at.desc(),
            run.id.desc(),
        )
        .subquery()
    )
    # Counts and sums are taken over every unit; only the listing is capped,
    # and the database caps it.
    whole = newest.c.check_type
    numbered = select(
        newest,
        func.count().over(partition_by=whole).label("unit_total"),
        *(
            func.sum(newest.c[f"{s}_count"]).over(partition_by=whole).label(f"{s}_total")
            for s in VULN_SEVERITY_VALUES
        ),
        func.row_number()
        .over(partition_by=whole, order_by=(newest.c.tool_family, newest.c.scan_target))
        .label("position"),
    ).subquery()
    rows = await session.execute(
        select(numbered)
        .where(numbered.c.position <= BASELINE_UNIT_LIMIT)
        .order_by(numbered.c.check_type, numbered.c.position)
    )
    out: dict[str, tuple[int, SeverityCounts, list[BaselineUnit]]] = {}
    for row in rows.mappings():
        check_type = row["check_type"]
        if check_type not in out:
            totals = SeverityCounts(
                **{s: int(row[f"{s}_total"] or 0) for s in VULN_SEVERITY_VALUES}
            )
            out[check_type] = (int(row["unit_total"]), totals, [])
        out[check_type][2].append(
            BaselineUnit(
                tool_family=row["tool_family"],
                scan_target=row["scan_target"],
                run_id=row["run_id"],
                ref=row["ref"],
                commit_sha=row["commit_sha"],
                received_at=row["received_at"],
            )
        )
    return out


async def _unit_warnings(
    session: AsyncSession, project_id: uuid.UUID, now: datetime
) -> dict[str, list[str]]:
    rows = await session.execute(unit_counts_statement(now, project_id))
    return {check_type: unit_warnings(active, new) for _, check_type, active, new in rows.all()}


async def _declarations(
    session: AsyncSession, project_id: uuid.UUID
) -> dict[str, NotApplicableDeclaration]:
    rows = await session.execute(
        select(ProjectSecurityCheckSetting, User.full_name)
        .outerjoin(User, User.id == ProjectSecurityCheckSetting.updated_by_user_id)
        .where(
            ProjectSecurityCheckSetting.project_id == project_id,
            ProjectSecurityCheckSetting.not_applicable.is_(True),
        )
    )
    return {
        setting.check_type: NotApplicableDeclaration(
            reason=setting.reason,
            declared_by_display_name=name,
            declared_at=setting.updated_at,
        )
        for setting, name in rows.all()
    }


async def project_summary(session: AsyncSession, project: Project) -> ProjectSecuritySummary:
    now = datetime.now(tz=UTC)
    gates, maturity = await project_coverage(session, project.id, now=now)
    triggers = await _runs_by_trigger(session, project.id, now - timedelta(days=RECENT_RUN_DAYS))
    last = await _last_runs(session, project.id)
    tools = await _tools(session, project.id)
    baseline = await _baseline_counts(session, project.id)
    warnings = await _unit_warnings(session, project.id, now)
    declared = await _declarations(session, project.id)
    key_rows = await session.execute(
        select(ProjectSecurityCheckBaselineKey.check_type, func.count())
        .where(
            ProjectSecurityCheckBaselineKey.project_id == project.id,
            ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
        )
        .group_by(ProjectSecurityCheckBaselineKey.check_type)
    )
    keys: dict[str, int] = {check_type: int(count) for check_type, count in key_rows.all()}

    summaries: list[GateSummary] = []
    for check_type in CHECK_TYPE_VALUES:
        coverage = gates[check_type]
        run = last.get(check_type)
        basis: Literal["baseline_runs", "last_run", "none"]
        if check_type in baseline:
            units, counts, unit_runs = baseline[check_type]
            basis = "baseline_runs"
        elif run is not None:
            units, counts, basis = 0, _counts_of(run), "last_run"
            unit_runs = []
        else:
            units, counts, basis = 0, SeverityCounts(), "none"
            unit_runs = []
        tool = tools.get(check_type)
        summaries.append(
            GateSummary(
                check_type=check_type,
                state=coverage.state,
                last_success_at=coverage.last_success_at,
                last_success_source=coverage.last_success_source,
                last_failure_at=coverage.last_failure_at,
                not_applicable=declared.get(check_type),
                tool_name=tool[0] if tool else None,
                tool_version=tool[1] if tool else None,
                last_run=run_item(run) if run is not None else None,
                runs_30d_by_trigger=triggers[check_type],
                counts=counts,
                counts_basis=basis,
                baseline_unit_count=units,
                baseline_units=unit_runs,
                baseline_unit_warnings=warnings.get(check_type, []),
                baseline_key_count=keys.get(check_type, 0),
            )
        )
    return ProjectSecuritySummary(
        project_id=project.id,
        generated_at=now,
        applied_window_days=devsecops_applied_window_days(),
        maturity=MaturityRead(
            level=maturity.level,
            missing_for_next_level=list(maturity.missing_for_next_level),
            not_applicable_in_level=list(maturity.not_applicable_in_level),
            next_level_decided=maturity.next_level_decided,
        ),
        gates=summaries,
    )


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------


def encode_cursor(received_at: datetime, run_id: uuid.UUID) -> str:
    raw = json.dumps([received_at.isoformat(), str(run_id)]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        parts = json.loads(raw)
        if not (
            isinstance(parts, list) and len(parts) == 2 and all(isinstance(p, str) for p in parts)
        ):
            raise InvalidCursor()
        moment = datetime.fromisoformat(parts[0])
        if moment.tzinfo is None:
            raise InvalidCursor()
        # The driver converts to UTC; a time at the edge of the range overflows there.
        return moment.astimezone(UTC), uuid.UUID(parts[1])
    except (binascii.Error, ValueError, OverflowError, RecursionError):
        raise InvalidCursor() from None


async def list_runs(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    limit: int,
    cursor: str | None = None,
    check_type: str | None = None,
    ref: str | None = None,
    trigger: str | None = None,
    baseline_eligible: bool | None = None,
) -> RunPage:
    run = SecurityCheckRun
    query = select(run).where(run.project_id == project_id)
    if check_type is not None:
        query = query.where(run.check_type == check_type)
    if ref is not None:
        query = query.where(run.ref == normalize_ref(ref))
    if trigger is not None:
        query = query.where(run.trigger == trigger)
    if baseline_eligible is not None:
        # ``false`` includes runs that are not decided yet: they are not evidence.
        query = query.where(
            run.baseline_eligible.is_(True)
            if baseline_eligible
            else run.baseline_eligible.is_not(True)
        )
    if cursor is not None:
        moment, run_id = decode_cursor(cursor)
        query = query.where(
            tuple_(run.received_at, run.id) < tuple_(literal(moment), literal(run_id))
        )
    rows = list(
        (
            await session.execute(
                query.order_by(run.received_at.desc(), run.id.desc()).limit(limit + 1)
            )
        ).scalars()
    )
    page = rows[:limit]
    next_cursor = encode_cursor(page[-1].received_at, page[-1].id) if len(rows) > limit else None
    return RunPage(items=[run_item(r) for r in page], next_cursor=next_cursor)


async def _run_of_project(
    session: AsyncSession, project_id: uuid.UUID, run_id: uuid.UUID
) -> SecurityCheckRun:
    run = (
        await session.execute(
            select(SecurityCheckRun).where(
                SecurityCheckRun.id == run_id, SecurityCheckRun.project_id == project_id
            )
        )
    ).scalar_one_or_none()
    if run is None:
        raise RunNotInProject()
    return run


# ---------------------------------------------------------------------------
# Rule counts
# ---------------------------------------------------------------------------


async def rule_counts(
    session: AsyncSession, project_id: uuid.UUID, run_id: uuid.UUID, params: PageParams
) -> tuple[list[RuleCount], int]:
    """Counts by rule in one run, worst severities first. Two queries for the
    page and one for the total; no query per rule."""
    await _run_of_project(session, project_id, run_id)
    result = SecurityCheckResult
    mine = and_(result.run_id == run_id, result.project_id == project_id)
    severity = cast(result.severity, String)
    by_severity = [
        func.count()
        .filter(severity == s, result.tool_suppressed.is_(False))
        .label(f"{s}_count")
        for s in VULN_SEVERITY_VALUES
    ]
    # Worst first: more criticals, then more highs, and so on.
    ordering = [
        by_severity[VULN_SEVERITY_VALUES.index(s)].desc()
        for s in ("critical", "high", "medium", "low", "info", "unknown")
    ]
    rows = (
        await session.execute(
            select(
                result.rule_id,
                func.count().label("result_count"),
                func.sum(result.occurrence_count).label("occurrence_total"),
                func.count().filter(result.tool_suppressed.is_(True)).label("suppressed"),
                *by_severity,
            )
            .where(mine)
            .group_by(result.rule_id)
            .order_by(*ordering, result.rule_id)
            .limit(params.limit)
            .offset(params.offset)
        )
    ).all()
    total = int(
        (
            await session.execute(select(func.count(result.rule_id.distinct())).where(mine))
        ).scalar_one()
    )
    info: dict[str, tuple[str | None, str | None, list[str]]] = {}
    if rows:
        rule = SecurityCheckRule
        described = await session.execute(
            select(result.rule_id, rule.description, rule.help_uri, rule.tags)
            .join(rule, and_(rule.id == result.rule_info_id, rule.project_id == project_id))
            .where(mine, result.rule_id.in_([r.rule_id for r in rows]))
            .distinct(result.rule_id)
            .order_by(result.rule_id)
        )
        info = {rule_id: (d, h, list(t)) for rule_id, d, h, t in described.all()}
    items = []
    for row in rows:
        description, help_uri, tags = info.get(row.rule_id, (None, None, []))
        items.append(
            RuleCount(
                rule_id=row.rule_id,
                result_count=int(row.result_count),
                occurrence_total=int(row.occurrence_total),
                suppressed_count=int(row.suppressed),
                counts=SeverityCounts(
                    **{s: int(getattr(row, f"{s}_count")) for s in VULN_SEVERITY_VALUES}
                ),
                description=description,
                help_uri=help_uri,
                tags=tags,
            )
        )
    return items, total


# ---------------------------------------------------------------------------
# Cleaned document
# ---------------------------------------------------------------------------


async def cleaned_document(
    session: AsyncSession, project_id: uuid.UUID, run_id: uuid.UUID
) -> tuple[SecurityCheckRun, bytes]:
    """The verified gzip bytes of a run's cleaned copy.

    Only :func:`read_cleaned_copy` opens the file: it follows no link, requires
    the path the run row should have and compares the stored SHA-256.
    """
    run = await _run_of_project(session, project_id, run_id)
    if run.document_path is None:
        raise DocumentUnavailable()
    try:
        data = await asyncio.to_thread(
            read_cleaned_copy,
            run.project_id,
            run.id,
            document_path=run.document_path,
            sha256=run.cleaned_document_sha256,
        )
    except CleanedCopyMissing:
        log.error("security_check.document.missing", run_id=str(run_id))
        raise DocumentUnavailable("the stored copy of this run is missing") from None
    except CleanedCopyRejected:
        log.error("security_check.document.rejected", run_id=str(run_id))
        raise DocumentFailedVerification() from None
    return run, data


# ---------------------------------------------------------------------------
# Upload keys and rejections
# ---------------------------------------------------------------------------


def _rejection_cutoff(now: datetime) -> datetime:
    hour = now.replace(minute=0, second=0, microsecond=0)
    return hour - timedelta(hours=REJECTION_WINDOW_HOURS - 1)


async def _rejections(
    session: AsyncSession,
    api_key_ids: list[uuid.UUID],
    *,
    project_id: uuid.UUID | None = None,
) -> dict[uuid.UUID, list[RejectionCount]]:
    """Refusals of these keys in the window, by status and problem type.

    With ``project_id`` only the ones recorded against that project: the
    refusals that name no project (401, read-only 403, hidden 404) are shown
    on the key's own screen and nowhere else.
    """
    if not api_key_ids:
        return {}
    table = SecurityCheckUploadRejection
    query = (
        select(
            table.api_key_id,
            table.status_code,
            table.problem_type,
            func.sum(table.rejected_count),
            func.max(table.last_rejected_at),
        )
        .where(
            table.api_key_id.in_(api_key_ids),
            table.bucket_start >= _rejection_cutoff(datetime.now(tz=UTC)),
        )
        .group_by(table.api_key_id, table.status_code, table.problem_type)
        .order_by(func.max(table.last_rejected_at).desc(), table.status_code, table.problem_type)
    )
    if project_id is not None:
        query = query.where(table.project_id == project_id)
    out: dict[uuid.UUID, list[RejectionCount]] = {}
    for key_id, status_code, problem_type, count, last in (await session.execute(query)).all():
        out.setdefault(key_id, []).append(
            RejectionCount(
                status_code=status_code,
                problem_type=problem_type,
                count=int(count),
                last_rejected_at=last,
            )
        )
    return out


async def list_upload_keys(
    session: AsyncSession, actor: CurrentUser, project: Project, *, limit: int
) -> UploadKeyList:
    """Keys that could name this project and that the actor may see.

    Visibility is the key list's own (``/v1/api-keys``), so this opens nothing
    that list does not.
    """
    teams = [project.team_id]
    if group_cascade_enabled():
        path = (
            await session.execute(select(Group.path).where(Group.id == project.team_id))
        ).scalar_one_or_none()
        teams += list(path or [])
    super_reach = super_admin_group_filter(actor, APIKey.team_id)
    visible = or_(
        APIKey.created_by_user_id == actor.id,
        group_scoped_subquery_predicate(APIKey.team_id, actor.team_ids),
        *([super_reach] if super_reach is not None else []),
    )
    reaches = or_(
        APIKey.scope == "org",
        and_(APIKey.scope == "team", APIKey.team_id.in_(teams)),
        and_(APIKey.scope == "project", APIKey.project_id == project.id),
    )
    rows = (
        await session.execute(
            select(APIKey, User.is_service_account)
            .outerjoin(User, User.id == APIKey.created_by_user_id)
            .where(APIKey.revoked_at.is_(None), visible, reaches)
            .order_by(APIKey.created_at.desc(), APIKey.id.desc())
            .limit(limit + 1)
        )
    ).all()
    shown = rows[:limit]
    ids = [key.id for key, _ in shown]
    designated: dict[uuid.UUID, list[str]] = {}
    if ids:
        for key_id, check_type in (
            await session.execute(
                select(
                    ProjectSecurityCheckBaselineKey.api_key_id,
                    ProjectSecurityCheckBaselineKey.check_type,
                )
                .where(
                    ProjectSecurityCheckBaselineKey.project_id == project.id,
                    ProjectSecurityCheckBaselineKey.api_key_id.in_(ids),
                    ProjectSecurityCheckBaselineKey.revoked_at.is_(None),
                )
                .order_by(ProjectSecurityCheckBaselineKey.check_type)
            )
        ).all():
            designated.setdefault(key_id, []).append(check_type)
    rejections = await _rejections(session, ids, project_id=project.id)
    items = []
    for key, is_service_account in shown:
        items.append(
            UploadKeyItem(
                id=key.id,
                key_prefix=key.key_prefix,
                name=key.name,
                scope=key.scope,
                permission_breadth=key.permission_breadth,
                team_id=key.team_id,
                project_id=key.project_id,
                expires_at=key.expires_at,
                created_at=key.created_at,
                issuer_is_service_account=bool(is_service_account),
                can_upload=await can_key_upload(session, key, project.id),
                baseline_check_types=designated.get(key.id, []),
                rejections_24h=rejections.get(key.id, []),
            )
        )
    return UploadKeyList(items=items, limit=limit, truncated=len(rows) > limit)


async def designations_of_keys(
    session: AsyncSession, actor: CurrentUser, api_key_ids: list[uuid.UUID]
) -> dict[uuid.UUID, list[tuple[uuid.UUID, str, str]]]:
    """``(project_id, project_name, check_type)`` of the active designations of
    these keys. A project the actor cannot see is left out: seeing a key (an
    org key's issuer, say) is not seeing every project it was designated on."""
    if not api_key_ids:
        return {}
    super_reach = super_admin_group_filter(actor, Project.team_id)
    visible = or_(
        group_scoped_subquery_predicate(Project.team_id, actor.team_ids),
        *([super_reach] if super_reach is not None else []),
    )
    designation = ProjectSecurityCheckBaselineKey
    rows = await session.execute(
        select(designation.api_key_id, Project.id, Project.name, designation.check_type)
        .join(Project, Project.id == designation.project_id)
        .where(designation.api_key_id.in_(api_key_ids), designation.revoked_at.is_(None), visible)
        .order_by(Project.name, Project.id, designation.check_type)
    )
    out: dict[uuid.UUID, list[tuple[uuid.UUID, str, str]]] = {}
    for key_id, project_id, name, check_type in rows.all():
        out.setdefault(key_id, []).append((project_id, name, check_type))
    return out


async def key_upload_rejections(
    session: AsyncSession, actor: CurrentUser, api_key_id: uuid.UUID
) -> KeyUploadRejections:
    """Everything refused for one key in the window, for whoever may see the key.

    The project is not part of the answer: a refusal counted for the hidden 404
    records none, and one that does must not name a project to a person who can
    see the key but not the project.
    """
    key = (
        await session.execute(select(APIKey).where(APIKey.id == api_key_id))
    ).scalar_one_or_none()
    if key is None or not await _can_view_key(session, actor, key):
        log.warning("security_check.rejections.key_not_visible", actor_id=str(actor.id))
        raise ApiKeyNotFound()
    items = (await _rejections(session, [key.id])).get(key.id, [])
    return KeyUploadRejections(
        api_key_id=key.id,
        window_hours=REJECTION_WINDOW_HOURS,
        total=sum(item.count for item in items),
        items=items,
    )


__all__ = [
    "RECENT_RUN_DAYS",
    "REJECTION_WINDOW_HOURS",
    "UPLOAD_KEY_DEFAULT_LIMIT",
    "UPLOAD_KEY_MAX_LIMIT",
    "cleaned_document",
    "decode_cursor",
    "designations_of_keys",
    "encode_cursor",
    "key_upload_rejections",
    "list_runs",
    "list_upload_keys",
    "project_summary",
    "rule_counts",
    "run_item",
]
