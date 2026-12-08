"""The upload boundary under hostile or careless callers, against real services.

Per-uploader ``run_key``, credentials in ``scan_target``, the budget on
rejection recording, bounds on time, concurrency, disk and backlog, and what a
rejection counter may name after access changes.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

import api.v1.security_checks as api_module
import services.scan_service as scan_service
import services.security_check_capacity as capacity
import services.security_check_rejections as rejections_module
import services.security_check_upload_service as upload_service
from models import APIKey, AuditLog, SecurityCheckRun, User
from services.security_check_access import assess_baseline
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)
from tests._security_check_upload import (
    PROBLEMS,
    SARIF,
    BodyProbe,
    build_body,
    designate,
    isolate_limit_counters,
    issue_key,
    jwt_for,
    post_upload,
    principal_id_of,
    rejections_of,
    runs_of,
    seed_run,
    update_row,
    upload_client,
    wait_for_room_in_the_hour,
)

pytestmark = pytest.mark.integration

OTHER_SARIF = SARIF.replace(b'"t"', b'"u"')
THIRD_SARIF = SARIF.replace(b'"t"', b'"v"')
SECRET = "S3cr3tT0ken9f2c"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def dispatched(monkeypatch: pytest.MonkeyPatch) -> list[tuple[Any, str]]:
    """What the route publishes, captured. The real publish is exercised in
    ``test_security_check_dispatch``; here it would only leave messages behind."""
    sent: list[tuple[Any, str]] = []

    def capture(run_id: Any, task_id: str) -> bool:
        sent.append((run_id, task_id))
        return True

    monkeypatch.setattr(api_module, "enqueue_security_check_ingest", capture)
    return sent


@pytest.fixture(autouse=True)
def _workspace_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "100")
    return tmp_path


@pytest.fixture
async def one_hour_bucket(db_factory: async_sessionmaker[Any]) -> None:
    """For tests that expect several refusals to land in ONE counter row."""
    await wait_for_room_in_the_hour(db_factory)


@pytest.fixture
def private_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """For tests that expect a budget to stay spent."""
    isolate_limit_counters(monkeypatch)


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    async with upload_client() as (instance, _app):
        yield instance


@dataclass
class World:
    team: Any
    project: Any
    other_project: Any
    developer: User
    second: User
    admin: User
    viewer: User


@pytest.fixture
async def world(db_factory: async_sessionmaker[Any]) -> World:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        project = await make_project(session, team=team)
        other_project = await make_project(session, team=team)
        people = {}
        for name, role in (
            ("developer", "developer"),
            ("second", "developer"),
            ("admin", "group_admin"),
            ("viewer", "viewer"),
        ):
            user = await make_user(session)
            await make_membership(session, user=user, team=team, role=role)
            people[name] = user
    return World(team=team, project=project, other_project=other_project, **people)


async def _credential(factory: async_sessionmaker[Any], world: World, name: str) -> str:
    if name == "jwt":
        return jwt_for(world.developer)
    if name == "other-jwt":
        return jwt_for(world.second)
    _, token = await issue_key(factory, issuer=world.developer, project_id=world.project.id)
    return token


def _files(workspace: Path) -> list[Path]:
    directory = workspace / "security-checks" / "incoming"
    return sorted(directory.glob("*")) if directory.exists() else []


async def _all_audit_text(factory: async_sessionmaker[Any], run_id: str) -> str:
    async with factory() as session:
        rows = await session.execute(select(AuditLog.diff).where(AuditLog.target_id == run_id))
        return json.dumps([diff for (diff,) in rows])


# ---------------------------------------------------------------------------
# H-1: a run_key belongs to whoever uploads under it
# ---------------------------------------------------------------------------

PAIRS = [
    ("jwt", "key"),
    ("key", "jwt"),
    ("key", "second-key"),
    ("second-key", "key"),
    ("jwt", "other-jwt"),
    ("other-jwt", "jwt"),
]


@pytest.mark.parametrize("same_document", [True, False], ids=["same-doc", "other-doc"])
@pytest.mark.parametrize(("first", "second"), PAIRS)
async def test_one_uploaders_run_key_neither_blocks_nor_answers_another(
    client, db_factory, world, _workspace_dir, first, second, same_document
) -> None:
    first_token = await _credential(db_factory, world, first)
    second_token = await _credential(db_factory, world, second)
    fields = {"check_type": "sast", "run_key": "predictable"}
    second_document = SARIF if same_document else OTHER_SARIF

    claimed = await post_upload(client, world.project.id, first_token, fields=fields)
    mine = await post_upload(
        client, world.project.id, second_token, fields=fields, document=second_document
    )

    assert (claimed.status_code, mine.status_code) == (202, 202), mine.text
    ids = [claimed.json()["run_id"], mine.json()["run_id"]]
    assert ids[0] != ids[1] and mine.json()["replayed"] is False
    runs = {str(run.id): run for run in await runs_of(db_factory, world.project.id)}
    assert runs[ids[1]].document_sha256 == hashlib.sha256(second_document).hexdigest()
    for run_id, token in zip(ids, (first_token, second_token), strict=True):
        assert runs[run_id].run_key_principal == await principal_id_of(db_factory, token)
    assert len(_files(_workspace_dir)) == 2

    # Idempotency and the conflict still hold for each, against its own run.
    for run_id, token, document in (
        (ids[0], first_token, SARIF),
        (ids[1], second_token, second_document),
    ):
        again = await post_upload(client, world.project.id, token, fields=fields, document=document)
        changed = await post_upload(
            client, world.project.id, token, fields=fields, document=THIRD_SARIF
        )
        assert (again.status_code, again.json()["run_id"]) == (200, run_id)
        assert changed.status_code == 409, changed.text
        assert changed.json()["run_id"] == run_id
    assert len(await runs_of(db_factory, world.project.id)) == 2


@pytest.mark.parametrize("same_document", [True, False])
async def test_claiming_a_baseline_jobs_run_key_first_gains_nothing(
    client, db_factory, world, same_document
) -> None:
    """A pull request job uses the predictable key before the baseline job."""
    _, pr_token = await issue_key(db_factory, issuer=world.developer, project_id=world.project.id)
    baseline_id, baseline_token = await issue_key(
        db_factory, issuer=world.admin, project_id=world.project.id
    )
    await designate(db_factory, project_id=world.project.id, api_key_id=baseline_id)
    fields = {"check_type": "sast", "run_key": "1234-1-all-sast"}
    await post_upload(
        client,
        world.project.id,
        pr_token,
        fields={**fields, "trigger": "pull_request"},
        document=SARIF if same_document else OTHER_SARIF,
    )

    response = await post_upload(
        client, world.project.id, baseline_token, fields={**fields, "trigger": "push"}
    )

    assert response.status_code == 202, response.text
    assert response.json()["baseline_designated"] is True
    assert response.json()["baseline_ineligible_reasons"] == []


async def test_the_principal_is_the_key_not_its_issuer_or_designation(
    client, db_factory, world
) -> None:
    key_id, token = await issue_key(db_factory, issuer=world.admin, project_id=world.project.id)
    fields = {"check_type": "sast", "run_key": "stable"}
    first = await post_upload(client, world.project.id, token, fields=fields)
    # Designating the key afterwards must not turn the resend into a new run.
    await designate(db_factory, project_id=world.project.id, api_key_id=key_id)

    again = await post_upload(client, world.project.id, token, fields=fields)

    assert (again.status_code, again.json()["run_id"]) == (200, first.json()["run_id"])
    [run] = await runs_of(db_factory, world.project.id)
    assert run.run_key_principal == key_id != world.admin.id


async def test_two_uploaders_racing_on_one_run_key_both_get_a_run(
    client, db_factory, world, monkeypatch
) -> None:
    arrived: list[None] = []
    both = asyncio.Event()
    original = assess_baseline

    async def meet(*args: Any, **kwargs: Any) -> Any:
        arrived.append(None)
        if len(arrived) == 2:
            both.set()
        await asyncio.wait_for(both.wait(), 20)
        return await original(*args, **kwargs)

    monkeypatch.setattr(upload_service, "assess_baseline", meet)
    fields = {"check_type": "sast", "run_key": "race"}

    responses = await asyncio.gather(
        post_upload(client, world.project.id, jwt_for(world.developer), fields=fields),
        post_upload(
            client,
            world.project.id,
            jwt_for(world.second),
            fields=fields,
            document=OTHER_SARIF,
        ),
    )

    assert len(arrived) == 2
    assert [r.status_code for r in responses] == [202, 202], [r.text for r in responses]
    assert len(await runs_of(db_factory, world.project.id)) == 2


# ---------------------------------------------------------------------------
# L-1 over HTTP: nothing secret reaches the row, the audit log or the logs
# ---------------------------------------------------------------------------


async def test_a_refused_scan_target_leaves_no_trace_of_the_secret(
    client, db_factory, world, capsys
) -> None:
    # Unique: audit rows cannot be deleted, and the search below is over all of them.
    secret = uuid.uuid4().hex
    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={
            "check_type": "dast",
            "scan_target": f"https://user:{secret}@host.example/app",
        },
    )

    assert response.status_code == 422, response.text
    assert response.json()["field"] == "scan_target"
    assert secret not in response.text
    assert await runs_of(db_factory, world.project.id) == []
    output = capsys.readouterr()
    assert "security_check.upload.refused" in output.out + output.err
    assert secret not in output.out + output.err
    async with db_factory() as session:
        found = await session.scalar(
            text("SELECT count(*) FROM audit_logs WHERE diff::text LIKE :needle"),
            {"needle": f"%{secret}%"},
        )
    assert found == 0


@pytest.mark.parametrize("check_type", ["sast", "container"])
@pytest.mark.parametrize(
    "template",
    [
        "file:///{}@host/app",
        "{}@buildserver/org/app",
        "{}@registry",
        "pkg:{}@1.0",
        "mirror/https://host.example.com/app?token={}",
        "apps/api?token={}",
    ],
)
async def test_an_accepted_scan_target_never_puts_its_secret_in_the_audit_row(
    client, db_factory, world, template, check_type
) -> None:
    secret = "k" + uuid.uuid4().hex

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": check_type, "scan_target": template.format(secret)},
    )

    assert response.status_code == 202, response.text
    audited = await _all_audit_text(db_factory, response.json()["run_id"])
    assert '"scan_target_raw"' in audited, "the audit row was not found"
    assert secret not in audited, audited


@pytest.mark.parametrize("check_type", ["sast", "container"])
@pytest.mark.parametrize(
    "template",
    [
        "git{}@github.com:org/repo",
        "{}@github.com/org/repo",
        "{}@github.com:org/repo",
        "{}@10.0.0.1:/srv/repo",
        "{}@localhost/repo",
        "{}@registry.example.com/app:1",
        "{}@buildserver:org/repo",
        "user:pa#{}@host.example.com/app",
        "user:pa/{}@host.example.com/app",
        "mirror/{}@host.example.com/app",
        "https://{}@host.example.com/app",
    ],
)
async def test_user_at_host_is_422_and_leaves_no_trace(
    client, db_factory, world, _workspace_dir, template, check_type
) -> None:
    secret = "k" + uuid.uuid4().hex

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": check_type, "scan_target": template.format(secret)},
    )

    assert response.status_code == 422, response.text
    assert response.json()["type"] == PROBLEMS + "invalid-field"
    assert response.json()["field"] == "scan_target"
    assert secret not in response.text
    assert await runs_of(db_factory, world.project.id) == []
    assert _files(_workspace_dir) == []
    async with db_factory() as session:
        found = await session.scalar(
            text("SELECT count(*) FROM audit_logs WHERE diff::text LIKE :needle"),
            {"needle": f"%{secret}%"},
        )
    assert found == 0


@pytest.mark.parametrize("check_type", ["sast", "container"])
@pytest.mark.parametrize(
    "template",
    [
        "host.example.com?token={}",
        "host.example.com:8443?token={}",
        "host.example.com/app?token={}",
        "localhost:3000/x#{}",
        "ghcr.io/org/app:1?x={}",
    ],
)
async def test_a_host_first_target_stores_no_query_anywhere(
    client, db_factory, world, template, check_type
) -> None:
    secret = "k" + uuid.uuid4().hex

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": check_type, "scan_target": template.format(secret)},
    )

    assert response.status_code == 202, response.text
    [run] = await runs_of(db_factory, world.project.id)
    assert run.scan_target and secret not in run.scan_target
    assert run.scan_target_raw and secret not in run.scan_target_raw
    audited = await _all_audit_text(db_factory, response.json()["run_id"])
    assert '"scan_target_raw"' in audited and secret not in audited


@pytest.mark.parametrize(
    "template",
    ["app?token={}", "team/app:1.2?token={}", "/ghcr.io/org/app?sig={}", "app#{}", "?{}"],
)
async def test_a_container_upload_stores_no_query_in_either_column(
    client, db_factory, world, template
) -> None:
    secret = "k" + uuid.uuid4().hex

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": "container", "scan_target": template.format(secret)},
    )

    assert response.status_code == 202, response.text
    [run] = await runs_of(db_factory, world.project.id)
    assert secret not in run.scan_target + (run.scan_target_raw or "")
    assert "library/library" not in run.scan_target
    audited = await _all_audit_text(db_factory, response.json()["run_id"])
    assert '"scan_target_raw"' in audited and secret not in audited


@pytest.mark.parametrize("check_type", ["sast", "container"])
@pytest.mark.parametrize("unit", [" /", "./ ", " ./"])
async def test_a_4_kib_repetition_in_scan_target_is_not_a_server_error(
    client, db_factory, world, unit, check_type
) -> None:
    """R-1: a recursive normalization overflowed the stack on this (500)."""
    value = (unit * 4096)[:4096]
    assert len(value) == 4096

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": check_type, "scan_target": value},
    )

    assert response.status_code == 202, response.text
    [run] = await runs_of(db_factory, world.project.id)
    assert len(run.scan_target) <= 255


async def test_a_token_in_the_query_reaches_neither_column_nor_audit(
    client, db_factory, world
) -> None:
    secret = uuid.uuid4().hex

    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={
            "check_type": "dast",
            "scan_target": f"https://host.example/app?token={secret}",
        },
    )

    assert response.status_code == 202, response.text
    [run] = await runs_of(db_factory, world.project.id)
    assert (run.scan_target, run.scan_target_raw) == (
        "https:/host.example/app",
        "https://host.example/app",
    )
    audited = await _all_audit_text(db_factory, response.json()["run_id"])
    assert "host.example" in audited, "the audit row was not found"
    assert secret not in audited


async def test_the_audit_listener_redacts_a_scan_target_the_parser_never_saw(
    db_factory, world
) -> None:
    """The second layer alone: a row written without the upload parser."""
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

    from core.audit import install_audit_listeners
    from core.config import database_url
    from models import SecurityCheckRun

    engine = create_async_engine(database_url(), future=True)
    audited_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(audited_factory)
    try:
        async with audited_factory() as session:
            run = SecurityCheckRun(
                project_id=world.project.id,
                check_type="dast",
                source="sarif_upload",
                document_sha256="0" * 64,
                document_bytes=1,
                scan_target=f"https:/user:{SECRET}x@host.example/app",
                scan_target_raw=f"user:{SECRET}y@host.example/app",
            )
            session.add(run)
            await session.commit()
            run_id = str(run.id)
    finally:
        await engine.dispose()

    audited = await _all_audit_text(db_factory, run_id)
    assert audited.count("***@host.example") >= 2, audited
    assert SECRET not in audited


# ---------------------------------------------------------------------------
# M-1: recording 401/403/404 has its own budget
# ---------------------------------------------------------------------------


def _budget(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setattr(
        rejections_module, "security_check_rejection_record_rate_limit", lambda: value
    )


@pytest.mark.usefixtures("one_hour_bucket", "private_limits")
@pytest.mark.parametrize("kind", ["issuer-401", "read-only-403", "hidden-404", "role-403"])
async def test_over_the_recording_budget_the_answer_is_the_same_and_unrecorded(
    client, db_factory, world, monkeypatch, kind
) -> None:
    _budget(monkeypatch, "3/minute")
    target = world.project.id
    who: dict[str, Any]
    if kind == "issuer-401":
        key_id, token = await issue_key(db_factory, issuer=world.developer, project_id=target)
        await update_row(db_factory, User, world.developer.id, is_active=False)
        who = {"api_key_id": key_id}
    elif kind == "read-only-403":
        key_id, token = await issue_key(
            db_factory, issuer=world.developer, project_id=target, breadth="read_only"
        )
        who = {"api_key_id": key_id}
    elif kind == "hidden-404":
        token, who = jwt_for(world.developer), {"user_id": world.developer.id}
        target = uuid.uuid4()
    else:
        token, who = jwt_for(world.viewer), {"user_id": world.viewer.id}

    responses = [await post_upload(client, target, token) for _ in range(8)]

    shapes = {
        (r.status_code, r.headers["content-type"], r.json()["type"], r.json()["detail"])
        for r in responses
    }
    assert len(shapes) == 1, shapes
    [row] = await rejections_of(db_factory, **who)
    assert row.rejected_count == 3


@pytest.mark.usefixtures("one_hour_bucket", "private_limits")
async def test_the_recording_budget_is_per_principal_and_shared_across_kinds(
    client, db_factory, world, monkeypatch
) -> None:
    _budget(monkeypatch, "2/minute")
    for _ in range(3):
        await post_upload(client, uuid.uuid4(), jwt_for(world.developer))
        await post_upload(client, world.project.id, jwt_for(world.viewer))
    # The developer's 404 budget is spent; a different status finds it spent too.
    async with db_factory() as session:
        await session.execute(
            text("UPDATE memberships SET role='viewer' WHERE user_id=:u"),
            {"u": world.developer.id},
        )
        await session.commit()
    await post_upload(client, world.project.id, jwt_for(world.developer))

    mine = await rejections_of(db_factory, user_id=world.developer.id)
    theirs = await rejections_of(db_factory, user_id=world.viewer.id)
    assert [(r.status_code, r.rejected_count) for r in mine] == [(404, 2)]
    assert [(r.status_code, r.rejected_count) for r in theirs] == [(403, 2)]


@pytest.mark.usefixtures("one_hour_bucket", "private_limits")
async def test_refusals_after_the_rate_limit_do_not_use_the_recording_budget(
    client, db_factory, world, monkeypatch
) -> None:
    _budget(monkeypatch, "1/minute")
    token = jwt_for(world.developer)
    await post_upload(client, uuid.uuid4(), token)
    for _ in range(3):
        await post_upload(client, world.project.id, token, document=b"[]")

    rows = await rejections_of(db_factory, user_id=world.developer.id)
    assert [(r.status_code, r.rejected_count) for r in rows] == [(404, 1), (422, 3)]


# ---------------------------------------------------------------------------
# M-2: time and concurrency
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bound", ["idle", "total"])
async def test_a_slow_body_is_408_counted_and_frees_its_slot(
    client, db_factory, world, monkeypatch, _workspace_dir, bound
) -> None:
    total, idle = (30.0, 0.3) if bound == "idle" else (0.6, 5.0)
    monkeypatch.setattr(capacity, "security_check_upload_deadline_seconds", lambda: total)
    monkeypatch.setattr(capacity, "security_check_upload_idle_timeout_seconds", lambda: idle)
    body = build_body()

    async def slow() -> AsyncIterator[bytes]:
        if bound == "idle":
            yield body[:20]
            await asyncio.sleep(10)
            yield body[20:]
        else:
            for start in range(0, len(body), 4):
                await asyncio.sleep(0.05)
                yield body[start : start + 4]

    token = jwt_for(world.developer)
    response = await asyncio.wait_for(
        client.post(
            f"/v1/projects/{world.project.id}/security-checks/sarif",
            content=slow(),
            headers={
                "authorization": f"Bearer {token}",
                "content-type": "multipart/form-data; boundary=sarif-test-boundary",
            },
        ),
        8,
    )

    assert response.status_code == 408, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert capacity.upload_slots.total == 0
    assert await runs_of(db_factory, world.project.id) == []
    assert _files(_workspace_dir) == []
    [row] = await rejections_of(db_factory, user_id=world.developer.id)
    assert (row.status_code, row.project_id) == (408, world.project.id)


@pytest.mark.usefixtures("private_limits")
@pytest.mark.parametrize(
    ("caps", "second", "status"),
    [((1, 5), "jwt", 429), ((1, 5), "other-jwt", 202), ((1, 1), "other-jwt", 503)],
    ids=["own-cap", "another-principal-is-free", "process-cap"],
)
async def test_uploads_in_progress_are_capped(
    client, db_factory, world, monkeypatch, caps, second, status
) -> None:
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_principal", lambda: caps[0])
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_process", lambda: caps[1])
    started, release = asyncio.Event(), asyncio.Event()

    async def wait_for_release() -> None:
        started.set()
        await asyncio.wait_for(release.wait(), 20)

    open_upload = asyncio.create_task(
        post_upload(
            client,
            world.project.id,
            jwt_for(world.developer),
            BodyProbe(build_body(), on_start=wait_for_release),
        )
    )
    await asyncio.wait_for(started.wait(), 20)
    probe = BodyProbe(build_body())
    token = await _credential(db_factory, world, second)
    try:
        response = await post_upload(client, world.project.id, token, probe)
    finally:
        release.set()
        first = await open_upload

    assert first.status_code == 202, first.text
    assert response.status_code == status, response.text
    assert capacity.upload_slots.total == 0
    who = await principal_id_of(db_factory, token)
    recorded = [r.status_code for r in await rejections_of(db_factory, user_id=who)]
    if status == 202:
        return
    assert probe.served == 0, "the body of a refused upload was read"
    assert int(response.headers["retry-after"]) >= 1
    if status == 429:
        assert response.json()["type"] == PROBLEMS + "rate-limited"
        assert recorded == [429]
    else:
        assert response.json()["type"] == "about:blank"
        assert recorded == []
    # The slot came back with the first upload.
    assert (await post_upload(client, world.project.id, token)).status_code == 202


async def test_parsing_does_not_run_on_the_shared_thread_pool(client, world, monkeypatch) -> None:
    import threading

    from services.security_check_multipart import DocumentSink

    names: set[str] = set()
    original = DocumentSink.write

    def spy(self: DocumentSink, data: bytes) -> None:
        names.add(threading.current_thread().name)
        original(self, data)

    monkeypatch.setattr(DocumentSink, "write", spy)

    response = await post_upload(client, world.project.id, jwt_for(world.developer))

    assert response.status_code == 202, response.text
    assert names and all(n.startswith("security-check-parser") for n in names), names


# ---------------------------------------------------------------------------
# M-3: disk and backlog
# ---------------------------------------------------------------------------


def _full_disk(extra_paths: tuple[str, ...] = ()) -> None:
    raise scan_service.ScanDiskFull("disk usage 99.1% on /srv/secret-mount >= 90.0%")


@pytest.mark.parametrize(
    ("actor", "status"),
    [("developer", 503), ("viewer", 403), ("outsider", 404), ("anonymous", 401)],
)
async def test_a_full_disk_is_503_only_for_a_caller_who_could_upload(
    client, db_factory, world, monkeypatch, actor, status
) -> None:
    monkeypatch.setattr(scan_service, "_check_disk_guard", _full_disk)
    if actor == "outsider":
        async with db_factory() as session:
            token = jwt_for(await make_user(session))
    elif actor == "anonymous":
        token = None
    else:
        token = jwt_for(getattr(world, actor))
    probe = BodyProbe(build_body())

    response = await post_upload(client, world.project.id, token, probe)

    assert response.status_code == status, response.text
    assert probe.served == 0
    if status == 503:
        assert int(response.headers["retry-after"]) >= 1
        assert "secret-mount" not in response.text and "99" not in response.json()["detail"]
        assert await rejections_of(db_factory, user_id=world.developer.id) == []
        assert await runs_of(db_factory, world.project.id) == []


async def test_the_real_disk_guard_is_the_one_consulted(client, world, monkeypatch) -> None:
    import os
    from types import SimpleNamespace

    monkeypatch.setenv("DISK_HARD_LIMIT_PCT", "90")
    monkeypatch.setattr(
        os, "statvfs", lambda _path: SimpleNamespace(f_blocks=100, f_frsize=1, f_bavail=2)
    )

    response = await post_upload(client, world.project.id, jwt_for(world.developer))

    assert response.status_code == 503, response.text


@pytest.mark.usefixtures("private_limits")
async def test_the_rate_limit_comes_before_the_disk_guard(client, world, monkeypatch) -> None:
    monkeypatch.setattr(upload_service, "security_check_upload_rate_limit", lambda: "1/minute")
    token = jwt_for(world.developer)
    assert (await post_upload(client, world.project.id, token)).status_code == 202
    monkeypatch.setattr(scan_service, "_check_disk_guard", _full_disk)

    response = await post_upload(client, world.project.id, token)

    assert response.status_code == 429, response.text


async def test_a_full_backlog_refuses_new_runs_but_still_answers_resends(
    client, db_factory, world, monkeypatch, _workspace_dir
) -> None:
    monkeypatch.setattr(upload_service, "security_check_max_pending_runs_per_project", lambda: 3)
    token = jwt_for(world.developer)
    fields = {"check_type": "sast", "run_key": "mine"}
    accepted = await post_upload(client, world.project.id, token, fields=fields)
    assert accepted.status_code == 202
    someone = uuid.uuid4()
    # Finished runs do not count; a run being processed does.
    for status in ("completed", "failed", "processing"):
        await seed_run(
            db_factory,
            project_id=world.project.id,
            principal=someone,
            run_key=None,
            status=status,
        )
    third = await post_upload(client, world.project.id, token)
    assert third.status_code == 202, third.text
    files_before = _files(_workspace_dir)

    refused = await post_upload(client, world.project.id, token)
    replay = await post_upload(client, world.project.id, token, fields=fields)
    conflict = await post_upload(
        client, world.project.id, token, fields=fields, document=OTHER_SARIF
    )
    elsewhere = await post_upload(client, world.other_project.id, token)

    assert refused.status_code == 503, refused.text
    assert int(refused.headers["retry-after"]) >= 1
    assert (replay.status_code, conflict.status_code) == (200, 409)
    assert elsewhere.status_code == 202, elsewhere.text
    assert len(await runs_of(db_factory, world.project.id)) == 5
    assert set(files_before) <= set(_files(_workspace_dir))
    assert len(_files(_workspace_dir)) == len(files_before) + 1  # the other project


# ---------------------------------------------------------------------------
# L-3 over HTTP
# ---------------------------------------------------------------------------


async def test_executed_at_before_2000_creates_no_run(client, db_factory, world) -> None:
    response = await post_upload(
        client,
        world.project.id,
        jwt_for(world.developer),
        fields={"check_type": "sast", "executed_at": "1999-12-31T23:59:59Z"},
    )

    assert (response.status_code, response.json()["field"]) == (422, "executed_at")
    assert await runs_of(db_factory, world.project.id) == []


# ---------------------------------------------------------------------------
# I-1: a counter names the project only while the caller can still see it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("credential", "change", "named"),
    [
        (credential, change, named)
        for credential in ("jwt", "key")
        for change, named in (
            ("nothing", True),
            ("demoted", True),
            ("removed", False),
            ("deactivated", False),
        )
    ]
    # Only a key can be revoked or narrowed.
    + [("key", "revoked", False), ("key", "narrowed", False)],
)
async def test_a_body_refusal_names_the_project_only_if_still_visible(
    client, db_factory, world, credential, change, named
) -> None:
    key_id = None
    if credential == "key":
        key_id, token = await issue_key(
            db_factory, issuer=world.developer, project_id=world.project.id
        )
        who: dict[str, Any] = {"api_key_id": key_id}
    else:
        token, who = jwt_for(world.developer), {"user_id": world.developer.id}

    async def meanwhile() -> None:
        if change == "deactivated":
            await update_row(db_factory, User, world.developer.id, is_active=False)
        elif change == "revoked":
            await update_row(db_factory, APIKey, key_id, revoked_at=datetime.now(tz=UTC))
        elif change == "narrowed":
            await update_row(db_factory, APIKey, key_id, permission_breadth="read_only")
        elif change != "nothing":
            statement = (
                text("DELETE FROM memberships WHERE user_id=:u")
                if change == "removed"
                else text("UPDATE memberships SET role='viewer' WHERE user_id=:u")
            )
            async with db_factory() as session:
                await session.execute(statement, {"u": world.developer.id})
                await session.commit()

    # Not a JSON object: refused while reading, before the second authorization.
    probe = BodyProbe(build_body(document=b"[1]"), on_start=meanwhile)

    response = await post_upload(client, world.project.id, token, probe)

    assert probe.errors == []
    # The refusal itself is unchanged: only what the counter names differs.
    assert response.json()["type"] == PROBLEMS + "not-json-object", response.text
    [row] = await rejections_of(db_factory, **who)
    assert (row.status_code, row.project_id) == (422, world.project.id if named else None)


async def test_a_failing_visibility_check_names_nothing_and_keeps_the_answer(
    client, db_factory, world, monkeypatch
) -> None:
    import core.security_check_auth as auth

    async def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("database gone")

    monkeypatch.setattr(auth, "authorize_upload", broken)

    response = await post_upload(
        client, world.project.id, jwt_for(world.developer), document=b"[1]"
    )

    assert response.status_code == 422, response.text
    [row] = await rejections_of(db_factory, user_id=world.developer.id)
    assert row.project_id is None


# ---------------------------------------------------------------------------
# Capacity kept for baseline keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("resend", [False, True])
async def test_a_baseline_key_can_use_the_reserved_backlog(
    client, db_factory, world, monkeypatch, resend
) -> None:
    monkeypatch.setattr(upload_service, "security_check_max_pending_runs_per_project", lambda: 4)
    evidence_id, evidence = await issue_key(
        db_factory, issuer=world.developer, project_id=world.project.id
    )
    await designate(db_factory, project_id=world.project.id, api_key_id=evidence_id)
    _other_id, other = await issue_key(
        db_factory, issuer=world.developer, project_id=world.project.id
    )
    if resend:
        # A run that failed on the server's side, from each caller, holding the
        # document about to be sent again.
        for token in (other, evidence):
            run_id = await seed_run(
                db_factory,
                project_id=world.project.id,
                principal=await principal_id_of(db_factory, token),
                run_key="again",
                status="failed",
                failure_code="storage_error",
            )
            async with db_factory() as session:
                run = await session.get(SecurityCheckRun, run_id)
                run.document_sha256 = hashlib.sha256(SARIF).hexdigest()
                await session.commit()
    for _ in range(3):
        await seed_run(
            db_factory, project_id=world.project.id, principal=uuid.uuid4(), run_key=None
        )
    fields = {"check_type": "sast", "run_key": "again"}

    refused = await post_upload(client, world.project.id, other, fields=fields)
    accepted = await post_upload(client, world.project.id, evidence, fields=fields)

    assert refused.status_code == 503, refused.text
    assert refused.json()["title"] == "Processing Backlog Full"
    assert accepted.status_code == 202, accepted.text


@pytest.mark.parametrize("revoked", [False, True])
async def test_a_baseline_key_can_use_the_reserved_slots(
    client, db_factory, world, monkeypatch, revoked
) -> None:
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_process", lambda: 4)
    evidence_id, evidence = await issue_key(
        db_factory, issuer=world.developer, project_id=world.project.id
    )
    await designate(
        db_factory, project_id=world.project.id, api_key_id=evidence_id, revoked=revoked
    )
    held = [capacity.upload_slots.hold(f"held-{n}") for n in range(3)]
    for slot in held:
        slot.__enter__()
    try:
        response = await post_upload(client, world.project.id, evidence)
    finally:
        for slot in held:
            slot.__exit__(None, None, None)

    assert response.status_code == (503 if revoked else 202), response.text
