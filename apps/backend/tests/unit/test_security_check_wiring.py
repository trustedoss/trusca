# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How the security check upload is connected in a deployment.

The administrator guide promises that backups keep the cleaned copies and never
the unprocessed originals, that only the backend and the security check worker
mount the files, and that the proxy lets an upload of the documented size
through. Each promise is a line in a script or a YAML file.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tarfile
import uuid
from pathlib import Path
from typing import Any

import pytest
import structlog
import yaml

import services.security_check_capacity as capacity
import tasks.backup as backup
import tasks.security_check_reclaim as reclaim
from core import config
from services.security_check_errors import UploadServerBusy
from services.security_check_files import BACKUP_EXCLUDED_DIRECTORIES

REPO_ROOT = Path(__file__).resolve().parents[4]
STORAGE = "/var/lib/trustedoss/security-checks"
PROJECT = "11111111-1111-1111-1111-111111111111"


def _storage(root: Path) -> Path:
    for relative, text in {
        f"{PROJECT}/run.sarif.gz": "cleaned",
        f"{PROJECT}/.other.sarif.gz.tmp": "unfinished",
        "incoming/run.sarif.gz": "original with a secret",
        "lost+found/x": "fs",
    }.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def _regular_members(archive: Path) -> set[str]:
    with tarfile.open(archive) as tf:
        return {m.name.removeprefix("./") for m in tf.getmembers() if m.isreg()}


@pytest.fixture
def storage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = _storage(tmp_path / "security-checks")
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(root))
    return root


# ---------------------------------------------------------------------------
# Backup and restore, task path
# ---------------------------------------------------------------------------


@pytest.fixture
def stubbed_backup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """A backup run without a database: only the file steps are real."""
    audits: list[dict[str, Any]] = []
    monkeypatch.setenv("BACKUPS_ROOT", str(tmp_path / "backups"))
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "no-workspace"))
    monkeypatch.setattr(backup, "_run_pg_dump", lambda path: path.write_bytes(b"dump"))
    monkeypatch.setattr(backup, "_run_psql_restore", lambda path: None)
    monkeypatch.setattr(backup, "_alembic_head", lambda: "0099")
    monkeypatch.setattr(backup, "_emit_audit", lambda **kw: audits.append(kw))
    monkeypatch.setattr(backup, "prune_auto_backups", lambda: [])
    return audits


def test_backup_then_restore_brings_back_the_cleaned_copies_only(
    storage: Path, tmp_path: Path, stubbed_backup: list[dict[str, Any]]
) -> None:
    name = backup._run_backup(None, kind="manual", actor_user_id=None)["name"]
    directory = tmp_path / "backups" / name
    archive = directory / "security-checks.tar.gz"
    assert _regular_members(archive) == {f"{PROJECT}/run.sarif.gz"}
    manifest = json.loads((directory / "manifest.json").read_text())
    assert manifest["has_security_checks"] is True
    assert manifest["checksums"]["security-checks.tar.gz"] == backup._sha256_file(archive)

    (storage / PROJECT / "run.sarif.gz").write_text("changed later")
    later = storage / "22222222-2222-2222-2222-222222222222"
    later.mkdir()
    backup._run_restore(None, name=name, actor_user_id=str(uuid.uuid4()))

    assert (storage / PROJECT / "run.sarif.gz").read_text() == "cleaned"
    assert not later.exists()
    assert (storage / "incoming" / "run.sarif.gz").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_restore_does_not_need_to_remove_the_workspace_directory(
    storage: Path,
    tmp_path: Path,
    stubbed_backup: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A volume mount point cannot be removed. A read-only parent makes the
    same removal fail here, and the later steps must still run."""
    parent = tmp_path / "mount"
    workspace = parent / "workspace"
    (workspace / "scan").mkdir(parents=True)
    (workspace / "scan" / "file").write_text("kept")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(workspace))
    name = backup._run_backup(None, kind="manual", actor_user_id=None)["name"]
    (workspace / "later").write_text("not in the backup")
    (storage / PROJECT / "run.sarif.gz").write_text("changed later")

    parent.chmod(0o555)
    try:
        backup._run_restore(None, name=name, actor_user_id=str(uuid.uuid4()))
    finally:
        parent.chmod(0o755)

    assert (workspace / "scan" / "file").read_text() == "kept"
    assert not (workspace / "later").exists()
    assert (storage / PROJECT / "run.sarif.gz").read_text() == "cleaned"


def test_a_changed_security_check_archive_is_not_restored(
    storage: Path, tmp_path: Path, stubbed_backup: list[dict[str, Any]]
) -> None:
    name = backup._run_backup(None, kind="manual", actor_user_id=None)["name"]
    with (tmp_path / "backups" / name / "security-checks.tar.gz").open("ab") as handle:
        handle.write(b"x")
    with pytest.raises(backup.RestoreTaskError, match="checksum mismatch"):
        backup._run_restore(None, name=name, actor_user_id=str(uuid.uuid4()))


def test_a_bad_archive_stops_the_restore_before_the_database(
    storage: Path,
    tmp_path: Path,
    stubbed_backup: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    name = backup._run_backup(None, kind="manual", actor_user_id=None)["name"]
    directory = tmp_path / "backups" / name
    archive = directory / "security-checks.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.addfile(tarfile.TarInfo("incoming/planted"))
    manifest = json.loads((directory / "manifest.json").read_text())
    manifest["checksums"]["security-checks.tar.gz"] = backup._sha256_file(archive)
    (directory / "manifest.json").write_text(json.dumps(manifest))
    restored: list[Path] = []
    monkeypatch.setattr(backup, "_run_psql_restore", restored.append)

    with pytest.raises(backup.RestoreTaskError, match="unexpected"):
        backup._run_restore(None, name=name, actor_user_id=str(uuid.uuid4()))
    assert restored == []


def test_a_failed_extraction_removes_nothing(
    storage: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = tmp_path / "a.tar.gz"
    backup._create_security_check_archive(archive)

    def full_disk(*args: Any, **kwargs: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(tarfile.TarFile, "extractall", full_disk)
    with pytest.raises(OSError, match="No space"):
        backup._extract_security_check_archive(archive)
    assert (storage / PROJECT / "run.sarif.gz").read_text() == "cleaned"
    assert sorted(p.name for p in storage.iterdir()) == [PROJECT, "incoming", "lost+found"]


@pytest.mark.parametrize("member", ["incoming/planted", "../outside", "link"])
def test_an_unexpected_member_is_refused_before_anything_is_removed(
    storage: Path, tmp_path: Path, member: str
) -> None:
    archive = tmp_path / "bad.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo(member)
        if member == "link":
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
        tf.addfile(info)
    with pytest.raises(backup.RestoreTaskError, match="unexpected"):
        backup._extract_security_check_archive(archive)
    assert (storage / PROJECT / "run.sarif.gz").exists()


def test_a_backup_without_the_storage_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "gone"))
    with structlog.testing.capture_logs() as logs:
        assert backup._create_security_check_archive(tmp_path / "a.tar.gz") is False
    assert [e["log_level"] for e in logs] == ["error"]


# ---------------------------------------------------------------------------
# Backup and restore, operator scripts
# ---------------------------------------------------------------------------


def test_backup_sh_leaves_out_what_the_task_leaves_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The script's tar runs in a Linux container; keep macOS tar from adding
    # its ``._`` members.
    monkeypatch.setenv("COPYFILE_DISABLE", "1")
    script = (REPO_ROOT / "scripts" / "backup.sh").read_text()
    [line] = re.findall(r"^SECURITY_CHECK_EXCLUDES=\((.*)\)$", script, re.MULTILINE)
    options = shlex.split(line)
    assert {o.removeprefix("--exclude=./") for o in options if "=./" in o} == set(
        BACKUP_EXCLUDED_DIRECTORIES
    )
    root = _storage(tmp_path / "root")
    archive = tmp_path / "out.tar.gz"
    subprocess.run(  # noqa: S603
        ["tar", "-C", str(root), *options, "-czf", str(archive), "."],  # noqa: S607
        check=True,
    )
    assert _regular_members(archive) == {f"{PROJECT}/run.sarif.gz"}
    assert '"${SECURITY_CHECK_EXCLUDES[@]}"' in script


def test_restore_sh_keeps_the_same_directories() -> None:
    script = (REPO_ROOT / "scripts" / "restore.sh").read_text()
    [line] = [x for x in script.splitlines() if x.strip().startswith("find . ")]
    assert set(re.findall(r"! -name (\S+)", line)) == set(BACKUP_EXCLUDED_DIRECTORIES)


# ---------------------------------------------------------------------------
# Cleanup task
# ---------------------------------------------------------------------------


def test_the_cleanup_task_reports_a_missing_storage_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "gone"))
    monkeypatch.setattr(reclaim, "resend_lost_runs", lambda: [])
    with structlog.testing.capture_logs() as logs:
        reclaim.security_check_reclaim_task.run()
    errors = [e["event"] for e in logs if e["log_level"] == "error"]
    assert errors == ["security_check.reclaim.storage_missing"]

    (tmp_path / "gone").mkdir()
    with structlog.testing.capture_logs() as logs:
        reclaim.security_check_reclaim_task.run()
    assert [e for e in logs if e["log_level"] == "error"] == []


# ---------------------------------------------------------------------------
# Capacity
# ---------------------------------------------------------------------------


def test_a_quarter_of_the_slots_is_for_baseline_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_principal", lambda: 100)
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_process", lambda: 4)
    slots = capacity.UploadSlots()
    with slots.hold("a"), slots.hold("b"), slots.hold("c"):
        with pytest.raises(UploadServerBusy), slots.hold("d"):
            pass
        with slots.hold("e", evidence=True):
            with pytest.raises(UploadServerBusy), slots.hold("f", evidence=True):
                pass
    # Baseline uploads in progress do not count against the others.
    with slots.hold("e", evidence=True), slots.hold("a"), slots.hold("b"), slots.hold("c"):
        pass
    assert slots.total == 0


@pytest.mark.parametrize(
    ("raw", "limit"),
    [
        (None, 10 * 1024 * 1024),
        ("2097152", 2 * 1024 * 1024),
        ("1", 1024 * 1024),
        ("999999999999", 32 * 1024 * 1024),
    ],
)
def test_the_upload_limit_is_read_and_bounded(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, limit: int
) -> None:
    if raw is None:
        monkeypatch.delenv("SECURITY_CHECK_UPLOAD_MAX_BYTES", raising=False)
    else:
        monkeypatch.setenv("SECURITY_CHECK_UPLOAD_MAX_BYTES", raw)
    assert config.security_check_upload_max_bytes() == limit


async def test_the_upload_disk_guard_covers_the_storage_volume(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import services.scan_service as scan_service
    import services.security_check_upload_service as upload_service

    seen: list[tuple[str, ...]] = []
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", "/evidence")
    monkeypatch.setattr(scan_service, "_check_disk_guard", lambda extra=(): seen.append(extra))
    await upload_service.enforce_upload_disk_guard()
    await scan_service.check_disk_guard()
    assert seen == [("/evidence",), ()]


def test_the_disk_guard_reads_the_extra_path(monkeypatch: pytest.MonkeyPatch) -> None:
    import services.scan_service as scan_service

    read: list[str] = []

    def statvfs(path: str) -> None:
        read.append(path)
        raise OSError(path)

    monkeypatch.setattr("os.statvfs", statvfs)
    scan_service._check_disk_guard(("/evidence",))
    assert read[-1] == "/evidence"


def test_the_upload_route_is_served() -> None:
    from main import app

    paths = app.openapi()["paths"]
    assert "post" in paths["/v1/projects/{project_id}/security-checks/sarif"]
    assert "get" in paths["/v1/security-check-runs/{run_id}"]


def test_the_new_queue_has_its_own_alert_threshold_and_series(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks.queue_backlog_alert import _threshold_for_queue

    monkeypatch.setenv("QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD", "7")
    assert _threshold_for_queue("trustedoss.security_check") == 7


# ---------------------------------------------------------------------------
# Deployment files
# ---------------------------------------------------------------------------


def _compose(name: str) -> dict[str, Any]:
    document: dict[str, Any] = yaml.safe_load((REPO_ROOT / name).read_text())
    return document


def _mounting(document: dict[str, Any], volume: str) -> set[str]:
    return {
        name
        for name, service in document["services"].items()
        if any(str(v).startswith(f"{volume}:") for v in service.get("volumes", []))
    }


def test_only_the_backend_and_the_security_check_worker_mount_the_files() -> None:
    document = _compose("docker-compose.yml")
    assert _mounting(document, "security-checks-data") == {"backend", "worker-security-check"}
    assert document["x-backend-env"]["SECURITY_CHECK_STORAGE_PATH"] == STORAGE
    for service in ("backend", "worker-security-check"):
        assert f"security-checks-data:{STORAGE}" in document["services"][service]["volumes"]


def test_backups_are_mounted_where_a_backup_is_written_or_served() -> None:
    assert _mounting(_compose("docker-compose.yml"), "backups-data") == {
        "backend",
        "worker-security-check",
        "beat",
    }


@pytest.mark.parametrize("dockerfile", ["Dockerfile", "Dockerfile.prod", "Dockerfile.worker"])
def test_the_images_create_the_directory_for_the_runtime_user(dockerfile: str) -> None:
    """A named volume takes its owner from the image directory it covers."""
    text = (REPO_ROOT / "apps" / "backend" / dockerfile).read_text().replace("\\\n", " ")
    runs = [x for x in text.splitlines() if x.startswith("RUN ") and STORAGE in x]
    assert len(runs) == 1
    assert re.search(r"mkdir -p [^;&]*" + STORAGE, runs[0])
    assert re.search(r"chown (-R )?1000:1000 [^;&]*" + STORAGE, runs[0])


def _labels() -> dict[str, str]:
    labels = _compose("docker-compose.yml")["services"]["backend"]["labels"]
    return dict(label.split("=", 1) for label in labels)


def _default(value: str) -> int:
    match = re.fullmatch(r"\$\{[A-Z_]+:-(\d+)\}", value)
    assert match, value
    return int(match.group(1))


def test_the_proxy_limits_leave_the_api_to_judge_the_documented_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SECURITY_CHECK_UPLOAD_MAX_BYTES", raising=False)
    labels = _labels()
    traefik = _default(
        labels["traefik.http.middlewares.security-check-upload-limit.buffering.maxRequestBodyBytes"]
    )
    assert traefik > config.security_check_upload_max_bytes()
    rule = labels["traefik.http.routers.security-check-upload.rule"]
    pattern = re.search(r"PathRegexp\(`(.*)`\)", rule)
    assert pattern
    # ``$$`` is compose's escape for ``$``.
    upload_path = f"/v1/projects/{PROJECT}/security-checks/sarif"
    assert re.match(pattern.group(1).replace("$$", "$"), upload_path)
    assert (
        "security-check-upload-limit@docker"
        in labels["traefik.http.routers.security-check-upload.middlewares"]
    )

    values = yaml.safe_load((REPO_ROOT / "charts/trustedoss/values.yaml").read_text())
    size = values["ingress"]["annotations"]["nginx.ingress.kubernetes.io/proxy-body-size"]
    assert int(size.removesuffix("m")) * 1024 * 1024 > config.security_check_upload_max_bytes()


@pytest.mark.parametrize("service", ["worker-security-check", "worker-engine"])
def test_a_worker_that_never_runs_trivy_downloads_no_database(service: str) -> None:
    environment = _compose("docker-compose.yml")["services"][service]["environment"]
    assert environment["TRIVY_DB_BOOTSTRAP_ON_START"] == "false"
    demo = _compose("docker-compose.demo.yml")["services"][service].get("environment", {})
    assert "TRIVY_DB_BOOTSTRAP_ON_START" not in demo


def test_the_security_check_worker_pool_is_the_one_the_budget_counts() -> None:
    from core.connection_budget import SECURITY_CHECK_WORKER_CONNS

    env = _compose("docker-compose.yml")["services"]["worker-security-check"]["environment"]
    assert int(env["DB_SYNC_POOL_SIZE"]) + int(env["DB_SYNC_MAX_OVERFLOW"]) == (
        SECURITY_CHECK_WORKER_CONNS
    )


def test_every_compose_database_service_is_in_the_budget() -> None:
    """Add up the pools of the services that get a database URL, one each."""
    from core.connection_budget import ConnectionBudget

    def default(value: str) -> int:
        match = re.fullmatch(r"\$\{\w+:-(\d+)\}", str(value))
        return int(match.group(1) if match else value)

    services = _compose("docker-compose.yml")["services"]
    opened: dict[str, int] = {}
    for name, service in services.items():
        env = service.get("environment") or {}
        if not isinstance(env, dict) or "DB_SYNC_POOL_SIZE" not in env:
            continue
        if name == "backend":
            opened[name] = default(env["UVICORN_WORKERS"]) * (
                default(env["DB_POOL_SIZE"]) + default(env["DB_MAX_OVERFLOW"])
            )
        else:
            opened[name] = default(env["DB_SYNC_POOL_SIZE"]) + default(env["DB_SYNC_MAX_OVERFLOW"])
    assert "worker-engine" in opened

    env = services["backend"]["environment"]
    budget = ConnectionBudget(
        name="docker-compose.yml",
        backend_replicas=default(env["CONN_BUDGET_BACKEND_REPLICAS"]),
        uvicorn_workers=default(env["UVICORN_WORKERS"]),
        pool_size=default(env["DB_POOL_SIZE"]),
        max_overflow=default(env["DB_MAX_OVERFLOW"]),
        worker_replicas=default(env["CONN_BUDGET_WORKER_REPLICAS"]),
        security_check_replicas=default(env["CONN_BUDGET_SECURITY_CHECK_REPLICAS"]),
        engine_replicas=default(env["CONN_BUDGET_ENGINE_REPLICAS"]),
        sync_pool_size=default(env["DB_SYNC_POOL_SIZE"]),
        sync_max_overflow=default(env["DB_SYNC_MAX_OVERFLOW"]),
        max_connections=100,
    )
    assert budget.total_connections == sum(opened.values()), opened


@pytest.mark.parametrize(
    ("member", "refused"),
    [
        (None, "is damaged"),
        ("./incoming/planted", "does not write"),
        ("../outside", "does not write"),
        ("/etc/planted", "does not write"),
        ("./a/run.sarif.gz", None),
    ],
)
def test_restore_sh_reads_the_archive_before_it_changes_anything(
    tmp_path: Path, member: str | None, refused: str | None
) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "restore.sh").write_text((REPO_ROOT / "scripts" / "restore.sh").read_text())
    directory = tmp_path / "backup"
    directory.mkdir()
    (directory / "postgres.sql.gz").write_bytes(b"x")
    archive = directory / "security-checks.tar.gz"
    if member is None:
        archive.write_bytes(b"not a tar")
    else:
        with tarfile.open(archive, "w:gz") as tf:
            tf.addfile(tarfile.TarInfo(member))
    # No .env beside the copied script, so a run that gets past the check
    # stops there, before docker-compose is used.
    run = subprocess.run(  # noqa: S603
        ["bash", str(scripts / "restore.sh"), "--confirm", str(directory)],  # noqa: S607
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    output = run.stdout + run.stderr
    assert run.returncode != 0
    if refused:
        assert refused in output, output
    else:
        assert "security-checks.tar.gz" not in output, output
