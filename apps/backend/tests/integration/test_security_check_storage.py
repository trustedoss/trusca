# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where security_check files are kept and how they are read back."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from core.config import security_check_storage_root
from services import security_check_files as files
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_project, make_team
from tests._security_check_ingest import (
    get_run,
    ingest_run,
    seed_upload,
    set_run,
    write_original,
)
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

DOCUMENT = (fx.FIXTURES / fx.SEMGREP).read_bytes()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "storage"))
    (tmp_path / "workspace").mkdir()
    return tmp_path


@pytest.fixture
async def project(db_factory: async_sessionmaker[Any]) -> Any:
    async with db_factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        return await make_project(session, team=team)


def _completed(project_id: uuid.UUID) -> Any:
    run_id = seed_upload(project_id, DOCUMENT)
    assert ingest_run(run_id)["status"] == "completed"
    return get_run(run_id)


def _read(run: Any, **changed: Any) -> bytes:
    values = {"document_path": run.document_path, "sha256": run.cleaned_document_sha256}
    values.update(changed)
    return files.read_cleaned_copy(run.project_id, run.id, **values)


def test_nothing_is_written_to_the_scan_workspace(project, roots) -> None:
    run = _completed(project.id)

    assert (roots / "storage" / run.document_path).is_file()
    assert list((roots / "workspace").rglob("*")) == []


@pytest.mark.parametrize("value", [None, ""])
def test_the_default_root_is_not_inside_the_workspace(monkeypatch, value) -> None:
    if value is None:
        monkeypatch.delenv("SECURITY_CHECK_STORAGE_PATH")
    else:
        monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", value)

    assert security_check_storage_root() == "/var/lib/trustedoss/security-checks"


def test_the_stored_hash_is_that_of_the_file_and_the_read_returns_it(project, roots) -> None:
    run = _completed(project.id)
    on_disk = (roots / "storage" / run.document_path).read_bytes()

    assert run.cleaned_document_sha256 == hashlib.sha256(on_disk).hexdigest()
    assert run.cleaned_document_sha256 != run.document_sha256
    assert _read(run) == on_disk
    json.loads(gzip.decompress(_read(run)))


def test_a_changed_copy_is_rejected(project, roots) -> None:
    run = _completed(project.id)
    (roots / "storage" / run.document_path).write_bytes(gzip.compress(b'{"runs": []}'))

    with pytest.raises(files.CleanedCopyRejected):
        _read(run)


def test_a_missing_copy_is_reported_as_missing(project, roots) -> None:
    run = _completed(project.id)
    (roots / "storage" / run.document_path).unlink()

    with pytest.raises(files.CleanedCopyMissing):
        _read(run)
    with pytest.raises(files.CleanedCopyMissing):
        _read(run, document_path=None)
    with pytest.raises(files.CleanedCopyMissing):
        _read(run, sha256=None)


def test_a_row_naming_another_file_is_rejected(project) -> None:
    run = _completed(project.id)
    other = _completed(project.id)

    # The other file and its own hash: only the path check can refuse this.
    with pytest.raises(files.CleanedCopyRejected):
        _read(run, document_path=other.document_path, sha256=other.cleaned_document_sha256)


def test_a_file_over_the_ceiling_is_rejected(project, monkeypatch) -> None:
    run = _completed(project.id)
    size = len(_read(run))
    monkeypatch.setattr(files, "CLEANED_COPY_MAX_BYTES", size)
    assert len(_read(run)) == size
    monkeypatch.setattr(files, "CLEANED_COPY_MAX_BYTES", size - 1)

    with pytest.raises(files.CleanedCopyRejected):
        _read(run)


# In the link cases the content behind the link is the genuine one, so the hash
# matches and only the refusal to follow can fail the read.


def test_a_link_in_place_of_the_copy_is_rejected(project, roots) -> None:
    run = _completed(project.id)
    stored = roots / "storage" / run.document_path
    elsewhere = roots / "elsewhere.gz"
    stored.rename(elsewhere)
    stored.symlink_to(elsewhere)

    with pytest.raises(files.CleanedCopyRejected):
        _read(run)


def test_a_link_in_place_of_a_parent_directory_is_rejected(project, roots) -> None:
    run = _completed(project.id)
    directory = roots / "storage" / str(project.id)
    elsewhere = roots / "elsewhere"
    directory.rename(elsewhere)
    directory.symlink_to(elsewhere, target_is_directory=True)

    with pytest.raises(files.CleanedCopyRejected):
        _read(run)


def test_a_fifo_in_place_of_the_copy_is_rejected_without_waiting(project, roots) -> None:
    run = _completed(project.id)
    stored = roots / "storage" / run.document_path
    stored.unlink()
    os.mkfifo(stored)

    # A FIFO nobody writes to reads as empty. With the hash of nothing, only the
    # file type check can refuse it.
    with pytest.raises(files.CleanedCopyRejected):
        _read(run, sha256=hashlib.sha256(b"").hexdigest())


def _open_descriptors() -> int:
    return len(os.listdir("/dev/fd"))


def test_a_directory_in_place_of_the_copy_is_rejected_and_closed(project, roots) -> None:
    run = _completed(project.id)
    stored = roots / "storage" / run.document_path
    stored.unlink()
    stored.mkdir()
    before = _open_descriptors()

    for _ in range(5):
        with pytest.raises(files.CleanedCopyRejected):
            _read(run)

    assert _open_descriptors() == before


def test_processing_reports_a_directory_in_place_of_the_original(project) -> None:
    run_id = seed_upload(project.id, DOCUMENT, write_file=False)
    files.incoming_document_path(run_id).mkdir(parents=True)

    ingest_run(run_id)

    run = get_run(run_id)
    assert (run.processing_status, run.processing_failure_code) == (
        "failed",
        "original_corrupt",
    )


def test_the_configured_root_may_itself_be_a_link(project, roots, monkeypatch) -> None:
    run = _completed(project.id)
    alias = roots / "alias"
    alias.symlink_to(roots / "storage", target_is_directory=True)
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(alias))

    assert _read(run)


@pytest.mark.parametrize("linked", ["file", "directory"])
def test_processing_does_not_follow_a_link_to_the_original(project, roots, linked) -> None:
    run_id = seed_upload(project.id, DOCUMENT)
    path = write_original(run_id, DOCUMENT)
    target = path if linked == "file" else path.parent
    elsewhere = roots / "elsewhere"
    target.rename(elsewhere)
    target.symlink_to(elsewhere, target_is_directory=linked == "directory")

    ingest_run(run_id)

    run = get_run(run_id)
    assert (run.processing_status, run.processing_failure_code) == (
        "failed",
        "original_corrupt",
    )


@pytest.mark.parametrize(
    ("changed", "constraint"),
    [
        ({"cleaned_document_sha256": None}, "ck_security_check_runs_cleaned_copy_has_sha256"),
        ({"document_path": None}, "ck_security_check_runs_cleaned_copy_has_sha256"),
        (
            {"cleaned_document_sha256": "A" * 64},
            "ck_security_check_runs_cleaned_document_sha256",
        ),
    ],
)
def test_the_database_keeps_path_and_hash_together(project, changed, constraint) -> None:
    run = _completed(project.id)

    with pytest.raises(IntegrityError, match=constraint):
        set_run(run.id, **changed)
