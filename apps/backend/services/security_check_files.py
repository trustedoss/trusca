# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""The security_check files in the workspace: where they are and how they are
written and removed.

Two kinds, both gzip, both written to a temporary name and renamed so the final
name never holds a partial file:

* ``security-checks/incoming/{run_id}.sarif.gz``: the unprocessed original.
  It may hold secrets. It must never be backed up, and it is deleted once the
  run is ``completed`` or ``failed``.
* ``security-checks/{project_id}/{run_id}.sarif.gz``: the cleaned copy
  (upload contract section 8), kept as evidence and named by
  ``security_check_runs.document_path``, relative to the workspace root.

Who may write or remove a file of an existing run: only the holder of the run
row's lock. The one exception is the first write of an upload, made while its
row is not yet committed and so not visible to anyone else.
"""

from __future__ import annotations

import contextlib
import gzip
import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, cast

from core.config import workspace_root

_ROOT = "security-checks"
_INCOMING = "incoming"
SUFFIX = ".sarif.gz"
TEMPORARY_SUFFIX = SUFFIX + ".tmp"
#: Owner read and write, group read.
FILE_MODE = 0o640


def security_check_directory() -> Path:
    return Path(workspace_root()) / _ROOT


def incoming_directory() -> Path:
    """Unprocessed originals. They may hold secrets: never back this up."""
    return security_check_directory() / _INCOMING


def incoming_document_path(run_id: uuid.UUID) -> Path:
    return incoming_directory() / f"{run_id}{SUFFIX}"


def temporary_path(destination: Path) -> Path:
    return destination.with_name(f".{destination.name}.tmp")


def cleaned_document_relative_path(project_id: uuid.UUID, run_id: uuid.UUID) -> str:
    """The value of ``security_check_runs.document_path``."""
    return f"{_ROOT}/{project_id}/{run_id}{SUFFIX}"


def cleaned_document_path(project_id: uuid.UUID, run_id: uuid.UUID) -> Path:
    return Path(workspace_root()) / cleaned_document_relative_path(project_id, run_id)


def parse_file_name(name: str) -> tuple[uuid.UUID, bool] | None:
    """``(run_id, is_temporary)`` for a name this module writes, else ``None``."""
    temporary = name.startswith(".") and name.endswith(TEMPORARY_SUFFIX)
    if temporary:
        stem = name[1 : -len(TEMPORARY_SUFFIX)]
    elif name.endswith(SUFFIX):
        stem = name[: -len(SUFFIX)]
    else:
        return None
    try:
        run_id = uuid.UUID(stem)
    except ValueError:
        return None
    # ``uuid.UUID`` also accepts braces and missing dashes; we never write those.
    return (run_id, temporary) if str(run_id) == stem else None


@contextmanager
def atomic_file(destination: Path) -> Iterator[IO[bytes]]:
    """Write ``destination`` through a temporary file, ``fsync`` and rename.

    A temporary file left by a writer that died is removed first. ``O_EXCL``
    then refuses whatever might be planted at that path in between.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = temporary_path(destination)
    temporary.unlink(missing_ok=True)
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
        with os.fdopen(descriptor, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    except BaseException:
        remove_quietly(temporary)
        raise


@contextmanager
def atomic_gzip_file(destination: Path) -> Iterator[IO[bytes]]:
    with atomic_file(destination) as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed:
            yield cast("IO[bytes]", compressed)


def remove_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def remove_original(run_id: uuid.UUID) -> None:
    """Remove the unprocessed original and any unfinished write of it.

    Raises ``OSError`` when it cannot: the caller logs that, because a file
    left here may hold secrets.
    """
    path = incoming_document_path(run_id)
    temporary_path(path).unlink(missing_ok=True)
    path.unlink(missing_ok=True)


def remove_cleaned_copy(project_id: uuid.UUID, run_id: uuid.UUID) -> None:
    path = cleaned_document_path(project_id, run_id)
    remove_quietly(temporary_path(path))
    remove_quietly(path)


__all__ = [
    "FILE_MODE",
    "SUFFIX",
    "atomic_file",
    "atomic_gzip_file",
    "cleaned_document_path",
    "cleaned_document_relative_path",
    "incoming_directory",
    "incoming_document_path",
    "parse_file_name",
    "remove_cleaned_copy",
    "remove_original",
    "remove_quietly",
    "security_check_directory",
    "temporary_path",
]
