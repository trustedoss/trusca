# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The security_check files: where they are and how they are written, read and
removed.

They live under their own root (``SECURITY_CHECK_STORAGE_PATH``), not in the
scan workspace.

Two kinds, both gzip, both written to a temporary name and renamed so the final
name never holds a partial file:

* ``incoming/{run_id}.sarif.gz``: the unprocessed original.
  It may hold secrets. It must never be backed up, and it is deleted once the
  run is ``completed`` or ``failed``.
* ``{project_id}/{run_id}.sarif.gz``: the cleaned copy (upload contract
  section 8), kept as evidence and named by
  ``security_check_runs.document_path``, relative to the storage root. The
  SHA-256 of the file is stored with it and checked on every read.

Reads follow no symbolic link below the root.

Who may write or remove a file of an existing run: only the holder of the run
row's lock. The one exception is the first write of an upload, made while its
row is not yet committed and so not visible to anyone else.
"""

from __future__ import annotations

import contextlib
import errno
import gzip
import hashlib
import os
import stat
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, cast

from core.config import security_check_storage_root

_INCOMING = "incoming"
#: Top-level entries of the root that neither backup path archives or a restore
#: removes: the unprocessed originals, and the directory ext4 puts at the root
#: of a fresh volume. ``scripts/backup.sh`` and ``scripts/restore.sh`` carry the
#: same list.
BACKUP_EXCLUDED_DIRECTORIES = (_INCOMING, "lost+found")
SUFFIX = ".sarif.gz"
TEMPORARY_SUFFIX = SUFFIX + ".tmp"
#: Owner read and write, group read.
FILE_MODE = 0o640
#: No cleaned copy comes near this (the largest document limit that can be
#: configured); a longer file is not read into memory.
CLEANED_COPY_MAX_BYTES = 256 * 1024 * 1024


class UnsafeStoredFile(Exception):
    """A symbolic link or something that is not a regular file is in the way."""


class CleanedCopyMissing(Exception):
    """The run keeps no cleaned copy, or its file is gone."""


class CleanedCopyRejected(Exception):
    """What is stored is not what was written."""


def security_check_directory() -> Path:
    return Path(security_check_storage_root())


def incoming_directory() -> Path:
    """Unprocessed originals. They may hold secrets: never back this up."""
    return security_check_directory() / _INCOMING


def incoming_document_path(run_id: uuid.UUID) -> Path:
    return incoming_directory() / f"{run_id}{SUFFIX}"


def temporary_path(destination: Path) -> Path:
    return destination.with_name(f".{destination.name}.tmp")


def cleaned_document_relative_path(project_id: uuid.UUID, run_id: uuid.UUID) -> str:
    """The value of ``security_check_runs.document_path``."""
    return f"{project_id}/{run_id}{SUFFIX}"


def cleaned_document_path(project_id: uuid.UUID, run_id: uuid.UUID) -> Path:
    return security_check_directory() / cleaned_document_relative_path(project_id, run_id)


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


class _HashingWriter:
    """Hashes exactly the bytes that reach the file."""

    def __init__(self, raw: IO[bytes], digest: hashlib._Hash) -> None:
        self._raw = raw
        self._digest = digest

    def write(self, data: bytes) -> int:
        self._digest.update(data)
        return self._raw.write(data)

    def flush(self) -> None:
        self._raw.flush()


@contextmanager
def atomic_gzip_file(destination: Path, digest: hashlib._Hash) -> Iterator[IO[bytes]]:
    """As :func:`atomic_file`, compressed. ``digest`` covers the file's bytes
    once the block has ended."""
    with atomic_file(destination) as raw:
        target = cast("IO[bytes]", _HashingWriter(raw, digest))
        with gzip.GzipFile(filename="", fileobj=target, mode="wb", mtime=0) as compressed:
            yield cast("IO[bytes]", compressed)


@contextmanager
def open_stored_file(path: Path) -> Iterator[IO[bytes]]:
    """Open a file below the storage root for reading, following no link.

    Each component is opened relative to the one before it, so a link cannot be
    slipped in between a check and the open. The root itself is the operator's
    setting and may be a link. ``FileNotFoundError`` and other storage errors
    pass through.
    """
    root = security_check_directory()
    *parents, name = path.relative_to(root).parts
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parents:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
            )
            os.close(directory)
            directory = child
        # O_NONBLOCK: opening a planted FIFO must not wait for a writer.
        descriptor = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafeStoredFile() from None
        raise
    finally:
        os.close(directory)
    # Before ``fdopen``, which refuses a directory itself and leaves the
    # descriptor open.
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise UnsafeStoredFile()
        handle = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with handle:
        yield handle


def read_cleaned_copy(
    project_id: uuid.UUID,
    run_id: uuid.UUID,
    *,
    document_path: str | None,
    sha256: str | None,
) -> bytes:
    """The gzip bytes of a run's cleaned copy, verified. The only way to read one.

    ``document_path`` and ``sha256`` are the run row's. The bytes returned are
    the bytes that were hashed, so the caller must not open the file again.
    """
    if document_path is None or sha256 is None:
        raise CleanedCopyMissing()
    if document_path != cleaned_document_relative_path(project_id, run_id):
        raise CleanedCopyRejected()
    try:
        with open_stored_file(cleaned_document_path(project_id, run_id)) as handle:
            data = handle.read(CLEANED_COPY_MAX_BYTES + 1)
    except FileNotFoundError:
        raise CleanedCopyMissing() from None
    except UnsafeStoredFile:
        raise CleanedCopyRejected() from None
    if len(data) > CLEANED_COPY_MAX_BYTES or hashlib.sha256(data).hexdigest() != sha256:
        raise CleanedCopyRejected()
    return data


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
    "BACKUP_EXCLUDED_DIRECTORIES",
    "CLEANED_COPY_MAX_BYTES",
    "CleanedCopyMissing",
    "CleanedCopyRejected",
    "FILE_MODE",
    "SUFFIX",
    "UnsafeStoredFile",
    "atomic_file",
    "atomic_gzip_file",
    "cleaned_document_path",
    "cleaned_document_relative_path",
    "incoming_directory",
    "incoming_document_path",
    "open_stored_file",
    "parse_file_name",
    "read_cleaned_copy",
    "remove_cleaned_copy",
    "remove_original",
    "remove_quietly",
    "security_check_directory",
    "temporary_path",
]
