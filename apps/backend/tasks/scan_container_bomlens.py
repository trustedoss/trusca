# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A container image scan on the BomLens engine (``SCAN_CONTAINER_ENGINE=bomlens``, preview).

``tasks.scan_container`` checks the scan row and the registry allow-list for
either engine, then hands an engine scan here. One container does the scan:
the BomLens image in ``MODE=IMAGE`` reads the image from its registry (syft),
reads the Debian packages' licences (Trivy) and matches the SBOM against the
worker's Trivy database (``integrations.bomlens.engine.run_image``).
BomLens Portal then persists the result through the same adapter a BomLens source scan
uses (``tasks.bomlens_result.apply_bomlens_result``): components, declared
licences, dependency edges, vulnerabilities, the image OS, stage outcomes, and
the rule that a vulnerability scan that did not end ``ok`` fails the scan.

Progress uses the in-process container stages, in the same order:
``bootstrap``, ``trivy`` (the engine container), ``persist``, ``finalize``.

Registry credentials are not passed to the engine. The in-process path hands
Trivy a ``config.json`` in a folder outside the scan workspace and keeps the
credential out of the scanner's environment (``tasks._registry_auth``). The
engine container can be given neither: its mounts come only from the scan
workspace, which ``scripts/backup.sh`` archives, and an environment variable
would put the credential in the environment of syft and Trivy while they parse
the image, and in the container's configuration. So an image whose registry
has a stored credential is refused here, before any container starts, with a
message that says how to scan it (``SCAN_CONTAINER_ENGINE=inprocess``). An
image on a registry with no stored credential is read anonymously, as the
in-process path reads it.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import uuid
from pathlib import Path
from typing import Any, Final

import structlog
from sqlalchemy import select

from core.config import scan_engine_backend
from core.db import sync_session_scope
from integrations.bomlens import engine as bomlens_engine
from models import Project, RegistryCredential, Scan, Team
from services.registry_allowlist import allowed_registries, split_registry_host
from tasks._progress import make_line_callback
from tasks.bomlens_result import (
    ENGINE_METADATA_KEY,
    apply_bomlens_result,
    engine_record_without_result,
)

log = structlog.get_logger("tasks.scan_container_bomlens")

#: Where the run's execution record is kept in ``scan_metadata`` (the same key
#: as a BomLens source scan; ``mode`` says which kind of run it was).
ENGINE_RUN_METADATA_KEY: Final = "scan_engine_run"


class RegistryCredentialNotPassed(bomlens_engine.BomLensEngineError):
    """The image's registry has a stored credential the engine does not take."""


class InternalRegistryRefused(bomlens_engine.BomLensEngineError):
    """The image's registry is an address on the local machine or network."""


def _host_without_port(host: str) -> str:
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    name, sep, port = host.rpartition(":")
    return name if sep and port.isdigit() else host


def is_internal_registry(host: str) -> bool:
    """Whether ``host`` names this machine or an address rather than a registry name.

    ``localhost`` (and ``*.localhost``) and every IP literal, in any spelling
    a resolver accepts (``127.1``, ``0x7f000001``, ``[::1]``): the engine
    container reaches the network from the egress network, and an image
    reference is chosen by whoever starts the scan. A literal that is a
    public address is refused as well: a registry is named, and a literal is
    how a reference reaches a private, link-local or loopback address without
    a DNS name. A DNS name that resolves to such an address is not caught
    here; the egress network's firewall is the place for that (the
    administrator guide gives the rule).
    """
    name = _host_without_port(host.strip().lower()).rstrip(".")
    if not name:
        return False
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fx.]{1,64}", name):
        try:
            socket.inet_aton(name)
            return True
        except OSError:
            return False
    return False


def internal_registry_refusal(host: str) -> str:
    """The scan error for an IP-literal or local registry with an empty allow-list."""
    return (
        f"registry {host!r} is an IP address or the local machine, and "
        "CONTAINER_SCAN_ALLOWED_REGISTRIES is empty; the BomLens engine reads such a "
        "registry only when the list names it"
    )


def credential_refusal(host: str) -> str:
    """The scan error for an image on a registry with a stored credential.

    Quoted in the administrator guide; a guard test keeps the two equal.
    """
    return (
        f"registry {host!r} has a stored registry credential, and the BomLens engine "
        "does not pass registry credentials to its container; scan this image with "
        "SCAN_CONTAINER_ENGINE=inprocess"
    )


def _stored_credential_exists(scan_uuid: uuid.UUID, image_ref: str) -> bool:
    """Whether the scan's organization stored a credential for the image's registry.

    Only the row's existence is read; the credential is never decrypted on
    this path.
    """
    host = split_registry_host(image_ref)
    with sync_session_scope() as session:
        found = session.execute(
            select(RegistryCredential.id)
            .select_from(Scan)
            .join(Project, Project.id == Scan.project_id)
            .join(Team, Team.id == Project.team_id)
            .join(
                RegistryCredential,
                RegistryCredential.organization_id == Team.organization_id,
            )
            .where(Scan.id == scan_uuid, RegistryCredential.registry_host == host)
            .limit(1)
        ).scalar_one_or_none()
    return found is not None


def _project_identity(scan_uuid: uuid.UUID) -> tuple[str, str]:
    """``PROJECT_NAME`` and ``PROJECT_VERSION`` for BomLens (it names its files after them)."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        project = session.get(Project, scan.project_id) if scan is not None else None
        name = project.name if project is not None else "image"
        version = (scan.ref if scan is not None else None) or scan_uuid.hex[:12]
    return name, version


def _record_engine_run(scan_uuid: uuid.UUID, record: bomlens_engine.RunRecord) -> None:
    """Keep what the runner did on the scan; best-effort, in its own transaction."""
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is None:
                return
            metadata: dict[str, Any] = dict(scan.scan_metadata or {})
            metadata[ENGINE_RUN_METADATA_KEY] = record.metadata or {}
            # Which engine and image ran, even when no result is read:
            # the manifest's own record replaces this one when there is.
            metadata[ENGINE_METADATA_KEY] = engine_record_without_result(
                record.image_ref, record.image_digest
            )
            scan.scan_metadata = metadata
            session.commit()
    except Exception:  # noqa: BLE001 - a record of the run must not fail it
        log.warning("bomlens_run_record_failed", exc_info=True)


def _is_cancelled(scan_uuid: uuid.UUID) -> bool:
    """Whether the scan is no longer ``running`` (polled while the container runs)."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        return (scan.status if scan is not None else None) != "running"


def require_running(scan_uuid: uuid.UUID) -> None:
    """Stop when the scan is no longer ``running`` (it was cancelled).

    worker-engine takes no Celery remote control, so a revoke does not reach
    this task; the reaper removes a cancelled scan's container and this check
    keeps the task from writing over the cancellation.
    """
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        status = scan.status if scan is not None else None
    if status != "running":
        raise bomlens_engine.EngineScanCancelled(f"scan is {status}")


def run_bomlens_container_pipeline(
    *,
    scan_uuid: uuid.UUID,
    image_ref: str,
    workspace: Path,
    set_stage: Any,
    mark_succeeded: Any,
) -> None:
    """Scan ``image_ref`` with the BomLens engine and finish the scan.

    ``set_stage`` and ``mark_succeeded`` are the container pipeline's own
    writers (``tasks.scan_container``), so both engines report the same
    stages and percents. Raises a
    :class:`~integrations.bomlens.contract.BomLensError` when the image cannot
    be scanned or its result cannot become a succeeded scan, and
    :class:`~integrations.bomlens.engine.EngineScanCancelled` when the scan
    was cancelled meanwhile.
    """
    # Checked before anything else, the reference first: neither needs Docker.
    target = bomlens_engine.image_target(image_ref)
    host = split_registry_host(image_ref)
    # With an allow-list the operator chose the registries (the task checked
    # it already); without one, an address is not a registry anyone chose.
    if not allowed_registries() and is_internal_registry(host):
        raise InternalRegistryRefused(internal_registry_refusal(host))
    if _stored_credential_exists(scan_uuid, image_ref):
        raise RegistryCredentialNotPassed(credential_refusal(split_registry_host(image_ref)))
    # On Kubernetes the worker reaches the API with its service account token,
    # which the backend checks when it is built; there is no docker CLI.
    if scan_engine_backend() == "docker" and shutil.which("docker") is None:
        raise bomlens_engine.BomLensEngineError(
            "the BomLens engine needs the docker CLI and a Docker endpoint on the worker"
        )
    name, version = _project_identity(scan_uuid)
    workspace.mkdir(parents=True, exist_ok=True)

    require_running(scan_uuid)
    set_stage(scan_uuid, "trivy")
    log.info("bomlens_image_scan_start", stage="trivy")
    try:
        run = bomlens_engine.run_image(
            scan_uuid=scan_uuid,
            scan_dir=workspace,
            target=target,
            project=name,
            version=version,
            line_sink=lambda stage: make_line_callback(scan_uuid, stage=stage),
            is_cancelled=lambda: _is_cancelled(scan_uuid),
            on_finish=lambda record: _record_engine_run(scan_uuid, record),
        )
    except bomlens_engine.EngineWroteNoResult:
        # A run that left no result says why (its exit and last output lines);
        # checked after the cancellation, so a cancelled scan stays cancelled.
        require_running(scan_uuid)
        raise
    require_running(scan_uuid)
    set_stage(scan_uuid, "persist")
    # The container has exited (the runner guarantees it); the verified copies
    # go to a folder no container ever mounted.
    apply_bomlens_result(
        scan_uuid=scan_uuid,
        output_dir=run.output_dir,
        source_dir=None,
        artifact_dir=run.verified_dir,
        container_image=True,
    )

    require_running(scan_uuid)
    set_stage(scan_uuid, "finalize")
    # A cancel can still land between that check and this write; the writer
    # records success only over "running", so the cancellation stands.
    mark_succeeded(scan_uuid)


__all__ = [
    "ENGINE_RUN_METADATA_KEY",
    "InternalRegistryRefused",
    "RegistryCredentialNotPassed",
    "credential_refusal",
    "internal_registry_refusal",
    "is_internal_registry",
    "require_running",
    "run_bomlens_container_pipeline",
]
