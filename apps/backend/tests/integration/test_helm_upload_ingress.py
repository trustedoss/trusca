# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Body limits of the chart's Ingresses, and who fills the shared Trivy cache."""

from __future__ import annotations

import re
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from core import config
from main import app
from services import source_archive_service, vex_import

CHART_DIR = Path(__file__).resolve().parents[4] / "charts" / "trustedoss"
HELM = shutil.which("helm")
pytestmark = pytest.mark.skipif(HELM is None, reason="helm is not installed")

MIB = 1024 * 1024
BODY_SIZE = "nginx.ingress.kubernetes.io/proxy-body-size"

_VALUES: dict[str, Any] = {
    "env": {
        "secret": {
            "secretKey": "ci-golden-secret-key-0123456789abcdef",
            "apiKeyHmacSecret": "ci-golden-hmac-key-abcdef0123456789",
            "githubAppEncryptionKey": "ci-golden-github-app-key-YWJjZGVmMDEyMzQ1Njc4OQ==",
        }
    },
    "postgres": {"auth": {"password": "ci-golden-pw"}},
    "ingress": {"host": "trustedoss.ci-golden.example.com"},
    "networkPolicy": {
        "enabled": True,
        "workerEngine": {
            "apiServerEgress": [
                {"to": [{"ipBlock": {"cidr": "10.0.0.1/32"}}], "ports": [{"port": 6443}]}
            ]
        },
    },
}


def _render(tmp_path: Path, ingress: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    values = {**_VALUES, "ingress": {**_VALUES["ingress"], **(ingress or {})}}
    path = tmp_path / "values.yaml"
    path.write_text(yaml.safe_dump(values))
    assert HELM is not None
    done = subprocess.run(  # noqa: S603 - fixed argv, test only
        [HELM, "template", "t", str(CHART_DIR), "-f", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    return [d for d in yaml.safe_load_all(done.stdout) if isinstance(d, dict)]


def _ingresses(docs: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    found = [d for d in docs if d["kind"] == "Ingress"]
    (main,) = [d for d in found if "-upload-" not in d["metadata"]["name"]]
    return main, [d for d in found if d is not main]


def _bytes(size: str) -> int:
    assert size.endswith("m"), size
    return int(size[:-1]) * MIB


def _limit_for(docs: list[dict[str, Any]], url: str) -> int:
    """The limit ingress-nginx applies: an upload regex if one matches, else main."""
    main, uploads = _ingresses(docs)
    matching = [
        i
        for i in uploads
        if re.match(i["spec"]["rules"][0]["http"]["paths"][0]["path"], url, re.IGNORECASE)
    ]
    assert len(matching) <= 1, url
    return _bytes((matching[0] if matching else main)["metadata"]["annotations"][BODY_SIZE])


def _multipart_routes() -> set[str]:
    return {
        path
        for path, operations in app.openapi()["paths"].items()
        for operation in operations.values()
        if "multipart/form-data" in operation.get("requestBody", {}).get("content", {})
    }


def _app_limits() -> dict[str, int]:
    return {
        "/v1/admin/backup/restore": 10 * 1024 * MIB,
        "/v1/projects/{project_id}/sbom-ingest": config.sbom_ingest_max_bytes(),
        "/v1/projects/{project_id}/source-archive": source_archive_service._max_upload_bytes(),
        "/v1/projects/{project_id}/vex/import": vex_import._max_document_bytes(),
        "/v1/projects/{project_id}/security-checks/sarif": (
            config.security_check_upload_max_bytes()
        ),
    }


def test_the_proxy_lets_every_upload_reach_the_application(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in (
        "SBOM_INGEST_MAX_BYTES",
        "SOURCE_ARCHIVE_MAX_BYTES",
        "VEX_IMPORT_MAX_BYTES",
        "SECURITY_CHECK_UPLOAD_MAX_BYTES",
    ):
        monkeypatch.delenv(name, raising=False)
    limits = _app_limits()
    # A new upload route has to be given a limit here.
    assert _multipart_routes() <= set(limits)

    docs = _render(tmp_path)
    for route, limit in limits.items():
        url = route.replace("{project_id}", str(uuid.uuid4()))
        # Strictly above: the multipart framing comes on top of the file.
        assert _limit_for(docs, url) > limit, route


def test_the_backup_limit_is_the_one_the_application_enforces() -> None:
    from api.v1.admin import backup

    assert backup._MAX_UPLOAD_BYTES == _app_limits()["/v1/admin/backup/restore"]


def test_every_other_path_keeps_the_small_limit(tmp_path: Path) -> None:
    docs = _render(tmp_path)
    project = f"/v1/projects/{uuid.uuid4()}"
    for url in (
        "/v1/projects",
        "/v1/admin/backup",
        "/v1/admin/backup/restore-other",
        f"{project}/source-archive-other",
        f"{project}/security-checks",
        "/v1/webhooks/github",
        "/",
    ):
        assert _limit_for(docs, url) == 11 * MIB, url


def test_the_upload_ingresses_copy_access_rules_and_ask_for_no_certificate(
    tmp_path: Path,
) -> None:
    allow = "nginx.ingress.kubernetes.io/whitelist-source-range"
    main, uploads = _ingresses(
        _render(tmp_path, {"annotations": {allow: "10.0.0.0/8", BODY_SIZE: "2m"}})
    )
    assert len(uploads) == 4
    assert main["metadata"]["annotations"][BODY_SIZE] == "2m"
    assert "cert-manager.io/cluster-issuer" in main["metadata"]["annotations"]
    for ingress in uploads:
        annotations = ingress["metadata"]["annotations"]
        assert annotations[allow] == "10.0.0.0/8"
        assert not [key for key in annotations if key.startswith("cert-manager.io/")]
        assert ingress["spec"]["tls"] == main["spec"]["tls"]
        assert annotations[BODY_SIZE] != "2m"
        streamed = ingress["metadata"]["name"].endswith("-upload-backup-restore")
        assert (
            annotations.get("nginx.ingress.kubernetes.io/proxy-request-buffering") == "off"
        ) is streamed


@pytest.mark.parametrize(
    "ingress", [{"className": "alb"}, {"uploads": {"enabled": False}}, {"uploads": None}]
)
def test_one_ingress_for_another_controller_or_when_switched_off(
    tmp_path: Path, ingress: dict[str, Any]
) -> None:
    """``uploads: None`` is what ``helm upgrade --reuse-values`` leaves."""
    _, uploads = _ingresses(_render(tmp_path, ingress))
    assert uploads == []


def test_only_workers_that_can_fetch_the_trivy_database_try_to(tmp_path: Path) -> None:
    deployments = {
        d["metadata"]["labels"]["app.kubernetes.io/component"]: d["spec"]["template"]["spec"]
        for d in _render(tmp_path)
        if d["kind"] == "Deployment"
    }

    def env(component: str) -> dict[str, Any]:
        return {e["name"]: e.get("value") for e in deployments[component]["containers"][0]["env"]}

    assert env("worker-engine")["TRIVY_DB_BOOTSTRAP_ON_START"] == "false"
    # Somebody has to fill the cache the engine worker and its Jobs read.
    for filler in ("worker-default", "worker-scan"):
        assert "TRIVY_DB_BOOTSTRAP_ON_START" not in env(filler)
        (mount,) = [
            m
            for m in deployments[filler]["containers"][0]["volumeMounts"]
            if m["name"] == "trivy-cache"
        ]
        assert not mount.get("readOnly")
        (volume,) = [v for v in deployments[filler]["volumes"] if v["name"] == "trivy-cache"]
        assert volume["persistentVolumeClaim"]["claimName"].endswith("-trivy-cache")
