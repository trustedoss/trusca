# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Add the real scan data in ``datasets`` to a freshly seeded demo stack.

    cd apps/backend
    python -m scripts.demo_capture.enrich --base-url http://localhost:8000

Runs after ``seed_demo --demo-only`` and before the backend is restarted
read-only for the capture: it writes. It needs a scan worker and a security
check worker consuming the stack's queues, and a Trivy database on the scan
worker. Everything goes through the public API, signed in as the seeded
super admin, so the rows are the ones a real upload makes:

1. each dataset's project is created in its seeded group;
2. its SBOM is uploaded to ``sbom-ingest`` and the scan is waited for;
3. its SARIF documents, and the ones for seeded projects, are uploaded to
   ``security-checks/sarif`` and each run is waited for.

A scan or a run that does not finish as succeeded/completed fails the step.
The summary (components and vulnerability findings per project) goes to
stdout and, with ``--summary``, to a file.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

import httpx

from scripts.demo_capture.capture import CaptureError, Response
from scripts.demo_capture.datasets import (
    DATASETS,
    SEEDED_PROJECT_SARIF,
    Dataset,
    SarifUpload,
)
from scripts.demo_capture.plan import ACCOUNTS, SEED_DEFAULT_PASSWORD

SCAN_DONE = frozenset({"succeeded", "failed", "cancelled"})
RUN_DONE = frozenset({"completed", "failed"})


class Client(Protocol):
    """The part of an HTTP client the enrichment uses (httpx.Client fits)."""

    def get(self, url: str, *, headers: Mapping[str, str]) -> Response: ...

    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        data: Mapping[str, str] | None = None,
        files: Mapping[str, tuple[str, bytes, str]] | None = None,
    ) -> Response: ...


def _body(response: Response) -> Any:
    return json.loads(response.content) if response.content else None


class Enricher:
    """One signed-in pass over the datasets."""

    def __init__(
        self,
        client: Client,
        token: str,
        *,
        timeout: float = 900.0,
        interval: float = 2.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.client = client
        self.headers = {"Authorization": f"Bearer {token}"}
        self.timeout = timeout
        self.interval = interval
        self.sleep = sleep
        self.clock = clock

    def _get(self, path: str) -> Any:
        response = self.client.get(path, headers=self.headers)
        if response.status_code != 200:
            raise CaptureError([f"GET {path} answered {response.status_code}"])
        return _body(response)

    def _post(self, path: str, expected: int, **kwargs: Any) -> Any:
        response = self.client.post(path, headers=self.headers, **kwargs)
        if response.status_code != expected:
            detail = (_body(response) or {}).get("detail", "") if response.content else ""
            raise CaptureError(
                [f"POST {path} answered {response.status_code}, expected {expected}: {detail}"]
            )
        return _body(response)

    def _wait(self, path: str, field: str, done: frozenset[str]) -> dict[str, Any]:
        deadline = self.clock() + self.timeout
        while True:
            body: dict[str, Any] = self._get(path)
            if body.get(field) in done:
                return body
            if self.clock() >= deadline:
                raise CaptureError(
                    [f"{path} still {body.get(field)} after {self.timeout:.0f} seconds"]
                )
            self.sleep(self.interval)

    def group_ids(self) -> dict[str, str]:
        body = self._get("/v1/groups?page=1&page_size=50")
        return {item["slug"]: item["id"] for item in body["items"]}

    def project_ids(self) -> dict[str, str]:
        body = self._get("/v1/projects?page=1&size=100")
        return {item["slug"]: item["id"] for item in body["items"]}

    def create_project(self, dataset: Dataset, team_id: str) -> str:
        body = self._post(
            "/v1/projects",
            201,
            json={
                "team_id": team_id,
                "name": dataset.name,
                "slug": dataset.slug,
                "description": dataset.description,
                "git_url": dataset.git_url,
                "default_branch": dataset.ref.removeprefix("refs/heads/")
                if dataset.ref.startswith("refs/heads/")
                else None,
                "declared_license": dataset.declared_license,
            },
        )
        return str(body["id"])

    def ingest_sbom(self, project_id: str, dataset: Dataset) -> dict[str, Any]:
        scan = self._post(
            f"/v1/projects/{project_id}/sbom-ingest",
            202,
            files={
                "sbom": (
                    dataset.sbom.name,
                    dataset.sbom.read_bytes(),
                    "application/vnd.cyclonedx+json",
                )
            },
            data={"ref": dataset.ref, "release": dataset.release},
        )
        finished = self._wait(f"/v1/scans/{scan['id']}", "status", SCAN_DONE)
        if finished["status"] != "succeeded":
            raise CaptureError([f"{dataset.slug}: the SBOM scan ended {finished['status']}"])
        return finished

    def upload_sarif(
        self, project_id: str, label: str, upload: SarifUpload, fields: Mapping[str, str]
    ) -> dict[str, Any]:
        accepted = self._post(
            f"/v1/projects/{project_id}/security-checks/sarif",
            202,
            files={"sarif": (upload.path.name, upload.path.read_bytes(), "application/sarif+json")},
            data={"check_type": upload.check_type, "trigger": "push", **fields},
        )
        run = self._wait(
            f"/v1/security-check-runs/{accepted['run_id']}", "processing_status", RUN_DONE
        )
        if run["processing_status"] != "completed":
            raise CaptureError(
                [f"{label}: the {upload.check_type} run ended {run['processing_status']}"]
            )
        return run

    def counts(self, project_id: str) -> tuple[int, int]:
        """Components and vulnerability findings of the project's latest scan."""
        components = self._get(f"/v1/projects/{project_id}/components?limit=1&offset=0")
        findings = self._get(f"/v1/projects/{project_id}/vulnerabilities?limit=1&offset=0")
        return int(components["total"]), int(findings["total"])


def enrich(
    enricher: Enricher,
    datasets: Sequence[Dataset] | None = None,
    seeded_sarif: Mapping[str, Sequence[SarifUpload]] | None = None,
) -> str:
    """Add *datasets* and *seeded_sarif* (by default the module's); returns a summary."""
    datasets = DATASETS if datasets is None else datasets
    seeded_sarif = SEEDED_PROJECT_SARIF if seeded_sarif is None else seeded_sarif
    groups = enricher.group_ids()
    existing = enricher.project_ids()
    clash = sorted({d.slug for d in datasets} & set(existing))
    if clash:
        raise CaptureError([f"the database already has the dataset projects {clash}"])
    missing = sorted({d.group_slug for d in datasets} - set(groups))
    missing += sorted(set(seeded_sarif) - set(existing))
    if missing:
        raise CaptureError([f"the seed has no group or project {name}" for name in missing])

    rows: list[str] = []
    runs = 0
    for dataset in datasets:
        project_id = enricher.create_project(dataset, groups[dataset.group_slug])
        enricher.ingest_sbom(project_id, dataset)
        for upload in dataset.sarif:
            enricher.upload_sarif(
                project_id,
                dataset.slug,
                upload,
                {"commit_sha": dataset.commit_sha, "ref": dataset.ref},
            )
            runs += 1
        components, findings = enricher.counts(project_id)
        rows.append(f"| {dataset.slug} | {components} | {findings} | {len(dataset.sarif)} |")
    for slug, uploads in seeded_sarif.items():
        for upload in uploads:
            enricher.upload_sarif(existing[slug], slug, upload, {})
            runs += 1
    lines = [
        "## Demo data added",
        "",
        "| Project | Components | Vulnerability findings | Security check runs |",
        "|---|---|---|---|",
        *rows,
        "",
        f"{runs} security check runs in all, "
        f"{sum(len(u) for u in seeded_sarif.values())} of them in seeded projects.",
    ]
    return "\n".join(lines) + "\n"


def sign_in(client: Client, password: str) -> str:
    response = client.post("/auth/login", json={"email": ACCOUNTS["explore"], "password": password})
    if response.status_code != 200:
        raise CaptureError([f"sign-in answered {response.status_code}"])
    return str(json.loads(response.content)["access_token"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scripts.demo_capture.enrich")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--summary", type=Path, help="also write the Markdown summary here")
    parser.add_argument(
        "--timeout", type=float, default=900.0, help="seconds to wait for each scan or run"
    )
    args = parser.parse_args(argv)
    password = os.getenv("DEMO_SUPER_ADMIN_PASSWORD") or SEED_DEFAULT_PASSWORD
    try:
        with httpx.Client(base_url=args.base_url, timeout=120.0) as client:
            token = sign_in(client, password)
            summary = enrich(Enricher(client, token, timeout=args.timeout))
    except CaptureError as exc:
        print("adding the demo data failed:", file=sys.stderr)
        for line in exc.problems:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(summary)
    if args.summary:
        args.summary.write_text(summary, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
