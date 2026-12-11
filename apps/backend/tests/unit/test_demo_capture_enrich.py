# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The demo data step, run against a fake API.

The real run is the CI capture job: a seeded database, a writable backend and
a worker (ci.yml, static-demo-capture). These tests drive the same code
against an in-memory API so each way it can stop is seen: a scan or a run
that does not finish, one that never finishes, a refused upload, a database
that already has the projects, a seed without the expected group.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from scripts.demo_capture import enrich
from scripts.demo_capture.capture import CaptureError
from scripts.demo_capture.datasets import DATASETS, SEEDED_PROJECT_SARIF, Dataset, SarifUpload
from scripts.demo_capture.enrich import Enricher


def _dataset(tmp_path: Path, slug: str = "app", group: str = "backend") -> Dataset:
    sbom = tmp_path / f"{slug}.cdx.json"
    sbom.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
    sarif = tmp_path / f"{slug}.sarif"
    sarif.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    return Dataset(
        slug=slug,
        name=slug,
        group_slug=group,
        description="An app.",
        git_url="https://example.invalid/app.git",
        declared_license="MIT",
        release="1.0.0",
        ref="refs/heads/main",
        commit_sha="a" * 40,
        sbom=sbom,
        sarif=(SarifUpload("iac", sarif),),
    )


class FakeApi:
    """A writable backend with one group and one seeded project."""

    def __init__(self) -> None:
        self.projects: dict[str, str] = {"portal-api": "p-seed"}
        self.scan_polls_left = 1
        self.scan_end = "succeeded"
        self.run_end = "completed"
        self.refuse: dict[str, int] = {}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        for prefix, status in self.refuse.items():
            if path.startswith(prefix):
                return httpx.Response(status, json={"detail": "refused"})
        if request.method == "POST" and path == "/auth/login":
            return httpx.Response(200, json={"access_token": "tok-0123456789"})
        assert request.headers["authorization"] == "Bearer tok-0123456789"
        if path == "/v1/groups":
            return httpx.Response(200, json={"items": [{"id": "g-backend", "slug": "backend"}]})
        if path == "/v1/projects" and request.method == "GET":
            items = [{"id": i, "slug": s} for s, i in self.projects.items()]
            return httpx.Response(200, json={"items": items})
        if path == "/v1/projects" and request.method == "POST":
            body = json.loads(request.content)
            self.projects[body["slug"]] = f"p-{body['slug']}"
            return httpx.Response(201, json={"id": f"p-{body['slug']}"})
        if path.endswith("/sbom-ingest"):
            return httpx.Response(202, json={"id": "s1", "status": "queued"})
        if path == "/v1/scans/s1":
            if self.scan_polls_left > 0:
                self.scan_polls_left -= 1
                return httpx.Response(200, json={"id": "s1", "status": "running"})
            return httpx.Response(200, json={"id": "s1", "status": self.scan_end})
        if path.endswith("/security-checks/sarif"):
            return httpx.Response(202, json={"run_id": "r1", "processing_status": "queued"})
        if path == "/v1/security-check-runs/r1":
            return httpx.Response(200, json={"run_id": "r1", "processing_status": self.run_end})
        if path.endswith("/components"):
            return httpx.Response(200, json={"items": [], "total": 12})
        if path.endswith("/vulnerabilities"):
            return httpx.Response(200, json={"items": [], "total": 34})
        return httpx.Response(404, json={"detail": "not found"})

    def posted(self, suffix: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "POST" and r.url.path.endswith(suffix)]


@pytest.fixture
def api() -> FakeApi:
    return FakeApi()


def _enricher(api: FakeApi, **kwargs: Any) -> tuple[Enricher, list[float]]:
    slept: list[float] = []
    client = httpx.Client(base_url="http://backend", transport=httpx.MockTransport(api))
    return Enricher(client, "tok-0123456789", sleep=slept.append, **kwargs), slept


def _seeded(tmp_path: Path) -> dict[str, tuple[SarifUpload, ...]]:
    sarif = tmp_path / "seeded.sarif"
    sarif.write_text("{}", encoding="utf-8")
    return {"portal-api": (SarifUpload("dast", sarif),)}


def test_a_run_creates_uploads_and_waits(api: FakeApi, tmp_path: Path) -> None:
    enricher, slept = _enricher(api, interval=0.5)
    summary = enrich.enrich(enricher, [_dataset(tmp_path)], _seeded(tmp_path))

    created = json.loads(api.posted("/v1/projects")[0].content)
    assert created == {
        "team_id": "g-backend",
        "name": "app",
        "slug": "app",
        "description": "An app.",
        "git_url": "https://example.invalid/app.git",
        "default_branch": "main",
        "declared_license": "MIT",
    }
    ingest = api.posted("/sbom-ingest")
    assert [r.url.path for r in ingest] == ["/v1/projects/p-app/sbom-ingest"]
    body = ingest[0].content.decode()
    assert '"bomFormat": "CycloneDX"' in body
    assert 'name="release"\r\n\r\n1.0.0' in body
    # One poll found the scan running, so the step waited once.
    assert slept == [0.5]

    uploads = api.posted("/security-checks/sarif")
    assert [r.url.path for r in uploads] == [
        "/v1/projects/p-app/security-checks/sarif",
        "/v1/projects/p-seed/security-checks/sarif",
    ]
    first, seeded = (r.content.decode() for r in uploads)
    assert 'name="check_type"\r\n\r\niac' in first
    assert f'name="commit_sha"\r\n\r\n{"a" * 40}' in first
    assert 'name="check_type"\r\n\r\ndast' in seeded
    assert "commit_sha" not in seeded

    assert "| app | 12 | 34 | 1 |" in summary
    assert "2 security check runs in all, 1 of them in seeded projects." in summary


def test_a_tag_ref_sets_no_default_branch(api: FakeApi, tmp_path: Path) -> None:
    dataset = _dataset(tmp_path)
    tagged = Dataset(**{**dataset.__dict__, "ref": "refs/tags/v1.0.0"})
    enricher, _ = _enricher(api)
    enrich.enrich(enricher, [tagged], {})
    assert json.loads(api.posted("/v1/projects")[0].content)["default_branch"] is None


@pytest.mark.parametrize("end", ["failed", "cancelled"])
def test_a_scan_that_does_not_succeed_stops_the_step(
    api: FakeApi, tmp_path: Path, end: str
) -> None:
    api.scan_end = end
    enricher, _ = _enricher(api)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(enricher, [_dataset(tmp_path)], {})
    assert exc.value.problems == [f"app: the SBOM scan ended {end}"]
    assert not api.posted("/security-checks/sarif")


def test_a_run_that_fails_stops_the_step(api: FakeApi, tmp_path: Path) -> None:
    api.run_end = "failed"
    enricher, _ = _enricher(api)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(enricher, [_dataset(tmp_path)], {})
    assert exc.value.problems == ["app: the iac run ended failed"]


def test_a_scan_that_never_finishes_times_out(api: FakeApi, tmp_path: Path) -> None:
    api.scan_polls_left = 10**6
    now = [0.0]

    def clock() -> float:
        now[0] += 4.0
        return now[0]

    enricher, slept = _enricher(api, timeout=10.0, clock=clock)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(enricher, [_dataset(tmp_path)], {})
    assert exc.value.problems == ["/v1/scans/s1 still running after 10 seconds"]
    assert len(slept) == 2


def test_a_refused_upload_stops_the_step_with_its_reason(api: FakeApi, tmp_path: Path) -> None:
    api.refuse["/v1/projects/p-app/security-checks"] = 503
    enricher, _ = _enricher(api)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(enricher, [_dataset(tmp_path)], {})
    assert exc.value.problems == [
        "POST /v1/projects/p-app/security-checks/sarif answered 503, expected 202: refused"
    ]


def test_a_failed_read_stops_the_step(api: FakeApi, tmp_path: Path) -> None:
    api.refuse["/v1/groups"] = 500
    enricher, _ = _enricher(api)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(enricher, [_dataset(tmp_path)], {})
    assert exc.value.problems == ["GET /v1/groups?page=1&page_size=50 answered 500"]


def test_a_database_that_has_the_projects_is_refused(api: FakeApi, tmp_path: Path) -> None:
    api.projects["app"] = "p-old"
    enricher, _ = _enricher(api)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(enricher, [_dataset(tmp_path)], {})
    assert exc.value.problems == ["the database already has the dataset projects ['app']"]
    assert not api.posted("/v1/projects")


def test_a_seed_without_the_group_or_project_is_refused(api: FakeApi, tmp_path: Path) -> None:
    sarif = tmp_path / "x.sarif"
    sarif.write_text("{}", encoding="utf-8")
    enricher, _ = _enricher(api)
    with pytest.raises(CaptureError) as exc:
        enrich.enrich(
            enricher,
            [_dataset(tmp_path, group="mobile")],
            {"nowhere": (SarifUpload("sast", sarif),)},
        )
    assert exc.value.problems == [
        "the seed has no group or project mobile",
        "the seed has no group or project nowhere",
    ]


def test_the_default_datasets_reach_every_project(api: FakeApi) -> None:
    api.projects.update({slug: f"p-{slug}" for slug in SEEDED_PROJECT_SARIF})

    def groups(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/groups":
            items = [{"id": f"g-{d.group_slug}", "slug": d.group_slug} for d in DATASETS]
            return httpx.Response(200, json={"items": items})
        return api(request)

    client = httpx.Client(base_url="http://backend", transport=httpx.MockTransport(groups))
    summary = enrich.enrich(Enricher(client, "tok-0123456789", sleep=lambda _: None))
    for dataset in DATASETS:
        assert f"| {dataset.slug} | 12 | 34 | {len(dataset.sarif)} |" in summary


def test_main_signs_in_and_writes_the_summary(
    api: FakeApi,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(enrich, "DATASETS", (_dataset(tmp_path),))
    monkeypatch.setattr(enrich, "SEEDED_PROJECT_SARIF", {})
    monkeypatch.setattr(httpx, "Client", _patched_client(api))
    monkeypatch.setenv("DEMO_SUPER_ADMIN_PASSWORD", "pinned-password-1")
    summary = tmp_path / "summary.md"
    assert enrich.main(["--base-url", "http://backend", "--summary", str(summary)]) == 0
    login = json.loads(api.requests[0].content)
    assert login == {"email": "explore@demo.trustedoss.dev", "password": "pinned-password-1"}
    assert "| app | 12 | 34 | 1 |" in summary.read_text(encoding="utf-8")
    assert "| app | 12 | 34 | 1 |" in capsys.readouterr().out


def test_main_reports_a_failed_sign_in(
    api: FakeApi, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api.refuse["/auth/login"] = 401
    monkeypatch.setattr(httpx, "Client", _patched_client(api))
    assert enrich.main(["--base-url", "http://backend"]) == 1
    assert "sign-in answered 401" in capsys.readouterr().err


def _patched_client(api: FakeApi) -> Any:
    real = httpx.Client

    def make(**kwargs: Any) -> httpx.Client:
        return real(base_url=kwargs["base_url"], transport=httpx.MockTransport(api))

    return make
