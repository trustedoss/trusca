# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""scripts/ci/static_demo_site.py: the static demo's packing, where it may be
attached, and which release's bundle the documentation deploy carries.

These are the decisions the workflows cannot show on a pull request: a pull
request never attaches anything and never deploys the site. So each one is
driven here against a fake ``gh`` that answers the way the real one does,
including its failures, and against archives built by the real ``package``.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tarfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT = REPO_ROOT / "scripts" / "ci" / "static_demo_site.py"
DOCS_CONFIG = REPO_ROOT / "docs-site" / "docusaurus.config.ts"
PATHS_TS = REPO_ROOT / "apps" / "frontend" / "tests" / "static-demo" / "paths.ts"
REPO = "owner/repo"
BASE = "/bomlens-portal/"
SHA = "a" * 40
TAG_OBJECT = "b" * 40


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("_static_demo_site", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


site = _load()


def make_site(root: Path, tag: str, base_path: str = "/bomlens-portal/demo/") -> Path:
    """A walked build as global-setup.ts leaves it."""
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<!doctype html>", encoding="utf-8")
    (root / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    data = root / "data" / tag
    (data / "explore").mkdir(parents=True)
    (data / "manifest.json").write_text('{"format": 1}', encoding="utf-8")
    (data / "explore" / "abc.json").write_text('{"status": 200}', encoding="utf-8")
    (root / "static-demo.json").write_text(
        json.dumps({"format": 1, "base_path": base_path, "data_tag": tag}), encoding="utf-8"
    )
    return root


class FakeGh:
    """Answers ``gh`` the way the real one does for the calls the script makes."""

    def __init__(self, releases: list[dict[str, Any]], assets: dict[str, dict[str, bytes]]):
        self.releases = releases
        self.assets = assets
        self.calls: list[list[str]] = []
        #: tag -> "commit <sha>" or "tag <sha>" (an annotated tag's object)
        self.refs: dict[str, str] = {}
        #: annotated tag object sha -> what it points at
        self.tag_objects: dict[str, str] = {}
        #: tags whose bundle's provenance does not verify
        self.unverified: set[str] = set()
        self.release_fail = 0

    def __call__(self, args: Sequence[str]) -> tuple[int, str, str]:
        args = list(args)
        self.calls.append(args)
        if args[:2] == ["api", "--paginate"]:
            if self.release_fail:
                self.release_fail -= 1
                return 1, "", "HTTP 502: Bad Gateway"
            rows = [
                json.dumps(
                    {
                        "tag_name": r["tag"],
                        "draft": r.get("draft", False),
                        "prerelease": r.get("prerelease", False),
                        "published_at": r.get("published_at"),
                        "assets": sorted(self.assets.get(r["tag"], {})),
                    }
                )
                for r in self.releases
            ]
            return 0, "\n".join(rows) + "\n", ""
        if args[0] == "api" and "/git/ref/tags/" in args[1]:
            tag = args[1].rsplit("/", 1)[1]
            if tag in self.refs:
                return 0, f"{self.refs[tag]}\n", ""
            return 1, "", "gh: Not Found (HTTP 404)"
        if args[0] == "api" and "/git/tags/" in args[1]:
            sha = args[1].rsplit("/", 1)[1]
            if sha in self.tag_objects:
                return 0, f"{self.tag_objects[sha]}\n", ""
            return 1, "", "gh: Not Found (HTTP 404)"
        if args[:2] == ["attestation", "verify"]:
            assert Path(args[2]).is_file(), "verified before it was downloaded"
            tag = args[args.index("--source-ref") + 1].removeprefix("refs/tags/")
            if tag in self.unverified:
                return 1, "", "Error: verifying with issuer\nError: no matching attestations"
            return 0, "", ""
        if args[0] == "api" and "/releases/tags/" in args[1]:
            tag = args[1].rsplit("/", 1)[1]
            for r in self.releases:
                if r["tag"] == tag:
                    state = {
                        "draft": r.get("draft", False),
                        "prerelease": r.get("prerelease", False),
                    }
                    return 0, json.dumps(state), ""
            return 1, "", "gh: Not Found (HTTP 404)"
        if args[:2] == ["release", "download"]:
            tag = args[2]
            folder = Path(args[args.index("-D") + 1])
            patterns = [args[i + 1] for i, a in enumerate(args) if a == "-p"]
            files = self.assets.get(tag, {})
            if not files:
                return 1, "", f"release not found: {tag}"
            for name in patterns:
                if name in files:
                    (folder / name).write_bytes(files[name])
            return 0, "", ""
        raise AssertionError(f"unexpected gh call: {args}")


def packed(tmp: Path, tag: str, **kwargs: str) -> dict[str, bytes]:
    """The two release assets ``package`` makes for ``tag``."""
    root = make_site(tmp / f"site-{tag}", tag, **kwargs)
    out = tmp / f"out-{tag}"
    archive = site.package(root, tag, out)
    return {p.name: p.read_bytes() for p in out.iterdir()} | {archive.name: archive.read_bytes()}


def release(tag: str, published_at: str, **kwargs: Any) -> dict[str, Any]:
    return {"tag": tag, "published_at": published_at, **kwargs}


@pytest.fixture
def build(tmp_path: Path) -> Path:
    root = tmp_path / "build"
    root.mkdir()
    (root / "index.html").write_text("docs", encoding="utf-8")
    return root


# --- the shared base path ---------------------------------------------------


def test_base_url_is_read_from_the_real_docs_config() -> None:
    assert site.docs_base_url(DOCS_CONFIG.read_text(encoding="utf-8")) == BASE


def test_base_url_reader_matches_the_frontend_one() -> None:
    """The walk (paths.ts) and the deploy read baseUrl with the same pattern;
    if one of them changed, the deploy could unpack where the build does not
    point."""
    source = PATHS_TS.read_text(encoding="utf-8")
    assert r'/^\s*baseUrl:\s*"([^"]*)"/gm' in source
    assert site.BASE_URL_RE.pattern == r'^\s*baseUrl:\s*"([^"]*)"'


@pytest.mark.parametrize(
    "config",
    [
        "url: 'x'",
        'baseUrl: "/a/",\n  baseUrl: "/b/",',
        'baseUrl: "bomlens-portal/",',
        'baseUrl: "/bomlens-portal",',
    ],
)
def test_base_url_refuses_what_it_cannot_use(config: str) -> None:
    with pytest.raises(site.SiteError):
        site.docs_base_url(config)


# --- package ----------------------------------------------------------------


def test_package_writes_the_asset_and_its_checksum(tmp_path: Path) -> None:
    files = packed(tmp_path, "v1.2.3")
    name = "bomlens-portal-static-demo-v1.2.3.tar.gz"
    assert sorted(files) == [name, f"{name}.sha256"]
    digest, written = files[f"{name}.sha256"].decode().split()
    assert written == name
    assert digest == site.hashlib.sha256(files[name]).hexdigest()
    with tarfile.open(fileobj=io.BytesIO(files[name]), mode="r:gz") as tar:
        names = set(tar.getnames())
        owners = {(m.uid, m.gid, m.uname) for m in tar.getmembers()}
    assert {"index.html", "static-demo.json", "data/v1.2.3/manifest.json"} <= names
    assert not any(n.startswith("/") or ".." in n for n in names)
    assert owners == {(0, 0, "")}


@pytest.mark.parametrize(
    ("damage", "message"),
    [
        (lambda root: (root / "index.html").unlink(), "index.html"),
        (lambda root: (root / "static-demo.json").unlink(), "static-demo.json is missing"),
        (lambda root: (root / "static-demo.json").write_text("{", encoding="utf-8"), "not JSON"),
        (
            lambda root: (root / "static-demo.json").write_text('{"format": 2}', encoding="utf-8"),
            "format 1",
        ),
        (
            lambda root: (root / "static-demo.json").write_text(
                '{"format": 1, "data_tag": "v1.2.3"}', encoding="utf-8"
            ),
            "no base_path",
        ),
        (lambda root: (root / "data" / "fixture").mkdir(), "only v1.2.3/"),
        (
            lambda root: (root / "data" / "v1.2.3" / "manifest.json").unlink(),
            "manifest.json is missing",
        ),
        (lambda root: (root / "link").symlink_to(root / "index.html"), "link"),
    ],
)
def test_package_refuses_a_build_that_is_not_the_walked_one(
    tmp_path: Path, damage: Any, message: str
) -> None:
    root = make_site(tmp_path / "site", "v1.2.3")
    damage(root)
    with pytest.raises(site.SiteError, match=message):
        site.package(root, "v1.2.3", tmp_path / "out")


def test_package_refuses_a_build_made_for_another_tag(tmp_path: Path) -> None:
    root = make_site(tmp_path / "site", "preview")
    with pytest.raises(site.SiteError, match="expected 'v1.2.3'"):
        site.package(root, "v1.2.3", tmp_path / "out")


@pytest.mark.parametrize("tag", ["", "../x", "a/b", "-v", "v" * 65])
def test_package_refuses_a_tag_that_is_not_a_folder_name(tmp_path: Path, tag: str) -> None:
    with pytest.raises(site.SiteError, match="data folder name"):
        site.check_site(tmp_path, tag)


# --- target -------------------------------------------------------------------


def test_target_attaches_a_published_release_tag_at_its_commit() -> None:
    gh = FakeGh([release("v1.2.3", "2026-12-01T00:00:00Z")], {})
    gh.refs["v1.2.3"] = f"commit {SHA}"
    target = site.attach_target("v1.2.3", REPO, gh, run_ref="refs/tags/v1.2.3")
    assert target == site.Target(True, "v1.2.3", SHA, f"the release v1.2.3 is published, at {SHA}")


def test_target_peels_an_annotated_tag_to_its_commit() -> None:
    """The package step compares HEAD with the commit, not with the name: a
    branch called v1.2.3 must not pass for the tag."""
    gh = FakeGh([release("v1.2.3", "2026-12-01T00:00:00Z")], {})
    gh.refs["v1.2.3"] = f"tag {TAG_OBJECT}"
    gh.tag_objects[TAG_OBJECT] = f"commit {SHA}"
    target = site.attach_target("v1.2.3", REPO, gh, run_ref="refs/tags/v1.2.3")
    assert (target.attach, target.commit) == (True, SHA)


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (f"tree {SHA}", "points at a tree"),
        ("commit nothex", "unexpected"),
        ("", "unexpected"),
    ],
)
def test_target_refuses_a_tag_that_is_not_a_commit(answer: str, message: str) -> None:
    gh = FakeGh([release("v1.2.3", "2026-12-01T00:00:00Z")], {})
    gh.refs["v1.2.3"] = answer
    with pytest.raises(site.SiteError, match=message):
        site.attach_target("v1.2.3", REPO, gh, run_ref="refs/tags/v1.2.3")


def test_target_refuses_a_tag_object_loop() -> None:
    gh = FakeGh([], {})
    gh.refs["v1.2.3"] = f"tag {TAG_OBJECT}"
    gh.tag_objects[TAG_OBJECT] = f"tag {TAG_OBJECT}"
    with pytest.raises(site.SiteError, match="nested"):
        site.resolve_tag(REPO, "v1.2.3", gh)


def test_target_fails_when_a_tag_object_cannot_be_read() -> None:
    gh = FakeGh([], {})
    gh.refs["v1.2.3"] = f"tag {TAG_OBJECT}"
    with pytest.raises(site.SiteError, match="reading the tag object"):
        site.resolve_tag(REPO, "v1.2.3", gh)


@pytest.mark.parametrize(
    ("ref", "releases", "tagged", "run_ref", "reason"),
    [
        ("main", [], False, "refs/heads/main", "not a vX.Y.Z tag"),
        ("v1.2.3; rm -rf /", [], False, "refs/tags/v1.2.3", "not a vX.Y.Z tag"),
        ("v1.2", [], False, "refs/tags/v1.2", "not a vX.Y.Z tag"),
        ("v1.2.3", [], False, "refs/tags/v1.2.3", "there is no tag v1.2.3"),
        ("v1.2.3", [], True, "refs/tags/v1.2.3", "has no GitHub Release"),
        ("v1.2.3", [release("v1.2.3", "", draft=True)], True, "refs/tags/v1.2.3", "still a draft"),
        (
            "v1.2.3",
            [release("v1.2.3", "x", prerelease=True)],
            True,
            "refs/tags/v1.2.3",
            "a prerelease",
        ),
        # A run on a branch carries that branch's workflow: never attached.
        ("v1.2.3", [release("v1.2.3", "x")], True, "refs/heads/main", "not on refs/tags/v1.2.3"),
        ("v1.2.3", [release("v1.2.3", "x")], True, "refs/heads/v1.2.3", "dispatch it with --ref"),
        ("v1.2.3", [release("v1.2.3", "x")], True, "refs/tags/v1.2.4", "not on refs/tags/v1.2.3"),
        ("v1.2.3", [release("v1.2.3", "x")], True, "", "this run is on no ref"),
    ],
)
def test_target_keeps_everything_else_as_an_artifact(
    ref: str, releases: list[dict[str, Any]], tagged: bool, run_ref: str, reason: str
) -> None:
    gh = FakeGh(releases, {})
    if tagged:
        gh.refs[ref] = f"commit {SHA}"
    target = site.attach_target(ref, REPO, gh, run_ref=run_ref)
    assert (target.attach, target.data_tag, target.commit) == (False, "preview", "")
    assert reason in target.reason


def test_target_fails_on_a_lookup_error_rather_than_guessing() -> None:
    def gh(args: Sequence[str]) -> tuple[int, str, str]:
        return 1, "", "HTTP 500: Internal Server Error"

    with pytest.raises(site.SiteError, match="looking up the tag"):
        site.attach_target("v1.2.3", REPO, gh, run_ref="refs/tags/v1.2.3")


def test_target_command_writes_the_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gh = FakeGh([release("v1.2.3", "2026-12-01T00:00:00Z")], {})
    gh.refs["v1.2.3"] = f"commit {SHA}"
    outputs, summary = tmp_path / "out", tmp_path / "summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    argv = ["target", "--ref", "v1.2.3", "--repo", REPO, "--run-ref", "refs/tags/v1.2.3"]
    assert site.main(argv, gh=gh) == 0
    assert outputs.read_text() == f"attach=true\ndata_tag=v1.2.3\ncommit={SHA}\n"
    assert "attached to the release" in summary.read_text()

    outputs.unlink()
    assert site.main(["target", "--ref", "main", "--repo", REPO], gh=gh) == 0
    assert outputs.read_text() == "attach=false\ndata_tag=preview\ncommit=\n"


# --- install -------------------------------------------------------------------


def test_install_takes_the_latest_release_bundle(tmp_path: Path, build: Path) -> None:
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": packed(tmp_path, "v1.1.0")},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert (result.tag, result.latest) == ("v1.1.0", "v1.1.0")
    assert (build / "demo" / "index.html").is_file()
    assert (build / "demo" / "data" / "v1.1.0" / "manifest.json").is_file()
    assert not (build / "demo" / "data" / "v1.0.0").exists()
    assert (build / "index.html").read_text() == "docs"
    assert result.annotations() == ["::notice title=Static demo::the demo is the bundle of v1.1.0"]
    assert "Included: yes, the bundle of release `v1.1.0`" in result.summary()


def test_install_falls_back_while_the_latest_has_no_bundle(tmp_path: Path, build: Path) -> None:
    """The window between the reveal and the attach, and a demo build that
    failed: the previous release's demo stays up, with a warning."""
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0")},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert (result.tag, result.latest) == ("v1.0.0", "v1.1.0")
    assert (build / "demo" / "data" / "v1.0.0").is_dir()
    assert result.annotations()[0].startswith("::warning")
    assert "not of the latest release v1.1.0" in result.annotations()[0]
    assert "`v1.1.0` has no bundle yet" in result.summary()


def test_install_skips_drafts_and_prereleases(tmp_path: Path, build: Path) -> None:
    gh = FakeGh(
        [
            release("v1.0.0", "2026-11-01T00:00:00Z"),
            release("v1.1.0", "", draft=True),
            release("v1.2.0-rc", "2026-12-02T00:00:00Z", prerelease=True),
        ],
        {
            "v1.0.0": packed(tmp_path, "v1.0.0"),
            "v1.1.0": packed(tmp_path, "v1.1.0"),
            "v1.2.0-rc": packed(tmp_path, "v1.2.0-rc"),
        },
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert (result.tag, result.latest) == ("v1.0.0", "v1.0.0")


def test_install_skips_a_bundle_that_does_not_check(tmp_path: Path, build: Path) -> None:
    broken = packed(tmp_path, "v1.1.0")
    broken["bomlens-portal-static-demo-v1.1.0.tar.gz"] += b"tampered"
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": broken},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag == "v1.0.0"
    assert "skipped `v1.1.0`: the bundle of v1.1.0 does not match its .sha256" in result.summary()


def test_install_without_any_bundle_deploys_the_docs_and_warns(build: Path) -> None:
    gh = FakeGh([release("v1.0.0", "2026-11-01T00:00:00Z")], {})
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag is None
    assert not (build / "demo").exists()
    assert result.annotations()[0].startswith("::warning")
    assert "Included: **no**" in result.summary()
    assert "no published release has a bundle" in result.summary()


def test_install_honours_a_pin_over_a_newer_bundle(tmp_path: Path, build: Path) -> None:
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": packed(tmp_path, "v1.1.0")},
    )
    result = site.install(REPO, build, BASE, " v1.0.0 ", gh)
    assert result.tag == "v1.0.0"
    assert (build / "demo" / "data" / "v1.0.0").is_dir()
    assert result.annotations()[0].startswith("::warning")


def test_install_pin_none_leaves_the_demo_out(tmp_path: Path, build: Path) -> None:
    gh = FakeGh([release("v1.1.0", "2026-12-01T00:00:00Z")], {"v1.1.0": packed(tmp_path, "v1.1.0")})
    result = site.install(REPO, build, BASE, "none", gh)
    assert result.tag is None
    assert not (build / "demo").exists()
    assert not any(call[:2] == ["release", "download"] for call in gh.calls)


@pytest.mark.parametrize(
    ("releases", "has_asset", "message"),
    [
        ([], False, "not a published release"),
        ([release("v1.0.0", "", draft=True)], True, "not a published release"),
        (
            [release("v1.0.0", "2026-11-01T00:00:00Z")],
            False,
            "has no bomlens-portal-static-demo-v1.0.0.tar.gz",
        ),
    ],
)
def test_install_fails_on_a_pin_it_cannot_honour(
    tmp_path: Path, build: Path, releases: list[dict[str, Any]], has_asset: bool, message: str
) -> None:
    """A pin is a rollback; serving the newest bundle instead would undo it."""
    assets = {"v1.0.0": packed(tmp_path, "v1.0.0")} if has_asset else {}
    newer = release("v1.1.0", "2026-12-01T00:00:00Z")
    gh = FakeGh([*releases, newer], assets | {"v1.1.0": packed(tmp_path, "v1.1.0")})
    with pytest.raises(site.SiteError, match=message):
        site.install(REPO, build, BASE, "v1.0.0", gh)
    assert not (build / "demo").exists()


def test_install_fails_on_a_pinned_bundle_that_does_not_check(tmp_path: Path, build: Path) -> None:
    broken = packed(tmp_path, "v1.0.0")
    broken["bomlens-portal-static-demo-v1.0.0.tar.gz.sha256"] = b"0" * 64 + b"  x\n"
    gh = FakeGh([release("v1.0.0", "2026-11-01T00:00:00Z")], {"v1.0.0": broken})
    with pytest.raises(site.SiteError, match="does not match"):
        site.install(REPO, build, BASE, "v1.0.0", gh)


def test_install_refuses_a_bundle_built_for_another_site(tmp_path: Path, build: Path) -> None:
    """After a repository move the old bundles point at the old path."""
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0", base_path="/old/demo/")},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag is None
    assert "built for /old/demo/, not for /bomlens-portal/demo/" in result.summary()


@pytest.mark.parametrize(
    "base_path",
    [
        "/bomlens-portal/",
        "/bomlens-portal/docs/",
        "/bomlens-portal/demo/x/",
        "/bomlens-portal/demo",
    ],
)
def test_install_unpacks_only_into_the_demo_folder(
    tmp_path: Path, build: Path, base_path: str
) -> None:
    """Any other folder could replace the site root or a documentation page."""
    (build / "docs").mkdir()
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0", base_path=base_path)},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag is None
    assert f"built for {base_path}, not for /bomlens-portal/demo/" in result.summary()
    assert sorted(p.name for p in build.iterdir()) == ["docs", "index.html"]
    assert (build / "index.html").read_text() == "docs"


def test_install_never_overwrites_an_existing_demo_folder(tmp_path: Path, build: Path) -> None:
    (build / "demo").mkdir()
    (build / "demo" / "page.html").write_text("docs page", encoding="utf-8")
    gh = FakeGh([release("v1.0.0", "2026-11-01T00:00:00Z")], {"v1.0.0": packed(tmp_path, "v1.0.0")})
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag is None
    assert "already has demo/" in result.summary()
    assert (build / "demo" / "page.html").read_text() == "docs page"


def test_install_orders_releases_by_version_not_by_date(tmp_path: Path, build: Path) -> None:
    """Re-publishing an old release's notes later must not make it the demo."""
    gh = FakeGh(
        [
            release("v1.10.0", "2026-11-01T00:00:00Z"),
            release("v1.9.0", "2026-12-05T00:00:00Z"),
            release("nightly", "2026-12-09T00:00:00Z"),
        ],
        {
            "v1.10.0": packed(tmp_path, "v1.10.0"),
            "v1.9.0": packed(tmp_path, "v1.9.0"),
            "nightly": packed(tmp_path, "nightly"),
        },
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert (result.tag, result.latest) == ("v1.10.0", "v1.10.0")
    assert [r.tag for r in site.list_releases(REPO, gh)] == ["v1.10.0", "v1.9.0"]


def test_install_verifies_provenance_before_unpacking(tmp_path: Path, build: Path) -> None:
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": packed(tmp_path, "v1.1.0")},
    )
    gh.unverified.add("v1.1.0")
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag == "v1.0.0"
    assert not (build / "demo" / "data" / "v1.1.0").exists()
    assert (
        "skipped `v1.1.0`: the provenance of the bundle of v1.1.0 does not verify: "
        "Error: no matching attestations" in result.summary()
    )
    verify = [c for c in gh.calls if c[:2] == ["attestation", "verify"]]
    assert verify[0][3:] == [
        "--repo",
        REPO,
        "--signer-workflow",
        f"{REPO}/.github/workflows/demo-bundle.yml",
        "--source-ref",
        "refs/tags/v1.1.0",
        "--deny-self-hosted-runners",
    ]
    assert verify[0][2].endswith("bomlens-portal-static-demo-v1.1.0.tar.gz")


def test_install_fails_on_a_pinned_bundle_that_does_not_verify(tmp_path: Path, build: Path) -> None:
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": packed(tmp_path, "v1.1.0")},
    )
    gh.unverified.add("v1.0.0")
    with pytest.raises(site.SiteError, match="provenance of the bundle of v1.0.0 does not verify"):
        site.install(REPO, build, BASE, "v1.0.0", gh)
    assert not (build / "demo").exists()


def _gzip_of(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _corrupt(archive: bytes) -> bytes:
    damaged = bytearray(archive)
    for i in range(30, len(damaged) - 20):
        damaged[i] ^= 0x55
    return bytes(damaged)


def _with_archive(tag: str, archive: bytes) -> dict[str, bytes]:
    name = site.asset_name(tag)
    digest = site.hashlib.sha256(archive).hexdigest()
    return {name: archive, f"{name}.sha256": f"{digest}  {name}\n".encode()}


def _site_files(tag: str, manifest: bytes) -> dict[str, bytes]:
    return {
        "index.html": b"<!doctype html>",
        f"data/{tag}/manifest.json": b"{}",
        "static-demo.json": manifest,
    }


@pytest.mark.parametrize(
    ("assets", "message"),
    [
        # A checksum that matches a stream that is not gzip.
        (lambda tag: _with_archive(tag, b"not a gzip stream"), "ReadError: not a gzip file"),
        # A corrupt deflate stream behind a good header.
        (lambda tag: _with_archive(tag, _corrupt(_gzip_of(_site_files(tag, b"{}")))), "zlib error"),
        # Truncated: the gzip header is fine, the rest is gone.
        (lambda tag: _with_archive(tag, _gzip_of({"index.html": b"x" * 4096})[:40]), "EOFError"),
        # The site manifest is not UTF-8.
        (
            lambda tag: _with_archive(tag, _gzip_of(_site_files(tag, b"\xff\xfe{"))),
            "UnicodeDecodeError",
        ),
        # The checksum file is not UTF-8.
        (
            lambda tag: {
                **_with_archive(tag, _gzip_of(_site_files(tag, b"{}"))),
                f"{site.asset_name(tag)}.sha256": b"\xff\xfe",
            },
            "UnicodeDecodeError",
        ),
        # A file where the archive later needs a folder.
        (
            lambda tag: _with_archive(
                tag, _gzip_of({"index.html": b"x", "index.html/inner": b"y"})
            ),
            "NotADirectoryError",
        ),
    ],
)
def test_install_skips_a_bundle_it_cannot_read(
    tmp_path: Path, build: Path, assets: Any, message: str
) -> None:
    """A damaged archive is one more reason to fall back, not a failed deploy."""
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": assets("v1.1.0")},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag == "v1.0.0"
    assert "skipped `v1.1.0`: the bundle of v1.1.0 could not be read: " in result.summary()
    assert message in result.summary()
    assert (build / "demo" / "data" / "v1.0.0").is_dir()


def test_install_skips_a_bundle_the_tar_filter_refuses(
    tmp_path: Path, build: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = site.safe_extract

    def refusing(archive: Path, dest: Path) -> None:
        if "v1.1.0" in archive.name:
            raise tarfile.FilterError("refused by the data filter")
        real(archive, dest)

    monkeypatch.setattr(site, "safe_extract", refusing)
    gh = FakeGh(
        [release("v1.0.0", "2026-11-01T00:00:00Z"), release("v1.1.0", "2026-12-01T00:00:00Z")],
        {"v1.0.0": packed(tmp_path, "v1.0.0"), "v1.1.0": packed(tmp_path, "v1.1.0")},
    )
    result = site.install(REPO, build, BASE, "", gh)
    assert result.tag == "v1.0.0"
    assert "could not be read: FilterError: refused by the data filter" in result.summary()


def test_install_retries_the_listing_then_fails(tmp_path: Path, build: Path) -> None:
    gh = FakeGh([release("v1.0.0", "2026-11-01T00:00:00Z")], {"v1.0.0": packed(tmp_path, "v1.0.0")})
    gh.release_fail = 2
    assert site.install(REPO, build, BASE, "", gh).tag == "v1.0.0"
    gh.release_fail = 3
    with pytest.raises(site.SiteError, match="listing the releases failed"):
        site.install(REPO, build / "demo", BASE, "", gh)


def test_install_command_reports_and_exits(
    tmp_path: Path, build: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    summary = tmp_path / "summary"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    gh = FakeGh([release("v1.0.0", "2026-11-01T00:00:00Z")], {})
    argv = ["install", "--repo", REPO, "--build", str(build), "--docs-config", str(DOCS_CONFIG)]
    assert site.main(argv, gh=gh) == 0
    assert "::warning title=Static demo::deployed without" in capsys.readouterr().out
    assert "Included: **no**" in summary.read_text()

    assert site.main([*argv, "--pin", "v9.9.9"], gh=gh) == 1
    assert "::error title=Static demo::DEMO_BUNDLE_TAG names v9.9.9" in capsys.readouterr().out


def test_package_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    summary = tmp_path / "summary"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    root = make_site(tmp_path / "site", "preview")
    out = tmp_path / "out"
    assert site.main(["package", "--site", str(root), "--tag", "preview", "--out", str(out)]) == 0
    assert (out / "bomlens-portal-static-demo-preview.tar.gz").is_file()
    assert "Packed `bomlens-portal-static-demo-preview.tar.gz`" in summary.read_text()
    assert site.main(["package", "--site", str(root), "--tag", "v1.0.0", "--out", str(out)]) == 1


def test_package_checks_the_checkout_is_at_the_release_commit(tmp_path: Path) -> None:
    root = make_site(tmp_path / "site", "v1.2.3")
    assert site.package(root, "v1.2.3", tmp_path / "ok", commit=SHA, head=lambda: SHA).is_file()
    with pytest.raises(site.SiteError, match=f"not at the release commit {SHA}"):
        site.package(root, "v1.2.3", tmp_path / "bad", commit=SHA, head=lambda: "c" * 40)
    with pytest.raises(site.SiteError, match="not a commit SHA"):
        site.package(root, "v1.2.3", tmp_path / "bad", commit="v1.2.3", head=lambda: SHA)
    assert not (tmp_path / "bad").exists()


def test_package_command_reads_head_from_git(tmp_path: Path) -> None:
    """Without --commit nothing is asked of git; with it, the real HEAD."""
    root = make_site(tmp_path / "site", "preview")
    head = site.git_head()
    assert site.SHA_RE.fullmatch(head)
    argv = ["package", "--site", str(root), "--tag", "preview", "--out", str(tmp_path / "out")]
    assert site.main([*argv, "--commit", head]) == 0
    assert site.main([*argv, "--commit", "0" * 40]) == 1


# --- safe extraction -----------------------------------------------------------


def _archive(tmp: Path, add: Any) -> Path:
    path = tmp / "evil.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        add(tar)
    return path


def _file(tar: tarfile.TarFile, name: str) -> None:
    info = tarfile.TarInfo(name)
    info.size = 1
    tar.addfile(info, io.BytesIO(b"x"))


def _link(tar: tarfile.TarFile, name: str, target: str, kind: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    tar.addfile(info)


@pytest.mark.parametrize(
    ("add", "message"),
    [
        (lambda tar: _file(tar, "../escape"), "outside its folder"),
        (lambda tar: _file(tar, "/etc/escape"), "outside its folder"),
        (lambda tar: _link(tar, "link", "/etc/passwd", tarfile.SYMTYPE), "other than files"),
        (lambda tar: _link(tar, "hard", "index.html", tarfile.LNKTYPE), "other than files"),
    ],
)
def test_extract_refuses_anything_but_plain_files_inside(
    tmp_path: Path, add: Any, message: str
) -> None:
    dest = tmp_path / "dest"
    dest.mkdir()
    with pytest.raises(site.SiteError, match=message):
        site.safe_extract(_archive(tmp_path, add), dest)
    assert list(dest.iterdir()) == []
    assert not (tmp_path / "escape").exists()
