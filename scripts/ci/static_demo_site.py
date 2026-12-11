#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Package the static demo, decide where it may be attached, and put a
released one into the documentation site.

The static demo is a build of the web app that answers from captured files
(apps/frontend/src/lib/demoStatic/FORMAT.md). It is built and checked by
.github/workflows/static-demo-build.yml, attached to a GitHub Release by
.github/workflows/demo-bundle.yml, and published by .github/workflows/docs.yml
under the documentation site. The decisions those workflows make live here so
they can be tested; the workflows only call these commands.

``package``
    Checks the folder the static demo walk ran on (the walk writes
    ``static-demo.json`` into it) and packs it as
    ``trusca-static-demo-<tag>.tar.gz`` with a ``.sha256`` beside it.

``target``
    Says whether a ref may have the bundle attached: only a ``vX.Y.Z`` tag
    that exists and whose GitHub Release is published. Anything else builds
    the bundle for inspection only, with the data folder ``preview``.

``install``
    Picks the release whose bundle the documentation deploy carries: the
    newest published release that has one, or the one named by the
    ``DEMO_BUNDLE_TAG`` repository variable (``none`` leaves the demo out).
    A bundle that fails to download or check is skipped for the next older
    one, except a pinned one, which fails the deploy: a pin is a rollback, and
    quietly serving something else would undo it. The outcome is always
    written to the job summary, and a demo that is missing or older than the
    latest release is a warning annotation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ASSET_PREFIX = "trusca-static-demo-"
SITE_MANIFEST = "static-demo.json"
DATA_MANIFEST = "manifest.json"
PREVIEW_TAG = "preview"
NO_DEMO = "none"
RELEASE_TAG_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
DATA_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
BASE_URL_RE = re.compile(r'^\s*baseUrl:\s*"([^"]*)"', re.M)


class SiteError(Exception):
    """A bundle, a ref or a release that cannot be used, with the reason."""


def asset_name(tag: str) -> str:
    return f"{ASSET_PREFIX}{tag}.tar.gz"


def docs_base_url(config_source: str) -> str:
    """``baseUrl`` from the Docusaurus config, read the way tests/static-demo/paths.ts reads it."""
    found = BASE_URL_RE.findall(config_source)
    if len(found) != 1:
        raise SiteError(f"expected one string baseUrl in the Docusaurus config, found {len(found)}")
    value = str(found[0])
    if not (value.startswith("/") and value.endswith("/")):
        raise SiteError(f'the Docusaurus baseUrl must start and end with "/", got "{value}"')
    return value


def read_site_manifest(root: Path) -> dict[str, object]:
    path = root / SITE_MANIFEST
    if not path.is_file():
        raise SiteError(f"{SITE_MANIFEST} is missing")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SiteError(f"{SITE_MANIFEST} is not JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        raise SiteError(f"{SITE_MANIFEST} is not format 1")
    for key in ("base_path", "data_tag"):
        if not isinstance(manifest.get(key), str):
            raise SiteError(f"{SITE_MANIFEST} has no {key}")
    return manifest


def check_site(root: Path, tag: str) -> dict[str, object]:
    """The build's shape: an app, one data folder named after ``tag``, its manifest."""
    if not DATA_TAG_RE.fullmatch(tag):
        raise SiteError(f"not a data folder name: {tag!r}")
    manifest = read_site_manifest(root)
    if manifest["data_tag"] != tag:
        raise SiteError(f"the build's data folder is {manifest['data_tag']!r}, expected {tag!r}")
    if not (root / "index.html").is_file():
        raise SiteError("index.html is missing")
    data = root / "data"
    folders = sorted(p.name for p in data.iterdir()) if data.is_dir() else []
    if folders != [tag]:
        raise SiteError(f"data/ should hold only {tag}/, holds {folders}")
    if not (data / tag / DATA_MANIFEST).is_file():
        raise SiteError(f"data/{tag}/{DATA_MANIFEST} is missing")
    return manifest


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package(site: Path, tag: str, out: Path) -> Path:
    """Pack ``site`` as the release asset for ``tag``; returns the archive path."""
    check_site(site, tag)
    out.mkdir(parents=True, exist_ok=True)
    archive = out / asset_name(tag)

    def normalise(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        return info

    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(site.rglob("*")):
            if path.is_symlink():
                raise SiteError(f"the build contains a link: {path.relative_to(site)}")
            tar.add(
                path, arcname=path.relative_to(site).as_posix(), recursive=False, filter=normalise
            )
    (out / f"{archive.name}.sha256").write_text(
        f"{sha256_of(archive)}  {archive.name}\n", encoding="utf-8"
    )
    return archive


def safe_extract(archive: Path, dest: Path) -> None:
    """Unpack only plain files and folders that stay inside ``dest``."""
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        for member in members:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise SiteError(f"the archive has a path outside its folder: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise SiteError(
                    f"the archive has something other than files and folders: {member.name}"
                )
        tar.extractall(dest, members=members, filter="data")


# --- GitHub ---------------------------------------------------------------

#: ``(arguments) -> (exit code, stdout, stderr)``. The real one runs ``gh``.
Runner = Callable[[Sequence[str]], tuple[int, str, str]]


def run_gh(args: Sequence[str]) -> tuple[int, str, str]:
    # `gh` from the runner's PATH, with an argument list (no shell).
    proc = subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _not_found(stderr: str) -> bool:
    return "HTTP 404" in stderr or "Not Found" in stderr


@dataclass(frozen=True)
class Release:
    tag: str
    draft: bool
    prerelease: bool
    published_at: str
    assets: tuple[str, ...]

    @property
    def public(self) -> bool:
        return not self.draft and not self.prerelease and bool(self.published_at)


def list_releases(repo: str, gh: Runner, attempts: int = 3) -> list[Release]:
    """Every release, newest first.

    A listing that keeps failing fails the deploy rather than deploying
    without the demo: the Pages site in place still has one, and a re-run
    fixes a passing outage where a deploy without the demo would take the
    demo down until the next one.
    """
    args = [
        "api",
        "--paginate",
        f"repos/{repo}/releases?per_page=100",
        "--jq",
        ".[] | {tag_name, draft, prerelease, published_at, assets: [.assets[].name]}",
    ]
    for _ in range(attempts):
        code, out, err = gh(args)
        if code == 0:
            break
    else:
        raise SiteError(f"listing the releases failed: {err.strip()}")
    releases = []
    for line in out.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        releases.append(
            Release(
                tag=row["tag_name"],
                draft=bool(row["draft"]),
                prerelease=bool(row["prerelease"]),
                published_at=row.get("published_at") or "",
                assets=tuple(row.get("assets") or ()),
            )
        )
    # ISO 8601 UTC strings sort as times.
    return sorted(releases, key=lambda r: r.published_at, reverse=True)


def attach_target(ref: str, repo: str, gh: Runner) -> tuple[bool, str, str]:
    """``(attach, data tag, reason)`` for building the bundle from ``ref``."""
    if not RELEASE_TAG_RE.fullmatch(ref):
        return False, PREVIEW_TAG, f"{ref!r} is not a vX.Y.Z tag"
    code, _, err = gh(["api", f"repos/{repo}/git/ref/tags/{ref}", "--jq", ".ref"])
    if code != 0:
        if _not_found(err):
            return False, PREVIEW_TAG, f"there is no tag {ref}"
        raise SiteError(f"looking up the tag {ref} failed: {err.strip()}")
    code, out, err = gh(["api", f"repos/{repo}/releases/tags/{ref}", "--jq", "{draft, prerelease}"])
    if code != 0:
        if _not_found(err):
            return False, PREVIEW_TAG, f"the tag {ref} has no GitHub Release"
        raise SiteError(f"looking up the release {ref} failed: {err.strip()}")
    state = json.loads(out)
    if state.get("draft"):
        return False, PREVIEW_TAG, f"the release {ref} is still a draft"
    if state.get("prerelease"):
        return False, PREVIEW_TAG, f"the release {ref} is a prerelease"
    return True, ref, f"the release {ref} is published"


@dataclass
class InstallResult:
    tag: str | None
    latest: str | None
    notes: list[str]

    def summary(self) -> str:
        lines = ["### Static demo", ""]
        if self.tag:
            lines.append(f"- Included: yes, the bundle of release `{self.tag}`")
        else:
            lines.append("- Included: **no**, the site is deployed without the demo")
        lines.append(f"- Latest release: `{self.latest or 'none'}`")
        lines.extend(f"- {note}" for note in self.notes)
        return "\n".join(lines) + "\n"

    def annotations(self) -> list[str]:
        if not self.tag:
            return [
                "::warning title=Static demo::deployed without the static demo; see the job summary"
            ]
        if self.tag != self.latest:
            return [
                f"::warning title=Static demo::the demo is the bundle of {self.tag}, "
                f"not of the latest release {self.latest}"
            ]
        return [f"::notice title=Static demo::the demo is the bundle of {self.tag}"]


def _download(repo: str, tag: str, folder: Path, gh: Runner) -> Path:
    name = asset_name(tag)
    code, _, err = gh(
        [
            "release",
            "download",
            tag,
            "-R",
            repo,
            "-p",
            name,
            "-p",
            f"{name}.sha256",
            "-D",
            str(folder),
        ]
    )
    if code != 0:
        raise SiteError(f"downloading the bundle of {tag} failed: {err.strip()}")
    archive = folder / name
    checksum = folder / f"{name}.sha256"
    if not archive.is_file() or not checksum.is_file():
        raise SiteError(f"the release {tag} lacks {name} or its .sha256")
    recorded = checksum.read_text(encoding="utf-8").split()
    if not recorded or recorded[0] != sha256_of(archive):
        raise SiteError(f"the bundle of {tag} does not match its .sha256")
    return archive


def _install_one(repo: str, tag: str, build: Path, base_url: str, gh: Runner) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        archive = _download(repo, tag, Path(tmp), gh)
        staging = Path(tmp) / "site"
        staging.mkdir()
        safe_extract(archive, staging)
        manifest = check_site(staging, tag)
        base_path = str(manifest["base_path"])
        if not base_path.startswith(base_url) or base_path == base_url:
            raise SiteError(
                f"the bundle of {tag} was built for {base_path}, "
                f"which is not under the site's {base_url}"
            )
        relative = PurePosixPath(base_path[len(base_url) :].strip("/"))
        if ".." in relative.parts:
            raise SiteError(f"the bundle of {tag} names an unusable base path {base_path}")
        dest = build.joinpath(*relative.parts)
        if dest.exists():
            raise SiteError(
                f"the documentation build already has {relative}/; refusing to overwrite it"
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging), str(dest))


def install(repo: str, build: Path, base_url: str, pin: str, gh: Runner) -> InstallResult:
    """Put the chosen release's bundle into ``build``. Raises on a pin that cannot be honoured."""
    if not build.is_dir():
        raise SiteError(f"the documentation build {build} does not exist")
    releases = list_releases(repo, gh)
    public = [r for r in releases if r.public]
    latest = public[0].tag if public else None
    notes: list[str] = []
    pin = pin.strip()

    if pin == NO_DEMO:
        notes.append(f"`DEMO_BUNDLE_TAG` is `{NO_DEMO}`")
        return InstallResult(None, latest, notes)
    if pin:
        match = [r for r in public if r.tag == pin]
        if not match:
            raise SiteError(f"DEMO_BUNDLE_TAG names {pin}, which is not a published release")
        if asset_name(pin) not in match[0].assets:
            raise SiteError(f"DEMO_BUNDLE_TAG names {pin}, whose release has no {asset_name(pin)}")
        _install_one(repo, pin, build, base_url, gh)
        notes.append(f"pinned by `DEMO_BUNDLE_TAG={pin}`")
        return InstallResult(pin, latest, notes)

    candidates = [r for r in public if asset_name(r.tag) in r.assets]
    for release in public:
        if release in candidates:
            break
        notes.append(f"`{release.tag}` has no bundle yet")
    for release in candidates:
        try:
            _install_one(repo, release.tag, build, base_url, gh)
        except SiteError as exc:
            notes.append(f"skipped `{release.tag}`: {exc}")
            print(f"::warning title=Static demo::skipped {release.tag}: {exc}")
            continue
        return InstallResult(release.tag, latest, notes)
    if not candidates:
        notes.append("no published release has a bundle")
    return InstallResult(None, latest, notes)


# --- command line ---------------------------------------------------------


def _append(path: str | None, text: str) -> None:
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)


def main(argv: Sequence[str] | None = None, gh: Runner = run_gh) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_package = sub.add_parser("package", help="pack the walked build as a release asset")
    p_package.add_argument("--site", required=True, type=Path)
    p_package.add_argument("--tag", required=True)
    p_package.add_argument("--out", required=True, type=Path)

    p_target = sub.add_parser("target", help="may this ref get the bundle attached")
    p_target.add_argument("--ref", required=True)
    p_target.add_argument("--repo", required=True)

    p_install = sub.add_parser("install", help="put a released bundle into the docs build")
    p_install.add_argument("--repo", required=True)
    p_install.add_argument("--build", required=True, type=Path)
    p_install.add_argument("--docs-config", required=True, type=Path)
    p_install.add_argument("--pin", default="")

    args = parser.parse_args(argv)
    summary = os.getenv("GITHUB_STEP_SUMMARY")
    outputs = os.getenv("GITHUB_OUTPUT")
    try:
        if args.command == "package":
            archive = package(args.site, args.tag, args.out)
            size = archive.stat().st_size
            print(f"packed {archive.name} ({size} bytes)")
            _append(summary, f"### Static demo\n\n- Packed `{archive.name}`, {size} bytes\n")
        elif args.command == "target":
            attach, tag, reason = attach_target(args.ref, args.repo, gh)
            print(f"attach={str(attach).lower()} data_tag={tag}: {reason}")
            _append(outputs, f"attach={str(attach).lower()}\ndata_tag={tag}\n")
            verdict = "attached to the release" if attach else "kept as a workflow artifact only"
            _append(summary, f"### Static demo\n\n- The bundle is {verdict}: {reason}\n")
        else:
            base_url = docs_base_url(args.docs_config.read_text(encoding="utf-8"))
            result = install(args.repo, args.build, base_url, args.pin, gh)
            for line in result.annotations():
                print(line)
            _append(summary, result.summary())
    except SiteError as exc:
        print(f"::error title=Static demo::{exc}")
        _append(summary, f"### Static demo\n\n- Failed: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
