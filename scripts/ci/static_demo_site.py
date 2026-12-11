#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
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
    ``bomlens-portal-static-demo-<tag>.tar.gz`` with a ``.sha256`` beside it.

``target``
    Says whether a ref may have the bundle attached: only a ``vX.Y.Z`` tag
    that exists, whose GitHub Release is published, and that the run itself
    is on. The tag is resolved to its commit (through an annotated tag object
    if there is one), and ``package`` refuses to pack unless the checkout is
    at that commit, so a branch with the same name as the tag cannot stand in
    for it. Anything else builds the bundle for inspection
    only, with the data folder ``preview``.

``install``
    Picks the release whose bundle the documentation deploy carries: the
    published release with the highest version that has one, or the one
    named by the ``DEMO_BUNDLE_TAG`` repository variable (``none`` leaves the
    demo out). Before a bundle is unpacked its build provenance is verified:
    signed by demo-bundle.yml in this repository, from ``refs/tags/<tag>``,
    on a GitHub-hosted runner. A bundle that fails to download, verify, read
    or check is skipped for the next lower version, except a pinned one,
    which fails the deploy: a pin is a rollback, and quietly serving
    something else would undo it. The outcome is always written to the job
    summary, and a demo that is missing or older than the latest release is
    a warning annotation.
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

ASSET_PREFIX = "bomlens-portal-static-demo-"
SITE_MANIFEST = "static-demo.json"
DATA_MANIFEST = "manifest.json"
PREVIEW_TAG = "preview"
NO_DEMO = "none"
RELEASE_TAG_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
DATA_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
BASE_URL_RE = re.compile(r'^\s*baseUrl:\s*"([^"]*)"', re.M)
SHA_RE = re.compile(r"[0-9a-f]{40}")
#: The demo's folder under the documentation site; tests/static-demo/paths.ts
#: (STATIC_DEMO_SITE_FOLDER) builds for the same one.
SITE_FOLDER = "demo"
#: The workflow whose job runs actions/attest-build-provenance. For a reusable
#: workflow the signer is the workflow that uses the attest action, not the
#: top-level caller (GitHub's "artifact attestations and reusable workflows"
#: guide), so this stays demo-bundle.yml when release.yml calls it.
SIGNER_WORKFLOW = ".github/workflows/demo-bundle.yml"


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


def git_head() -> str:
    proc = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SiteError(f"git rev-parse HEAD failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def package(
    site: Path,
    tag: str,
    out: Path,
    commit: str = "",
    head: Callable[[], str] = git_head,
) -> Path:
    """Pack ``site`` as the release asset for ``tag``; returns the archive path.

    With ``commit`` (a release build), the checkout must be at that commit:
    what was walked is what the tag names.
    """
    if commit:
        if not SHA_RE.fullmatch(commit):
            raise SiteError(f"not a commit SHA: {commit!r}")
        actual = head()
        if actual != commit:
            raise SiteError(f"the checkout is at {actual}, not at the release commit {commit}")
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


def version_key(tag: str) -> tuple[int, int, int] | None:
    """``(major, minor, patch)`` of a ``vX.Y.Z`` tag, or None for any other tag."""
    if not RELEASE_TAG_RE.fullmatch(tag):
        return None
    major, minor, patch = tag[1:].split(".")
    return int(major), int(minor), int(patch)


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
    """Every ``vX.Y.Z`` release (other tags are ignored), highest version first.

    Ordered by version rather than publication time: re-publishing an old
    release (a fix to its notes, a draft revealed late) must not make it the
    demo.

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
    versioned = [r for r in releases if version_key(r.tag) is not None]
    return sorted(versioned, key=lambda r: version_key(r.tag) or (0, 0, 0), reverse=True)


def resolve_tag(repo: str, tag: str, gh: Runner) -> str | None:
    """The commit ``tag`` points at, through annotated tag objects; None if no such tag."""
    code, out, err = gh(
        ["api", f"repos/{repo}/git/ref/tags/{tag}", "--jq", '.object.type + " " + .object.sha']
    )
    if code != 0:
        if _not_found(err):
            return None
        raise SiteError(f"looking up the tag {tag} failed: {err.strip()}")
    for _ in range(5):
        parts = out.split()
        if len(parts) != 2 or not SHA_RE.fullmatch(parts[1]):
            raise SiteError(f"the tag {tag} resolved to something unexpected: {out.strip()!r}")
        kind, sha = parts
        if kind == "commit":
            return sha
        if kind != "tag":
            raise SiteError(f"the tag {tag} points at a {kind}, not a commit")
        code, out, err = gh(
            ["api", f"repos/{repo}/git/tags/{sha}", "--jq", '.object.type + " " + .object.sha']
        )
        if code != 0:
            raise SiteError(f"reading the tag object of {tag} failed: {err.strip()}")
    raise SiteError(f"the tag {tag} is nested more than five tag objects deep")


@dataclass(frozen=True)
class Target:
    attach: bool
    data_tag: str
    #: The commit the package step must find checked out (the tag's, peeled);
    #: empty when not attaching.
    commit: str
    reason: str


def attach_target(ref: str, repo: str, gh: Runner, run_ref: str = "") -> Target:
    """Whether the bundle built from ``ref`` may be attached, and what to build.

    ``run_ref`` is the ref this workflow run runs on (``GITHUB_REF``). Only a
    run on ``refs/tags/<ref>`` attaches: its workflow definition is the
    release's, and its provenance records that ref, which is what docs.yml
    verifies.
    """

    def preview(reason: str) -> Target:
        return Target(False, PREVIEW_TAG, "", reason)

    if not RELEASE_TAG_RE.fullmatch(ref):
        return preview(f"{ref!r} is not a vX.Y.Z tag")
    commit = resolve_tag(repo, ref, gh)
    if commit is None:
        return preview(f"there is no tag {ref}")
    if run_ref != f"refs/tags/{ref}":
        return preview(
            f"this run is on {run_ref or 'no ref'}, not on refs/tags/{ref}; "
            f"dispatch it with --ref {ref} to attach"
        )
    code, out, err = gh(["api", f"repos/{repo}/releases/tags/{ref}", "--jq", "{draft, prerelease}"])
    if code != 0:
        if _not_found(err):
            return preview(f"the tag {ref} has no GitHub Release")
        raise SiteError(f"looking up the release {ref} failed: {err.strip()}")
    state = json.loads(out)
    if state.get("draft"):
        return preview(f"the release {ref} is still a draft")
    if state.get("prerelease"):
        return preview(f"the release {ref} is a prerelease")
    return Target(True, ref, commit, f"the release {ref} is published, at {commit}")


def verify_provenance(archive: Path, repo: str, tag: str, gh: Runner) -> None:
    """The archive was built by demo-bundle.yml here, from the tag, on GitHub's runners."""
    code, _, err = gh(
        [
            "attestation",
            "verify",
            str(archive),
            "--repo",
            repo,
            "--signer-workflow",
            f"{repo}/{SIGNER_WORKFLOW}",
            "--source-ref",
            f"refs/tags/{tag}",
            "--deny-self-hosted-runners",
        ]
    )
    if code != 0:
        detail = err.strip().splitlines()[-1] if err.strip() else f"exit {code}"
        raise SiteError(f"the provenance of the bundle of {tag} does not verify: {detail}")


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
    """Download, verify, check and unpack one release's bundle, or raise SiteError.

    Anything a damaged or hostile archive can raise while being read (a broken
    or truncated gzip stream, a manifest that is not UTF-8 or not the right shape, a member
    the tar filter refuses) is a reason to skip this bundle, the same as a bad
    checksum, so it is reported as SiteError rather than ending the deploy.
    """
    try:
        with tempfile.TemporaryDirectory() as tmp:
            archive = _download(repo, tag, Path(tmp), gh)
            verify_provenance(archive, repo, tag, gh)
            staging = Path(tmp) / "site"
            staging.mkdir()
            safe_extract(archive, staging)
            manifest = check_site(staging, tag)
            base_path = str(manifest["base_path"])
            expected = f"{base_url}{SITE_FOLDER}/"
            if base_path != expected:
                raise SiteError(
                    f"the bundle of {tag} was built for {base_path}, not for {expected}"
                )
            dest = build / SITE_FOLDER
            if dest.exists():
                raise SiteError(
                    f"the documentation build already has {SITE_FOLDER}/; refusing to overwrite it"
                )
            shutil.move(str(staging), str(dest))
    except SiteError:
        raise
    # tarfile reports a corrupt deflate stream as ReadError (a TarError) and a
    # truncated one as EOFError; UnicodeDecodeError is a ValueError. A missing
    # manifest key cannot reach here: check_site reports it as SiteError.
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise SiteError(
            f"the bundle of {tag} could not be read: {type(exc).__name__}: {exc}"
        ) from exc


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
    p_package.add_argument("--commit", default="", help="the release commit HEAD must be at")

    p_target = sub.add_parser("target", help="may this ref get the bundle attached")
    p_target.add_argument("--ref", required=True)
    p_target.add_argument("--repo", required=True)
    p_target.add_argument("--run-ref", default="", help="GITHUB_REF of this run")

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
            archive = package(args.site, args.tag, args.out, commit=args.commit.strip())
            size = archive.stat().st_size
            print(f"packed {archive.name} ({size} bytes)")
            _append(summary, f"### Static demo\n\n- Packed `{archive.name}`, {size} bytes\n")
        elif args.command == "target":
            target = attach_target(args.ref, args.repo, gh, run_ref=args.run_ref)
            attach = str(target.attach).lower()
            print(f"attach={attach} data_tag={target.data_tag}: {target.reason}")
            _append(
                outputs,
                f"attach={attach}\ndata_tag={target.data_tag}\ncommit={target.commit}\n",
            )
            verdict = (
                "attached to the release" if target.attach else "kept as a workflow artifact only"
            )
            _append(summary, f"### Static demo\n\n- The bundle is {verdict}: {target.reason}\n")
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
