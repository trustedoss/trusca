"""License + attribution distribution contracts (Apache-2.0 §4 compliance).

Three things drift silently and each one ships a non-compliant artifact:

1. **The license copies.** The build context for every image is ``apps/backend``
   or ``apps/frontend`` (see ``.github/workflows/release.yml`` ``context:``), so
   the repo-root ``LICENSE`` / ``NOTICE`` / ``THIRD_PARTY_NOTICES.md`` are out of
   reach of ``COPY``. Copies live in each context and in ``charts/trustedoss``.
   Nothing but a test keeps them identical to the originals.

2. **The ``COPY`` lines.** A new Dockerfile added later would ship an image with
   no license on its filesystem — the OCI ``licenses`` label is metadata, not a
   copy of the license, and §4(a)/§4(d) want the files.

3. **The attribution table.** Vendored or ported third-party code is declared in
   the source file's own docstring. If ``THIRD_PARTY_NOTICES.md`` is not updated
   in the same change, the attribution never reaches anyone who receives the
   artifact — the exact gap this suite was written after finding.

Per CLAUDE.md hardening rule 2: the same information lives in two places
(source docstrings and the notices file), so a consistency test is mandatory.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND.parents[1]

LICENSE_FILES = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")

# Every directory that must carry a copy of the license files: the two image
# build contexts plus the Helm chart (packaged by `helm package`, which only
# includes files under the chart directory).
COPY_TARGETS = (
    Path("apps/backend"),
    Path("apps/frontend"),
    Path("charts/trustedoss"),
)

# Source trees that can hold vendored or ported third-party code. Tests are
# excluded: they exercise our own ports, and a fixture naming an upstream path
# is not itself a derivative work being distributed.
VENDOR_SCAN_DIRS = (
    Path("apps/backend/services"),
    Path("apps/backend/integrations"),
    Path("apps/backend/tasks"),
    Path("apps/frontend/src"),
)

VENDOR_SCAN_SUFFIXES = {".py", ".ts", ".tsx", ".sh", ".json", ".jq"}

# Two independent signals that a file carries upstream-derived material. Neither
# alone is complete: `license_flags.py` names `license-flags.jq` without a
# `docker/lib/` prefix, while `regulation_crosswalk.json` is a bare data file
# whose provenance lives in the sibling .py. Union of both, then subtract the
# allowlist below.
UPSTREAM_PATH_RE = re.compile(r"docker/(?:lib|web)/")
PORT_DECLARATION_RE = re.compile(
    r"(?:vendored\s+(?:from|verbatim)|ports?\s+(?:of\s+)?BomLens|"
    r"ported\s+from\s+BomLens|port\s+of\s+BomLens)",
    re.IGNORECASE,
)

# Files that MENTION vendored material without being derived from it themselves.
# Each entry needs a reason — an unexplained entry here is how a real derivative
# work gets excused from attribution.
NOT_DERIVATIVE = {
    # Renders the panel; the vendored logic it calls lives in lib/g7Conformance.ts,
    # which IS listed in THIRD_PARTY_NOTICES.md.
    Path("apps/frontend/src/features/scan/SbomConformancePanel.tsx"),
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def notices_text() -> str:
    return _read(REPO_ROOT / "THIRD_PARTY_NOTICES.md")


@pytest.mark.parametrize("target", COPY_TARGETS, ids=lambda p: str(p))
@pytest.mark.parametrize("filename", LICENSE_FILES)
def test_license_copy_matches_root_original(target: Path, filename: str) -> None:
    """Each distributed copy is byte-identical to the repo-root original."""
    original = REPO_ROOT / filename
    copy = REPO_ROOT / target / filename

    assert copy.is_file(), (
        f"{target / filename} is missing. Every image build context and the Helm "
        f"chart must carry the license files — see this module's docstring."
    )
    assert copy.read_bytes() == original.read_bytes(), (
        f"{target / filename} has drifted from the root {filename}. Edit the root "
        f"file and re-copy; never edit a copy directly."
    )


def test_every_dockerfile_ships_the_license_files() -> None:
    """No image is built without the license files landing on its filesystem."""
    dockerfiles = sorted(
        p
        for p in REPO_ROOT.glob("apps/*/Dockerfile*")
        if p.is_file() and not p.name.endswith((".bak", ".orig"))
    )
    assert dockerfiles, "no Dockerfiles found — has the layout changed?"

    missing = []
    for dockerfile in dockerfiles:
        body = _read(dockerfile)
        copy_lines = [
            line for line in body.splitlines() if line.startswith("COPY") and "/licenses/" in line
        ]
        if not copy_lines:
            missing.append(dockerfile.relative_to(REPO_ROOT))
            continue
        shipped = " ".join(copy_lines)
        absent = [name for name in LICENSE_FILES if name not in shipped]
        if absent:
            missing.append(f"{dockerfile.relative_to(REPO_ROOT)} (omits {', '.join(absent)})")

    assert not missing, (
        "these Dockerfiles do not COPY the license files to /licenses/: "
        f"{missing}. Apache-2.0 §4(a)/§4(d) — an image is a distribution."
    )


def _derivative_sources() -> list[Path]:
    """Files carrying upstream-derived material, as repo-relative paths."""
    found: set[Path] = set()
    for scan_dir in VENDOR_SCAN_DIRS:
        for path in (REPO_ROOT / scan_dir).rglob("*"):
            if not path.is_file() or path.suffix not in VENDOR_SCAN_SUFFIXES:
                continue
            if "__pycache__" in path.parts or "node_modules" in path.parts:
                continue
            try:
                body = _read(path)
            except UnicodeDecodeError:
                continue
            if UPSTREAM_PATH_RE.search(body) or (
                "BomLens" in body and PORT_DECLARATION_RE.search(body)
            ):
                found.add(path.relative_to(REPO_ROOT))
    return sorted(found - NOT_DERIVATIVE)


def test_derivative_sources_are_all_attributed(notices_text: str) -> None:
    """Every vendored / ported file is listed in THIRD_PARTY_NOTICES.md.

    Add the file to the attribution table when this fails. Do NOT add it to
    NOT_DERIVATIVE unless it merely *references* vendored code that is itself
    attributed — and say which file that is, in a comment.
    """
    derivatives = _derivative_sources()
    assert derivatives, (
        "the derivative-source scan found nothing, which means the detection "
        "signals stopped matching — the known vendored files (g7_conformance.py, "
        "eol_catalog.py, …) should always match."
    )

    unattributed = [p for p in derivatives if p.as_posix() not in notices_text]
    assert not unattributed, (
        "these files carry upstream-derived material but are not listed in "
        f"THIRD_PARTY_NOTICES.md: {[p.as_posix() for p in unattributed]}"
    )


# Vendored DATA, as opposed to vendored code. The scan above keys on signals
# that only appear in source files ("ported from ...", an upstream path), so a
# snapshot of somebody else's database passes it without ever being looked at —
# which is how the OSORI snapshot reached the tree unattributed.
#
# Each entry maps the file to a string that must appear in
# THIRD_PARTY_NOTICES.md. The string is the upstream's own name, not the path,
# because attribution is owed to the source and not to our file layout.
VENDORED_DATA = {
    Path("apps/backend/services/eol/eol_snapshot.json"): "endoflife.date",
    Path("apps/backend/services/license_osori/osori_snapshot.json"): "OSORI",
    Path("apps/backend/services/g7_registry.json"): "BomLens",
    Path("apps/backend/services/malicious/malicious_snapshot.json"): "OSV",
    Path("apps/backend/services/regulation_crosswalk.json"): "BomLens",
    Path("apps/backend/services/cisa_registry.json"): "BomLens",
    Path("apps/backend/services/license_compat.json"): "BomLens",
    # Not matched by the globs below (a stylesheet, not under services/), so
    # registered by hand. Pinned byte-identical by bomlensTokenParity.test.ts.
    Path("apps/frontend/design-tokens/bomlens-tokens.css"): "BomLens",
}

#: Files matching this shape must be registered above. Without it the registry
#: is a list someone remembers to update, which is not a gate.
VENDORED_DATA_GLOBS = (
    "services/**/*_snapshot.json",
    "services/*_registry.json",
    "services/*_crosswalk.json",
    "services/*_compat.json",
)


def test_every_vendored_data_file_is_registered() -> None:
    """A new snapshot cannot be added without deciding what it owes upstream."""
    backend = REPO_ROOT / "apps" / "backend"
    discovered = {
        path.relative_to(REPO_ROOT)
        for glob in VENDORED_DATA_GLOBS
        for path in backend.glob(glob)
        if path.is_file()
    }
    assert discovered, (
        "the vendored-data scan found nothing — the globs stopped matching, "
        "which reports success while checking no files at all"
    )

    unregistered = sorted(p.as_posix() for p in discovered - set(VENDORED_DATA))
    assert not unregistered, (
        f"these vendored data files are not in VENDORED_DATA: {unregistered}. "
        "Add each one with the upstream name that must appear in "
        "THIRD_PARTY_NOTICES.md, and add the notice entry too."
    )


def test_vendored_data_is_attributed(notices_text: str) -> None:
    """Each vendored data file, and its upstream, appear in the notices."""
    problems: list[str] = []
    for rel, upstream in VENDORED_DATA.items():
        if not (REPO_ROOT / rel).is_file():
            problems.append(f"{rel.as_posix()} is registered but does not exist")
            continue
        if rel.as_posix() not in notices_text:
            problems.append(f"{rel.as_posix()} is not named in THIRD_PARTY_NOTICES.md")
        if upstream not in notices_text:
            problems.append(
                f"{rel.as_posix()}: upstream '{upstream}' is not credited "
                "in THIRD_PARTY_NOTICES.md"
            )
    assert not problems, problems


def test_the_osori_snapshot_carries_its_own_attribution() -> None:
    """ODC-By 1.0 wants attribution wherever the database is used.

    The notices file covers the repository, but the snapshot also travels
    inside images and can be replaced at runtime via ``OSORI_SNAPSHOT_PATH``.
    Carrying the credit in the file itself means it survives being separated
    from this repository — which is the case the licence is actually about.
    """
    snapshot = json.loads(
        _read(REPO_ROOT / "apps/backend/services/license_osori/osori_snapshot.json")
    )
    source = snapshot.get("_source", "")
    assert "OSORI" in source and "ODC-By" in source, (
        f"the OSORI snapshot's _source field reads {source!r}; it must name "
        "both the database and its licence"
    )


def test_notices_credits_bomlens_copyright_holder(notices_text: str) -> None:
    """The upstream attribution notice is reproduced, per Apache-2.0 §4(d).

    BomLens ships a NOTICE file, so its attribution notice must travel with our
    derivative works. The copyright line is the load-bearing part.
    """
    assert "SK Telecom Co., Ltd." in notices_text
    assert "github.com/sktelecom/bomlens" in notices_text
    assert "Apache License, Version 2.0" in notices_text


def test_root_notice_points_at_the_third_party_file() -> None:
    """The root NOTICE routes readers to the attribution file.

    §4(d) allows the notices to live in the source or documentation rather than
    in NOTICE itself, but only if a recipient can actually find them.
    """
    notice = _read(REPO_ROOT / "NOTICE")
    assert "THIRD_PARTY_NOTICES.md" in notice
    assert "Copyright 2026 BomLens Portal contributors" in notice, (
        "the root NOTICE must still state the project's own copyright. "
        "Third-party attribution is additive, not a replacement."
    )


def test_root_notice_names_the_project_and_its_former_name() -> None:
    """NOTICE names the current holder and keeps the former project name.

    Recipients of releases published under the earlier name must still be able
    to match those releases to this project.
    """
    notice = _read(REPO_ROOT / "NOTICE")
    assert "BomLens Portal contributors" in notice
    assert "formerly TRUSCA" in notice
    assert "TRUSCA contributors" not in notice


def test_license_appendix_names_the_project() -> None:
    """The LICENSE appendix copyright line matches NOTICE (no stale brand)."""
    license_text = _read(REPO_ROOT / "LICENSE")
    assert "Copyright 2026 BomLens Portal contributors" in license_text
    assert "TRUSCA contributors" not in license_text
    assert "TrustedOSS Portal contributors" not in license_text


#: Files adapted from BomLens in the same language. Their hand-written header
#: names both holders, and the upstream holder's line must survive any rename
#: of our own.
DUAL_COPYRIGHT_FILES = (
    "apps/frontend/src/features/scan/lib/g7Conformance.ts",
    "apps/frontend/src/features/scan/lib/g7Guidance.ts",
    "apps/backend/integrations/scan_executor/build_prep_source.sh",
)


@pytest.mark.parametrize("rel", DUAL_COPYRIGHT_FILES)
def test_dual_copyright_files_keep_the_upstream_holder(rel: str) -> None:
    head = "\n".join(_read(REPO_ROOT / rel).splitlines()[:6])
    assert (
        "Copyright 2026 SK Telecom Co., Ltd." in head
    ), f"{rel} lost the SK Telecom copyright line from its header"
    assert "Copyright 2026 BomLens Portal contributors" in head


# ---------------------------------------------------------------------------
# Vendored web fonts
# ---------------------------------------------------------------------------

#: Font binaries served from the frontend's own origin, mapped to the upstream
#: name that must appear in THIRD_PARTY_NOTICES.md.
#:
#: These need their own registry because neither existing one reaches them.
#: `_derivative_sources` walks four source directories, none of which is
#: `apps/frontend/public`, and only six text suffixes, none of which is
#: `.woff2`. `VENDORED_DATA_GLOBS` is entirely under `apps/backend`. So a font
#: added tomorrow would be attributed only if someone remembered, which is the
#: failure mode this file exists to remove.
#:
#: The self-scan does not help either: cdxgen builds the SBOM from manifests,
#: and a loose binary under `public/` appears in none, so it is reported as
#: nothing at all rather than as an unknown.
VENDORED_FONTS = {
    Path("apps/frontend/public/fonts/Inter-Regular.woff2"): "Inter",
    Path("apps/frontend/public/fonts/Inter-Medium.woff2"): "Inter",
    Path("apps/frontend/public/fonts/Inter-SemiBold.woff2"): "Inter",
    Path("apps/frontend/public/fonts/Inter-Bold.woff2"): "Inter",
    Path("apps/frontend/public/fonts/JetBrainsMono-Regular.woff2"): "JetBrains Mono",
    Path("apps/frontend/public/fonts/JetBrainsMono-Medium.woff2"): "JetBrains Mono",
    Path("apps/frontend/public/fonts/JetBrainsMono-SemiBold.woff2"): "JetBrains Mono",
}

#: The licence text each family's files must be served alongside. OFL-1.1 §2
#: wants the notice and the licence with every copy; the binaries carry both
#: in their name table, and these are the human-readable half.
FONT_LICENCE_FILES = {
    "Inter": Path("apps/frontend/public/fonts/Inter-LICENSE.txt"),
    "JetBrains Mono": Path("apps/frontend/public/fonts/JetBrainsMono-OFL.txt"),
}


def test_every_vendored_font_is_registered() -> None:
    """A font cannot be added without deciding what it owes upstream."""
    fonts_dir = REPO_ROOT / "apps" / "frontend" / "public" / "fonts"
    discovered = {
        path.relative_to(REPO_ROOT) for path in fonts_dir.glob("**/*.woff2") if path.is_file()
    }
    assert discovered, (
        "the font scan found nothing, so either the directory moved or the "
        "glob stopped matching, and a gate that examines no files reports "
        "success"
    )

    unregistered = sorted(p.as_posix() for p in discovered - set(VENDORED_FONTS))
    assert not unregistered, (
        f"these font files are not in VENDORED_FONTS: {unregistered}. Register "
        "each with the upstream family name, add a THIRD_PARTY_NOTICES.md "
        "entry, and ship the upstream licence text beside it."
    )


def test_vendored_fonts_are_attributed(notices_text: str) -> None:
    """Each font file, its family and its licence appear where they must."""
    problems: list[str] = []
    for rel, family in VENDORED_FONTS.items():
        if not (REPO_ROOT / rel).is_file():
            problems.append(f"{rel.as_posix()} is registered but does not exist")
            continue
        if family not in notices_text:
            problems.append(f"{family} is not named in THIRD_PARTY_NOTICES.md")
        if rel.name not in notices_text and rel.parent.as_posix() not in notices_text:
            problems.append(
                f"{rel.as_posix()} is covered by no notice entry: name either "
                "the file or its directory so a reader can tell what the "
                "attribution applies to"
            )
    assert not problems, problems


def test_each_font_family_ships_its_licence_text() -> None:
    """OFL-1.1 section 2: the licence travels with every copy, served ones too.

    The files live beside the fonts under `public/`, so Vite copies them into
    `dist/` and the image serves them from the same origin as the fonts. A
    reader who fetched a font can fetch its licence from the same place.
    """
    for family, rel in FONT_LICENCE_FILES.items():
        path = REPO_ROOT / rel
        assert path.is_file(), f"{family}: missing licence text at {rel.as_posix()}"
        text = path.read_text(encoding="utf-8")
        assert (
            "SIL OPEN FONT LICENSE" in text.upper()
        ), f"{family}: {rel.as_posix()} does not look like the OFL"
        # The copyright line is the half section 2 asks for beyond the licence
        # body, and the copy under services/license_texts/ carries none, which
        # is why it must not be reused here.
        assert "Copyright" in text, (
            f"{family}: {rel.as_posix()} carries no copyright line, so it does "
            "not satisfy OFL-1.1 section 2 on its own"
        )


# ---------------------------------------------------------------------------
# npm dependencies in the frontend bundle
# ---------------------------------------------------------------------------

FRONTEND = REPO_ROOT / "apps" / "frontend"
FRONTEND_NOTICES_NAME = "frontend-third-party.txt"

#: Production packages whose licence (BSD-3-Clause) requires the notice to be
#: reproduced "in the documentation and/or other materials provided with the
#: distribution". They arrive through @primer/react, and the first two tarballs
#: do not all carry a LICENSE file, which is why the collector has a fallback.
BSD_PACKAGES = ("@lit-labs/react", "@lit-labs/ssr-dom-shim", "@oddbird/popover-polyfill")
PRIMER_PACKAGE = "@primer/react"


def _lock_production_packages() -> dict[str, str]:
    """Name -> licence id of every non-dev entry of the frontend lockfile."""
    lock = json.loads(_read(FRONTEND / "package-lock.json"))
    found: dict[str, str] = {}
    for key, entry in lock["packages"].items():
        if not key or entry.get("link") or entry.get("dev"):
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        found[name] = str(entry.get("license", ""))
    return found


def _fallback_files(name: str) -> list[Path]:
    """Committed licence texts that may stand in for the package's own file."""
    candidates = [FRONTEND / "licenses" / (name.replace("/", "-") + ".txt")]
    if name.startswith("@"):
        candidates.append(FRONTEND / "licenses" / (name.split("/")[0] + ".txt"))
    return candidates


#: Fonts that arrive as npm packages rather than files under `public/fonts`.
#: `test_every_vendored_font_is_registered` cannot see them: Vite emits their
#: woff2 files into `dist/assets` from `node_modules`. Name -> the family
#: THIRD_PARTY_NOTICES.md must name.
NPM_FONT_PACKAGES = {"pretendard": "Pretendard"}


def test_npm_font_packages_are_attributed(notices_text: str) -> None:
    """A font package in the bundle has a notice entry and its OFL text.

    The pretendard tarball keeps its licence under `dist/`, where the
    collector does not look, so the committed fallback is what puts the
    copyright line into the generated notices.
    """
    packages = _lock_production_packages()
    for name, family in NPM_FONT_PACKAGES.items():
        assert packages.get(name) == "OFL-1.1", (name, packages.get(name))
        assert f"### {family}" in notices_text, f"{family} has no THIRD_PARTY_NOTICES.md entry"
        assert f"`{name}` npm package" in notices_text
        fallback = _fallback_files(name)[0]
        assert fallback.is_file(), f"{fallback} is missing"
        text = fallback.read_text(encoding="utf-8")
        assert "SIL OPEN FONT LICENSE" in text.upper()
        assert "Copyright" in text


def test_lockfile_lists_primer_and_its_bsd_dependencies() -> None:
    """The packages the notices must cover are really in the production tree.

    Without this the checks below could pass over a lockfile that no longer
    contains them (for instance after Primer is removed) and say nothing.
    """
    packages = _lock_production_packages()
    assert PRIMER_PACKAGE in packages
    for name in BSD_PACKAGES:
        assert packages.get(name) == "BSD-3-Clause", (name, packages.get(name))


def test_frontend_packages_without_a_licence_file_have_a_committed_text() -> None:
    """A package whose tarball ships no LICENSE needs licenses/<name>.txt.

    @primer/react is the known case: its npm tarball has no licence file.
    Checked from the lockfile and the licences directory, so it runs without
    node_modules; the generator test below covers the installed tree.
    """
    assert _fallback_files(PRIMER_PACKAGE)[0].is_file(), (
        "apps/frontend/licenses/@primer-react.txt is missing: @primer/react "
        "publishes no LICENSE file, so its MIT text must be committed."
    )
    text = _fallback_files(PRIMER_PACKAGE)[0].read_text(encoding="utf-8")
    assert "MIT License" in text
    assert "GitHub, Inc." in text
    assert "Permission is hereby granted" in text


def test_build_generates_the_notices_and_the_image_ships_them() -> None:
    """`npm run build` writes the file, and Dockerfile.prod carries it twice.

    Once inside /usr/share/nginx/html (served with the web build, where the
    code a browser downloads is) and once under /licenses/ with the other
    notices.
    """
    package = json.loads(_read(FRONTEND / "package.json"))
    build = package["scripts"]["build"]
    assert build.index("vite build") < build.index("collect-licenses.mjs"), (
        "collect-licenses.mjs must run after vite build, which empties dist/"
    )

    dockerfile = _read(FRONTEND / "Dockerfile.prod")
    assert "COPY --from=build /app/dist /usr/share/nginx/html" in dockerfile
    copies = [
        line
        for line in dockerfile.splitlines()
        if line.startswith("COPY --from=build")
        and f"/app/dist/licenses/{FRONTEND_NOTICES_NAME}" in line
        and f"/licenses/{FRONTEND_NOTICES_NAME}" in line.split()[-1]
    ]
    assert copies, (
        f"Dockerfile.prod does not copy dist/licenses/{FRONTEND_NOTICES_NAME} to "
        f"/licenses/{FRONTEND_NOTICES_NAME}"
    )


def test_notices_file_points_at_the_generated_frontend_notices(notices_text: str) -> None:
    assert f"/licenses/{FRONTEND_NOTICES_NAME}" in notices_text


def test_generated_frontend_notices_list_primer_and_the_bsd_packages(tmp_path: Path) -> None:
    """Run the real generator and read its output.

    Needs node and an installed node_modules (CI's frontend jobs have both; the
    backend job may not). It is skipped, with the reason, rather than passing
    without looking when either is missing.
    """
    node = shutil.which("node")
    if node is None or not (FRONTEND / "node_modules" / "@primer" / "react").is_dir():
        pytest.skip("node or apps/frontend/node_modules is not available")

    out = tmp_path / FRONTEND_NOTICES_NAME
    result = subprocess.run(
        [node, "scripts/collect-licenses.mjs", "--out", str(out)],
        cwd=FRONTEND,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    body = out.read_text(encoding="utf-8")

    assert re.search(rf"^{re.escape(PRIMER_PACKAGE)}@\S+\nLicense: MIT$", body, re.MULTILINE)
    for name in BSD_PACKAGES:
        pattern = rf"^{re.escape(name)}@\S+\nLicense: BSD-3-Clause$"
        assert re.search(pattern, body, re.MULTILINE), f"{name} is not listed as BSD-3-Clause"
    # Each BSD-3-Clause entry carries the licence text, not just a name.
    assert body.count("Redistributions in binary form must reproduce") >= len(BSD_PACKAGES)


# ---------------------------------------------------------------------------
# Corresponding source bundled in the worker image
# ---------------------------------------------------------------------------

WORKER_DOCKERFILE = BACKEND / "Dockerfile.worker"

#: How the worker Dockerfile names a file it places in the source directory.
#: Every archive there is the corresponding source for object code in the
#: image, so a reader of THIRD_PARTY_NOTICES.md must be able to find it.
_BUNDLED_SOURCE_RE = re.compile(r'"\$\{BOMLENS_PORTAL_SOURCES_DIR\}/([^"]+)"')
_DOCKER_VAR_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


def _dockerfile_env(text: str) -> dict[str, str]:
    """Collect ``ENV KEY=VALUE`` assignments, continuation lines joined."""
    env: dict[str, str] = {}
    for line in text.replace("\\\n", " ").splitlines():
        stripped = line.strip()
        if not stripped.startswith("ENV "):
            continue
        for token in stripped[4:].split():
            key, sep, value = token.partition("=")
            if sep:
                env[key] = value
    return env


def _expand(value: str, env: dict[str, str]) -> str:
    def lookup(match: re.Match[str]) -> str:
        name = match.group(1)
        assert name in env, f"{value!r} uses ${{{name}}}, which no ENV line sets"
        return env[name]

    return _DOCKER_VAR_RE.sub(lookup, value)


def test_bundled_sources_are_listed_in_the_notices(notices_text: str) -> None:
    """Each source archive the worker image bundles is named in the notice.

    The archives are there so that the LGPL object code in scancode's venv has
    its source in the same image. If the Dockerfile adds or renames one and
    THIRD_PARTY_NOTICES.md is not updated, a reader cannot find it.
    """
    text = _read(WORKER_DOCKERFILE)
    env = _dockerfile_env(text)
    sources_dir = env.get("BOMLENS_PORTAL_SOURCES_DIR")
    assert sources_dir, "Dockerfile.worker no longer sets BOMLENS_PORTAL_SOURCES_DIR"
    bundled = sorted({_expand(m, env) for m in _BUNDLED_SOURCE_RE.findall(text)})
    assert bundled, (
        "found no file placed under ${BOMLENS_PORTAL_SOURCES_DIR} in Dockerfile.worker, "
        "so either the block moved or the pattern stopped matching, and a gate "
        "that examines nothing reports success"
    )
    assert (
        sources_dir in notices_text
    ), f"THIRD_PARTY_NOTICES.md does not say the sources are in {sources_dir}"
    missing = [name for name in bundled if name not in notices_text]
    assert not missing, (
        f"Dockerfile.worker bundles {missing} under {sources_dir}, but "
        "THIRD_PARTY_NOTICES.md does not name them"
    )


def test_pinned_lgpl_versions_match_the_notices(notices_text: str) -> None:
    """The LGPL rows in the notice carry the versions the Dockerfile pins."""
    env = _dockerfile_env(_read(WORKER_DOCKERFILE))
    rows = {
        "p7zip": env["P7ZIP_VERSION"],
        "intbitset": env["SCANCODE_INTBITSET_VERSION"],
        "chardet": env["SCANCODE_CHARDET_VERSION"],
    }
    problems = []
    for name, version in rows.items():
        row = re.search(rf"^\| \*\*{name}\*\*.*$", notices_text, re.MULTILINE)
        if row is None:
            problems.append(f"no §2 row for {name}")
        elif f"**{version}**" not in row.group(0):
            problems.append(f"§2 row for {name} does not say {version}: {row.group(0)}")
    assert not problems, problems


def test_system_python_chardet_is_below_7_and_in_the_notices(
    notices_text: str,
) -> None:
    """The worker's system Python installs requirements-dev.lock, chardet too.

    diff-cover pulls chardet in there. requirements-dev.txt holds it below 7,
    the line before the relicensed rewrite, and the notice names the version
    the lock resolved.
    """
    lock = _read(BACKEND / "requirements-dev.lock")
    match = re.search(r"^chardet==(\S+)", lock, re.MULTILINE)
    assert match, "requirements-dev.lock no longer pins chardet; re-check §2"
    version = match.group(1)
    assert int(version.split(".")[0]) < 7, (
        f"requirements-dev.lock resolves chardet {version}; requirements-dev.txt "
        "is meant to hold it below 7"
    )
    assert (
        f"chardet {version}" in notices_text
    ), f"THIRD_PARTY_NOTICES.md does not name the system-Python chardet {version}"


# The BomLens images BomLens Portal runs (SCAN_ENGINE=bomlens) are pinned in
# core/config.py and named again in prose: the notices file's section 4 and
# the administrator guide's licence and air-gap sections, EN and KO. A pull
# request that moves the images to another repository changes config.py; this
# fails until the documents name the new repository and drop the old one.
ENGINE_IMAGE_DOC_SECTIONS = (
    (Path("THIRD_PARTY_NOTICES.md"), "## 4. Images BomLens Portal runs but does not distribute"),
    (Path("docs-site/docs/admin-guide/dynamic-scan-executor.md"), "{#engine-image-licences}"),
    (
        Path(
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/"
            "admin-guide/dynamic-scan-executor.md"
        ),
        "{#engine-image-licences}",
    ),
    (Path("docs-site/docs/admin-guide/offline-install.md"), "{#bomlens-engine-images}"),
    (
        Path(
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/"
            "admin-guide/offline-install.md"
        ),
        "{#bomlens-engine-images}",
    ),
)

#: A BomLens image repository as the documents write it: a registry host with
#: a dot, then the path. ``/usr/share/bomlens/`` and ``<your-registry>/bomlens``
#: have no such host and are not matched; ``github.com/...`` is, and is skipped.
_BOMLENS_REPO_RE = re.compile(
    r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?/(?:[a-z0-9._-]+/)*bomlens[a-z0-9-]*"
)


def _repository(reference: str) -> str:
    """``registry/path:tag@sha256:...`` without its tag and digest."""
    name = reference.split("@", 1)[0]
    head, _, last = name.rpartition("/")
    return f"{head}/{last.split(':', 1)[0]}"


def _section(text: str, marker: str) -> str:
    """From the heading that holds ``marker`` to the next heading of its level or above."""
    start = text.rfind("\n", 0, text.index(marker)) + 1
    level = len(text[start:].split(" ", 1)[0])
    body_start = text.index("\n", start)
    following = re.search(rf"^#{{1,{level}}} ", text[body_start:], re.MULTILINE)
    return text[start : body_start + following.start()] if following else text[start:]


def test_engine_image_documents_name_the_configured_repositories() -> None:
    """Section 4 of the notices and the admin guide name the pinned BomLens repositories."""
    from core.config import BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT, BOMLENS_IMAGE_DEFAULT

    configured = {
        _repository(BOMLENS_IMAGE_DEFAULT),
        _repository(BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT),
    }
    # The pattern below must be able to see the configured names, or a renamed
    # image would pass as "nothing stale, nothing found".
    unseen = [r for r in configured if not _BOMLENS_REPO_RE.fullmatch(r)]
    assert not unseen, f"_BOMLENS_REPO_RE does not match the configured {unseen}"

    problems = []
    for path, marker in ENGINE_IMAGE_DOC_SECTIONS:
        text = _read(REPO_ROOT / path)
        assert marker in text, f"{path} has no section marked {marker!r}"
        named = {
            m.group(0)
            for m in _BOMLENS_REPO_RE.finditer(_section(text, marker))
            if not m.group(0).startswith("github.com/")
        }
        if missing := configured - named:
            problems.append(f"{path} does not name {sorted(missing)}")
        if stale := named - configured:
            problems.append(f"{path} names {sorted(stale)}, which config.py does not pin")
    assert not problems, problems


def _sevenzip_probe_script() -> str:
    """The shell statements of the worker 7z check, cut out of the RUN step."""
    text = _read(WORKER_DOCKERFILE)
    start = text.index('    sevenzip="$(')
    end = text.index("    ls -lR", start)
    return text[start:end].replace("\\\n", " ")


def _run_sevenzip_probe(
    tmp_path: Path, arch: str, *, module: str | None, version_line: str = ""
) -> subprocess.CompletedProcess[str]:
    """Run the real probe with a stand-in venv python and a stand-in dpkg.

    ``module`` is the path the stand-in extractcode_7z reports for 7z, or None
    for a venv without the module (the arm64 wheel layout).
    """
    py = tmp_path / "py"
    if module is None:
        py.write_text(
            "#!/bin/sh\n"
            "echo \"ModuleNotFoundError: No module named 'extractcode_7z'\" >&2\n"
            "exit 1\n"
        )
    else:
        py.write_text(f"#!/bin/sh\necho {module}\n")
    py.chmod(0o755)
    script = (
        "set -eu\n"
        f"dpkg() {{ echo {arch}; }}\n"
        f'py="{py}"\n'
        "P7ZIP_VERSION=16.02\n" + _sevenzip_probe_script() + "\necho PROBE_OK\n"
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)


def _fake_sevenzip(tmp_path: Path, banner: str) -> Path:
    exe = tmp_path / "7z"
    exe.write_text(f"#!/bin/sh\necho '{banner}'\n")
    exe.chmod(0o755)
    return exe


def test_worker_sevenzip_probe_tolerates_missing_module_on_arm64(
    tmp_path: Path,
) -> None:
    """arm64 has no extractcode_7z (the wheel ships only for x86); the build goes on."""
    result = _run_sevenzip_probe(tmp_path, "arm64", module=None)
    assert result.returncode == 0, result.stderr
    assert "PROBE_OK" in result.stdout


def test_worker_sevenzip_probe_fails_on_amd64_without_module(tmp_path: Path) -> None:
    """A missing module on amd64 means the wheel layout changed: fail, say why."""
    result = _run_sevenzip_probe(tmp_path, "amd64", module=None)
    assert result.returncode == 1
    assert "ships no 7z binary on amd64" in result.stderr
    assert "PROBE_OK" not in result.stdout


def test_worker_sevenzip_probe_fails_on_amd64_without_binary(tmp_path: Path) -> None:
    result = _run_sevenzip_probe(tmp_path, "amd64", module=str(tmp_path / "absent"))
    assert result.returncode == 1
    assert "ships no 7z binary on amd64" in result.stderr


def test_worker_sevenzip_probe_checks_the_version_when_the_binary_exists(
    tmp_path: Path,
) -> None:
    good = _fake_sevenzip(tmp_path, "p7zip Version 16.02 (locale=C)")
    ok = _run_sevenzip_probe(tmp_path, "amd64", module=str(good))
    assert ok.returncode == 0, ok.stderr
    bad = _fake_sevenzip(tmp_path, "p7zip Version 17.05 (locale=C)")
    wrong = _run_sevenzip_probe(tmp_path, "amd64", module=str(bad))
    assert wrong.returncode == 1
    assert "bundled 7z is not p7zip 16.02" in wrong.stderr
