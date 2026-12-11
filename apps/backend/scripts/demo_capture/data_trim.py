# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Trim generated SBOMs and SARIF documents down to what the demo data needs.

    cd apps/backend
    python -m scripts.demo_capture.data_trim sbom generated.cdx.json out.cdx.json \\
        --name nodegoat --version 1.3.0 --purl pkg:npm/owasp-nodejs-goat@1.3.0
    python -m scripts.demo_capture.data_trim sarif generated.sarif out.sarif

The files in ``data/`` start as scanner output for a public repository
(data/README.md). cdxgen's output carries the maintainers' names and e-mail
addresses, registry publishing statistics and the absolute paths of the
machine that ran it; Trivy's SARIF names the scanned folder as an absolute
``file://`` base. None of that is used by the demo, and none of it may be
published.

An SBOM keeps, per component, only the identity (type, bom-ref, group, name,
version, purl), the scope and the declared licenses, plus the dependency
graph. A SARIF document loses ``originalUriBaseIds`` and the source lines its
results copy (``snippet``, ``contextRegion``); its results keep their
repository-relative paths, and a secret finding whose ``Match:`` line is not
masked stops the trim. Either refuses to be written while it still holds an
e-mail address, an absolute path or an access token.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from scripts.demo_capture.leak_check import EMAIL, SHAPES

COMPONENT_KEYS = ("type", "bom-ref", "group", "name", "version", "purl", "scope")
LICENSE_KEYS = ("id", "name")

# What must not survive a trim. The e-mail and token shapes are the leak
# check's, which reads the bundle built from these files again. A path is a
# string starting at a root folder of the machines that generate these files,
# a file URL, or a home folder anywhere in a string.
_ABSOLUTE_PATH = re.compile(
    r'"(?:/(?:Users|home|private|tmp|var|root|opt|mnt|workspace)/|[A-Za-z]:\\\\)|file:///'
)
_TOKEN_SHAPES = (
    "AWS access key",
    "payment API key",
    "GitHub token",
    "GitLab token",
    "Slack token",
    "Google API key",
    "private key",
    "JWT",
)

# SARIF keys that copy source lines. A secret finding's snippet is the line
# that holds the secret, unmasked.
SARIF_SOURCE_KEYS = ("snippet", "contextRegion")

# Trivy writes a secret finding's line as `Match: ...` with the secret
# replaced by `*`. A `Match:` line without a run of them is not masked.
_MATCH_LINE = re.compile(r"^Match:(.*)$", re.MULTILINE)
_MASK = re.compile(r"\*{4,}")


def check_trimmed(text: str) -> list[str]:
    """What *text* still holds that a published data file must not."""
    problems = []
    if EMAIL.search(text):
        problems.append("an e-mail address is left")
    if _ABSOLUTE_PATH.search(text) or any(
        SHAPES[name].search(text) for name in ("local home path", "runner home path")
    ):
        problems.append("an absolute path is left")
    if any(SHAPES[name].search(text) for name in _TOKEN_SHAPES):
        problems.append("an access token is left")
    return problems


def _refuse_leftovers(document: dict[str, Any]) -> dict[str, Any]:
    problems = check_trimmed(json.dumps(document))
    if problems:
        raise ValueError("; ".join(problems))
    return document


def _licenses(entries: object) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("expression"), str):
            out.append({"expression": entry["expression"]})
            continue
        license_ = entry.get("license")
        if isinstance(license_, dict):
            kept = {k: license_[k] for k in LICENSE_KEYS if isinstance(license_.get(k), str)}
            if kept:
                out.append({"license": kept})
    return out


def trim_component(component: dict[str, Any]) -> dict[str, Any]:
    """*component* with only its identity, scope, licenses and children."""
    kept = {k: component[k] for k in COMPONENT_KEYS if component.get(k) not in (None, "")}
    licenses = _licenses(component.get("licenses"))
    if licenses:
        kept["licenses"] = licenses
    children = component.get("components")
    if isinstance(children, list) and children:
        kept["components"] = [trim_component(c) for c in children if isinstance(c, dict)]
    return kept


def trim_sbom(
    document: dict[str, Any],
    *,
    name: str,
    version: str,
    purl: str,
    timestamp: str,
) -> dict[str, Any]:
    """The trimmed SBOM, about the project named *name* at *version*.

    The subject (``metadata.component``) takes *name*, *version* and *purl*;
    a generator's ``@latest`` or empty version says nothing about which
    revision was read. Dependency entries that pointed at the old subject
    follow it to the new bom-ref.
    """
    metadata = document.get("metadata") or {}
    subject = metadata.get("component") or {}
    old_ref = subject.get("bom-ref")
    tools = metadata.get("tools")
    tool_components = tools.get("components", []) if isinstance(tools, dict) else []
    kept_tools = [
        {k: t[k] for k in ("type", "name", "version") if isinstance(t.get(k), str)}
        for t in tool_components
        if isinstance(t, dict)
    ]
    new_subject = trim_component(subject)
    for key in ("group", "scope", "components"):
        new_subject.pop(key, None)
    new_subject.update({"type": "application", "name": name, "version": version})
    new_subject["purl"] = purl
    new_subject["bom-ref"] = purl

    dependencies = []
    for entry in document.get("dependencies") or []:
        ref = purl if entry.get("ref") == old_ref else entry.get("ref")
        depends_on = [purl if d == old_ref else d for d in entry.get("dependsOn") or []]
        dependencies.append({"ref": ref, "dependsOn": depends_on})

    return _refuse_leftovers(
        {
            "bomFormat": "CycloneDX",
            "specVersion": document.get("specVersion", "1.6"),
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": {"components": kept_tools},
                "component": new_subject,
            },
            "components": [trim_component(c) for c in document.get("components") or []],
            "dependencies": dependencies,
        }
    )


def _drop_keys(value: object, keys: tuple[str, ...]) -> None:
    if isinstance(value, dict):
        for key in keys:
            value.pop(key, None)
        for item in value.values():
            _drop_keys(item, keys)
    elif isinstance(value, list):
        for item in value:
            _drop_keys(item, keys)


def unmasked_matches(document: dict[str, Any]) -> list[str]:
    """The rule ids of results whose ``Match:`` line shows the secret."""
    found = []
    for run in document.get("runs") or []:
        for result in run.get("results") or []:
            text = (result.get("message") or {}).get("text") or ""
            for line in _MATCH_LINE.findall(text):
                if not _MASK.search(line):
                    found.append(str(result.get("ruleId")))
    return found


def trim_sarif(document: dict[str, Any]) -> dict[str, Any]:
    """The SARIF *document* without the folder's base and copied source lines.

    Refused while a secret finding's ``Match:`` line is not masked.
    """
    trimmed = json.loads(json.dumps(document))
    for run in trimmed.get("runs") or []:
        run.pop("originalUriBaseIds", None)
        _drop_keys(run.get("results"), SARIF_SOURCE_KEYS)
    unmasked = unmasked_matches(trimmed)
    if unmasked:
        raise ValueError(f"secret matches are not masked: {', '.join(unmasked)}")
    return _refuse_leftovers(trimmed)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scripts.demo_capture.data_trim")
    kinds = parser.add_subparsers(dest="kind", required=True)
    sbom = kinds.add_parser("sbom")
    sbom.add_argument("source", type=Path)
    sbom.add_argument("out", type=Path)
    sbom.add_argument("--name", required=True)
    sbom.add_argument("--version", required=True)
    sbom.add_argument("--purl", required=True)
    sbom.add_argument("--timestamp", help="metadata.timestamp (default: the source's own)")
    sarif = kinds.add_parser("sarif")
    sarif.add_argument("source", type=Path)
    sarif.add_argument("out", type=Path)
    args = parser.parse_args(argv)

    document = json.loads(args.source.read_text(encoding="utf-8"))
    if args.kind == "sbom":
        timestamp = args.timestamp or (document.get("metadata") or {}).get("timestamp", "")
        trimmed = trim_sbom(
            document, name=args.name, version=args.version, purl=args.purl, timestamp=timestamp
        )
    else:
        trimmed = trim_sarif(document)
    args.out.write_text(json.dumps(trimmed, indent=1, ensure_ascii=False) + "\n", "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
