# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Refuse a static demo bundle that carries anything that must not be public.

The bundle becomes files anyone can download. Two kinds of check run over
every file, before anything is compressed:

- Known values. The capture environment's real secrets (the JWT signing key,
  the API key HMAC secret, the database password, the tokens the capture
  itself received, the host name, the checkout path) are searched for as
  plain strings. Because the check looks for values it knows, not finding one
  means it is not there.
- Shapes. A ``hashed_password`` key, a bcrypt hash, any JWT, a private key
  block, the CI runner's home directory and the markers of the verification
  fixtures the full seed adds (``fx-appr``, ``whsec_``).

Each file is read as written and again decoded: JSON string values,
``body_text``, and ``body_base64`` bytes, opening zip archives (spreadsheets,
signature bundles), gzip and the compressed streams inside a PDF.
``self_test`` plants one of each in a copy of a real file and confirms the
check reports it, so a check that stopped reading would fail rather than pass.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import json
import re
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

# Shorter values would match by accident and say nothing.
MIN_KNOWN_VALUE_LENGTH = 6

SHAPES: dict[str, re.Pattern[str]] = {
    "hashed_password key": re.compile(r"hashed_password"),
    "bcrypt hash": re.compile(r"\$2[abxy]\$\d{2}\$"),
    "JWT": re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "runner home path": re.compile(r"/home/runner\b"),
    "verification fixture marker": re.compile(r"fx-appr"),
    "webhook secret": re.compile(r"whsec_"),
}

# One sample per shape, for self_test. Built from pieces so this file does
# not itself look like it carries them.
SHAPE_SAMPLES: dict[str, str] = {
    "hashed_password key": '{"hashed_' + 'password": "x"}',
    "bcrypt hash": "$2" + "b$12$" + "R9h/cIPz0gi.URNNX3kh2O",
    "JWT": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.sig",
    "private key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "runner home path": "/home/" + "runner/work/trusca/trusca/apps",
    "verification fixture marker": "fx-" + "appr-pending",
    "webhook secret": "whsec" + "_0123456789abcdef",
}


@dataclass(frozen=True)
class KnownValue:
    label: str
    value: str


@dataclass(frozen=True)
class Finding:
    file: str
    rule: str
    where: str

    def __str__(self) -> str:
        return f"{self.file}: {self.rule} ({self.where})"


@dataclass(frozen=True)
class Report:
    files: int
    findings: tuple[Finding, ...]


def known_values(pairs: Iterable[tuple[str, str | None]]) -> list[KnownValue]:
    """Known values from (label, value) pairs, refusing ones too short to search.

    An empty or missing value is an error, not a skip: the caller asked for
    it to be checked, and skipping it would turn the check into a pass.
    """
    out: list[KnownValue] = []
    for label, value in pairs:
        if not value or len(value) < MIN_KNOWN_VALUE_LENGTH:
            raise ValueError(
                f"known value {label!r} is empty or shorter than "
                f"{MIN_KNOWN_VALUE_LENGTH} characters; it cannot be searched for"
            )
        out.append(KnownValue(label, value))
    return out


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


_PDF_STREAM = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)


def _expand(data: bytes, depth: int = 0) -> Iterator[tuple[str, bytes]]:
    """*data* and whatever it contains, each with a description."""
    yield "bytes", data
    if depth >= 3:
        return
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for name in archive.namelist():
                    for where, inner in _expand(archive.read(name), depth + 1):
                        yield f"zip member {name} {where}", inner
        except (zipfile.BadZipFile, OSError):
            pass
    elif data.startswith(b"\x1f\x8b"):
        try:
            yield from _expand(gzip.decompress(data), depth + 1)
        except (OSError, EOFError):
            pass
    elif data.startswith(b"%PDF"):
        for index, match in enumerate(_PDF_STREAM.finditer(data)):
            try:
                yield f"pdf stream {index}", zlib.decompress(match.group(1))
            except zlib.error:
                continue


def _texts(raw: str) -> Iterator[tuple[str, str]]:
    """The places to search in one bundle file."""
    yield "file", raw
    try:
        stored = json.loads(raw)
    except json.JSONDecodeError:
        return
    yield "decoded JSON", "\n".join(_strings(stored))
    if isinstance(stored, dict) and isinstance(stored.get("body_base64"), str):
        try:
            data = base64.b64decode(stored["body_base64"], validate=True)
        except (binascii.Error, ValueError):
            yield "body_base64", "(undecodable)"
            return
        for where, chunk in _expand(data):
            yield f"body_base64 {where}", chunk.decode("latin-1")


def check_text(name: str, raw: str, known: Sequence[KnownValue]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for where, text in _texts(raw):
        for value in known:
            if value.value in text and (value.label, where) not in seen:
                seen.add((value.label, where))
                findings.append(Finding(name, f"known value {value.label}", where))
        for rule, pattern in SHAPES.items():
            if pattern.search(text) and (rule, where) not in seen:
                seen.add((rule, where))
                findings.append(Finding(name, rule, where))
    return findings


def check_bundle(root: Path, known: Sequence[KnownValue]) -> Report:
    """Every file under *root*, checked. ``files`` is how many were read."""
    files = sorted(p for p in root.rglob("*") if p.is_file())
    findings: list[Finding] = []
    for path in files:
        raw = path.read_text(encoding="utf-8")
        findings.extend(check_text(str(path.relative_to(root)), raw, known))
    return Report(files=len(files), findings=tuple(findings))


def _zip_with(text: str) -> str:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("planted.txt", text)
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def self_test(sample: str, known: Sequence[KnownValue]) -> list[str]:
    """Plant every rule's sample in copies of *sample*; return the ones missed.

    *sample* is the text of a real bundle file. Each planted copy must yield a
    finding for that rule and none of the clean copy's, and a value hidden in a
    compressed archive must be found too. An empty return means every rule
    caught its plant.
    """
    stored = json.loads(sample)
    if check_text("sample", sample, known):
        return ["the clean sample already has findings; plant test is meaningless"]
    plants: list[tuple[str, str]] = [(rule, text) for rule, text in SHAPE_SAMPLES.items()]
    plants += [(f"known value {v.label}", v.value) for v in known]
    missed: list[str] = []
    for rule, text in plants:
        planted = dict(stored)
        planted["planted"] = {"note": f"before {text} after"}
        if rule not in {f.rule for f in check_text("plant", json.dumps(planted), known)}:
            missed.append(f"{rule} in JSON")
        zipped = {"status": 200, "body_base64": _zip_with(f"before {text} after")}
        if rule not in {f.rule for f in check_text("plant", json.dumps(zipped), known)}:
            missed.append(f"{rule} inside a zip")
    return missed
