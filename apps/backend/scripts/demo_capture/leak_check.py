# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Refuse a static demo bundle that carries anything that must not be public.

The bundle becomes files anyone can download. Three kinds of check run over
every file, before anything is compressed:

- Known values. The capture environment's real secrets (the JWT signing key,
  the API key HMAC secret, the database password, the tokens the capture
  itself received, the host name, the checkout path) are searched for as
  plain strings, and also URL-encoded, base64-encoded and without regard to
  case. Because the check looks for values it knows, not finding one means
  it is not there.
- Shapes. A ``hashed_password`` key, a bcrypt hash, any JWT, a private key
  block, credentials inside a URL, an e-mail address outside the demo
  domain, the CI runner's or anyone's home directory, access tokens by
  their issuers' prefixes and the markers of the
  verification fixtures the full seed adds (``fx-appr``, ``whsec_``).
- Content the check cannot read. A body that does not decode, an archive
  that does not open and any PDF are findings themselves: the report PDFs
  draw text as font glyph ids, so their words are not in the file in any
  form a string search can see, and "found nothing" there would mean
  "looked at nothing".

Each file is read as written and again decoded: JSON string values,
``body_text``, and ``body_base64`` bytes, opening zip archives (spreadsheets,
signature bundles) and gzip. ``self_test`` plants one of each rule in copies
of a real file, in JSON, text, a zip and gzip, and confirms the check reports
it, so a check that stopped reading would fail rather than pass.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import json
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

# Shorter values would match by accident and say nothing.
MIN_KNOWN_VALUE_LENGTH = 6

# The seeded accounts' domain (scripts/seed_demo.py); any other address in
# the bundle is somebody's real one.
DEMO_EMAIL_DOMAIN = "demo.trustedoss.dev"

SHAPES: dict[str, re.Pattern[str]] = {
    "hashed_password key": re.compile(r"hashed_password"),
    "bcrypt hash": re.compile(r"\$2[abxy]\$\d{2}\$"),
    "JWT": re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    # A scheme is a run of scheme characters with a letter in it. Matched
    # only from the start of a run and without backtracking into it: tried
    # at every letter of a long base64 body, the plain form takes minutes.
    "credentials in a URL": re.compile(
        r"(?<![A-Za-z0-9+.-])[0-9+.-]*+[A-Za-z][A-Za-z0-9+.-]*+://" r"[^\s/@:\"'<>]+:[^\s/@\"'<>]+@"
    ),
    "runner home path": re.compile(r"/home/runner\b"),
    # Somebody's own machine: a home folder anywhere in a string, as a file
    # path, after `file://` or in a Windows form. Not right after a name or
    # path character, so `https://example.org/home/x/` is a web path and not
    # matched. A system folder (`/var/lib/...`, `/usr/...`) says nothing
    # about who ran the scan and is left alone.
    "local home path": re.compile(
        r"(?<![A-Za-z0-9._~%-])/(?:Users|home)/(?!runner\b)[A-Za-z0-9._-]+/"
        r"|\b[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[A-Za-z0-9._ -]+(?:\\|/)"
    ),
    # Access tokens by their issuers' fixed prefixes. Scanner output masks a
    # matched secret; one that slipped through unmasked has one of these.
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "payment API key": re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}"),
    "GitHub token": re.compile(r"\bgh[opsur]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "Slack token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "verification fixture marker": re.compile(r"fx-appr"),
    "webhook secret": re.compile(r"whsec_"),
}

# The last label must be letters: a package URL's `name@1.0.0` is not mail.
# The local part is matched from the start of its run only, for the reason
# given at "credentials in a URL".
EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]++@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![A-Za-z0-9-])"
)
FOREIGN_EMAIL = "email outside the demo domain"

# Raised by the decoding itself rather than by a match.
UNDECODABLE = "undecodable body"
UNREADABLE_ARCHIVE = "unreadable archive"
PDF = "PDF (text cannot be checked)"

# One sample per searched rule, for self_test. Built from pieces so this file
# does not itself look like it carries them.
SHAPE_SAMPLES: dict[str, str] = {
    "hashed_password key": '{"hashed_' + 'password": "x"}',
    "bcrypt hash": "$2" + "b$12$" + "R9h/cIPz0gi.URNNX3kh2O",
    "JWT": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.sig",
    "private key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "credentials in a URL": "postgresql://" + "app:s3cret" + "@db.internal:5432/x",
    "runner home path": "/home/" + "runner/work/bomlens-portal/bomlens-portal/apps",
    "local home path": "cloned into /Us" + "ers/someone/src/app",
    "AWS access key": "AK" + "IA" + "Q3EXAMPLE7KEYID0",
    "payment API key": "sk" + "_live_" + "0123456789abcdefABCD",
    "GitHub token": "gh" + "p_" + "0123456789abcdefghijABCDEFGHIJ012345",
    "GitLab token": "gl" + "pat-" + "0123456789abcdefABCD",
    "Slack token": "xo" + "xb-" + "0123456789-abcdef",
    "Google API key": "AI" + "za" + "Sy0123456789abcdefghijABCDEFGHIJ012",
    "verification fixture marker": "fx-" + "appr-pending",
    "webhook secret": "whsec" + "_0123456789abcdef",
    FOREIGN_EMAIL: "someone" + "@example.org",
}


def has_foreign_email(text: str) -> bool:
    """True when *text* holds an e-mail address outside the demo domain."""
    return any(m.group(1).lower() != DEMO_EMAIL_DOMAIN for m in EMAIL.finditer(text))


def _rules() -> dict[str, Callable[[str], object]]:
    rules: dict[str, Callable[[str], object]] = {k: p.search for k, p in SHAPES.items()}
    rules[FOREIGN_EMAIL] = has_foreign_email
    return rules


@dataclass(frozen=True)
class KnownValue:
    label: str
    value: str

    def variants(self) -> list[tuple[str, str, bool]]:
        """(form, text, case-sensitive) for each way the value may be written."""
        raw = self.value.encode("utf-8")
        forms: list[tuple[str, str, bool]] = [("as written", self.value, False)]
        encoded = quote(self.value, safe="")
        if encoded != self.value:
            forms.append(("URL-encoded", encoded, False))
        # A value inside a longer base64 text is encoded differently for each
        # of the three byte offsets it can start at; the part that depends
        # only on the value is searched for each.
        for offset in range(3):
            whole = base64.b64encode(b"\0" * offset + raw).decode("ascii")
            core = whole[4 if offset else 0 : (offset + len(raw)) // 3 * 4]
            if len(core) >= 8:
                forms.append((f"base64 at offset {offset}", core, True))
                url_safe = core.replace("+", "-").replace("/", "_")
                if url_safe != core:
                    forms.append((f"URL-safe base64 at offset {offset}", url_safe, True))
        return forms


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


@dataclass(frozen=True)
class _Unreadable:
    rule: str


def _expand(data: bytes, depth: int = 0) -> Iterator[tuple[str, bytes | _Unreadable]]:
    """*data* and whatever it contains, each with a description.

    Content that cannot be read comes back as ``_Unreadable`` so the caller
    reports it instead of passing over it.
    """
    yield "bytes", data
    if data.startswith(b"%PDF"):
        yield "pdf", _Unreadable(PDF)
        return
    if depth >= 3:
        return
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = [(name, archive.read(name)) for name in archive.namelist()]
        except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
            yield "zip", _Unreadable(UNREADABLE_ARCHIVE)
            return
        for name, member in members:
            for where, inner in _expand(member, depth + 1):
                yield f"zip member {name} {where}", inner
    elif data.startswith(b"\x1f\x8b"):
        try:
            inflated = gzip.decompress(data)
        except (OSError, EOFError):
            yield "gzip", _Unreadable(UNREADABLE_ARCHIVE)
            return
        for where, inner in _expand(inflated, depth + 1):
            yield f"gzip {where}", inner


def _texts(raw: str) -> Iterator[tuple[str, str | _Unreadable]]:
    """The places to search in one bundle file."""
    yield "file", raw
    try:
        stored = json.loads(raw)
    except json.JSONDecodeError:
        yield "file", _Unreadable(UNDECODABLE)
        return
    yield "decoded JSON", "\n".join(_strings(stored))
    if isinstance(stored, dict) and "body_base64" in stored:
        try:
            data = base64.b64decode(str(stored["body_base64"]), validate=True)
        except (binascii.Error, ValueError):
            yield "body_base64", _Unreadable(UNDECODABLE)
            return
        for where, chunk in _expand(data):
            text = chunk if isinstance(chunk, _Unreadable) else chunk.decode("latin-1")
            yield f"body_base64 {where}", text


def check_text(name: str, raw: str, known: Sequence[KnownValue]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(rule: str, where: str) -> None:
        if (rule, where) not in seen:
            seen.add((rule, where))
            findings.append(Finding(name, rule, where))

    rules = _rules()
    forms = [(v.label, form, text, case) for v in known for form, text, case in v.variants()]
    for where, text in _texts(raw):
        if isinstance(text, _Unreadable):
            add(text.rule, where)
            continue
        lowered = text.lower()
        for label, form, value, case_sensitive in forms:
            hit = value in text if case_sensitive else value.lower() in lowered
            if hit:
                add(f"known value {label}", f"{where}, {form}")
        for rule, test in rules.items():
            if test(text):
                add(rule, where)
    return findings


def check_bundle(root: Path, known: Sequence[KnownValue]) -> Report:
    """Every file under *root*, checked. ``files`` is how many were read."""
    files = sorted(p for p in root.rglob("*") if p.is_file())
    findings: list[Finding] = []
    for path in files:
        raw = path.read_text(encoding="utf-8")
        findings.extend(check_text(str(path.relative_to(root)), raw, known))
    return Report(files=len(files), findings=tuple(findings))


def _zip_with(text: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("planted.txt", text)
    return buffer.getvalue()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


# Where self_test hides each plant: the forms a stored body takes.
PLANT_PLACES: dict[str, Callable[[dict[str, object], str], dict[str, object]]] = {
    "in JSON": lambda stored, text: {**stored, "planted": {"note": text}},
    "in body_text": lambda stored, text: {"status": 200, "body_text": text},
    "inside a zip": lambda stored, text: {"status": 200, "body_base64": _b64(_zip_with(text))},
    "inside gzip": lambda stored, text: {
        "status": 200,
        "body_base64": _b64(gzip.compress(text.encode("utf-8"))),
    },
}


def self_test(sample: str, known: Sequence[KnownValue]) -> list[str]:
    """Plant every rule's sample in copies of *sample*; return the ones missed.

    *sample* is the text of a real bundle file. Each planted copy must yield a
    finding for that rule, in each place a body can hold text. An empty
    return means every rule caught every plant.
    """
    stored = json.loads(sample)
    if check_text("sample", sample, known):
        return ["the clean sample already has findings; plant test is meaningless"]
    plants: list[tuple[str, str]] = [(rule, text) for rule, text in SHAPE_SAMPLES.items()]
    plants += [(f"known value {v.label}", v.value) for v in known]
    missed: list[str] = []
    for rule, text in plants:
        for place, build in PLANT_PLACES.items():
            planted = json.dumps(build(stored, f"before {text} after"))
            if rule not in {f.rule for f in check_text("plant", planted, known)}:
                missed.append(f"{rule} {place}")
    return missed
