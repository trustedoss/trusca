# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Received-SBOM conformance scoring — model 3 (supplier-submitted SBOM ingest).

When a customer uploads an SBOM their own CI / local tooling produced, we cannot
trust it blindly: a "shell" SBOM with no versions, no PURLs, or no dependency
graph makes CVE matching meaningless. Before (and regardless of) matching, we
score the *quality* of the submission against a fixed conformance bar so the
portal can surface a pass / warn / fail badge and a supplier can be sent a
rejection with concrete reasons.

This is a faithful Python port of the SK Telecom BomLens
``docker/lib/validate-sbom.sh`` (jq) checks, kept deliberately:

  mandatory   : timestamp, tool info, top-level component (name+version),
                100% component name+version, PURL coverage >= threshold,
                no pkg:generic, transitive dependency edges (> 0)
  recommended : license coverage >= threshold (warn only),
                hash coverage >= threshold (warn only)
  regulatory  : SHA-512 checksum / component creator / component filename /
                artifact URI / delivered-file properties coverage (CycloneDX
                only — BomLens #462 parity). Advisory AND verdict-neutral:
                they feed the regulatory crosswalk
                (:mod:`services.regulation_crosswalk`), never the result.

Scoring runs on the **original** submission bytes (before any CycloneDX
normalisation) so SPDX-specific metadata is judged accurately. It never raises
on a non-conformant document — a bad SBOM yields ``result="fail"``, not an
exception (the ingest pipeline still runs the match; see
``tasks/scan_sbom_ingest``).

G7 AI SBOM extension: when a CycloneDX document carries a
``machine-learning-model`` component, the 51 G7 minimum-element advisory
checks (:mod:`services.g7_conformance`) are appended to ``checks``. They are
informational only — all ``required=False`` and excluded from ``n_warn`` /
the overall ``result`` (see the aggregation note in :func:`evaluate`).

Pure function, no DB / network / filesystem — unit-testable offline (the
backend test lane otherwise needs docker redis).

Thresholds are read at call time via ``os.getenv`` (never module-level
constants — CLAUDE.md §11) so an operator can tune strictness without a rebuild.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from core.plural import count_noun
from services import sbom_component_walk

# ---------------------------------------------------------------------------
# Check catalogue. The id set is the SINGLE SOURCE OF TRUTH shared with the
# frontend mirror constant (a contract test asserts set equality — CLAUDE.md
# §2 rule 2). Do not rename an id without updating the FE mirror + test.
# ---------------------------------------------------------------------------
#: Component types that cannot answer a package question, so they sit outside
#: the mandatory coverage denominators.
_UNMEASURABLE_TYPES: frozenset[str] = frozenset({"data", "file"})


def _str_type(component: dict[str, Any]) -> str:
    """A component's declared type, or "" for any shape that is not a string.

    A hostile document may carry ``"type": {}``; set membership on an
    unhashable value raises, and this module promises never to raise on
    malformed input. An unrecognised type stays IN the package denominator —
    fail-closed, since the exclusion is what relaxes a mandatory check.
    """
    value = component.get("type")
    return value if isinstance(value, str) else ""


def _is_unmeasurable(component: dict[str, Any]) -> bool:
    return _str_type(component) in _UNMEASURABLE_TYPES

CHECK_IDS: tuple[str, ...] = (
    "timestamp",
    "tools",
    "top-component",
    "name-version",
    "purl",
    "no-generic",
    "transitive",
    "license",
    "hash",
    # Regulatory per-component field checks (BomLens #462 parity — BSI
    # TR-03183-2 / NTIA fields named by services/regulation_crosswalk.json).
    # CycloneDX scorer only; SPDX scorers keep the original 9 (upstream adds
    # them for CycloneDX only too).
    "hash-algorithm",
    "component-creator",
    "component-filename",
    "artifact-uri",
    "file-properties",
    # File components are excluded from the package denominators above, so they
    # are asked for the identifier they can carry instead.
    "file-hash",
)

# The five regulatory field checks are VERDICT-NEUTRAL by design (upstream
# comment: "they describe how well the SBOM would answer a regulator, and
# never move the submission verdict"). Like the G7 advisory checks they are
# all ``required=False``, and ``evaluate`` additionally excludes them from
# ``n_warn`` — otherwise virtually every real-world SBOM (SHA-512 checksums
# are rare in the wild) would flip from pass to warn the day this ships. A
# unit test locks the exclusion.
REGULATORY_FIELD_CHECK_IDS: frozenset[str] = frozenset(
    {
        "hash-algorithm",
        "component-creator",
        "component-filename",
        "artifact-uri",
        "file-properties",
    }
)

# Recognised input serialisations. RDF / XML SPDX are intentionally unsupported
# (see the model-3 plan: no spdx-tools dependency); they detect as "unknown".
FORMAT_CYCLONEDX = "cyclonedx"
FORMAT_SPDX_JSON = "spdx-json"
FORMAT_SPDX_TV = "spdx-tv"
FORMAT_UNKNOWN = "unknown"

# Cap on how many offending items we list per failed check (matches BomLens).
_MISSING_CAP = 50

#: Per-item ceiling for anything that reaches the verdict's JSONB column.
#: ``_MISSING_CAP`` bounds how MANY offender names are stored; this bounds how
#: LONG each one may be. Without it a single 30 MB component name — well within
#: the 32 MiB upload cap — lands in one row, and the checks column is read on
#: every conformance request.
_ITEM_CHARS_CAP = 512

# Per-format scorer return: (checks, component_count, purl%, license%, hash%).
# The coverage percentages are None for Tag-Value (presence-based only).
_ScoreResult = tuple[list["Check"], int, int | None, int | None, int | None]


def _purl_min_pct() -> int:
    return int(os.getenv("SBOM_CONFORMANCE_PURL_MIN_PCT", "90"))


def _license_min_pct() -> int:
    return int(os.getenv("SBOM_CONFORMANCE_LICENSE_MIN_PCT", "80"))


def _hash_min_pct() -> int:
    return int(os.getenv("SBOM_CONFORMANCE_HASH_MIN_PCT", "50"))


def _field_min_pct() -> int:
    """Threshold for the regulatory field-coverage checks (BomLens FIELD_MIN_PCT)."""
    return int(os.getenv("SBOM_CONFORMANCE_FIELD_MIN_PCT", "80"))


def _pct(n: int, d: int) -> int:
    """Integer percentage with zero-guard (matches jq ``pct``)."""
    if d == 0:
        return 0
    return (n * 100) // d


def _as_list(value: Any) -> list[Any]:
    """``value`` if it is a list, else ``[]`` — hostile-shape container guard.

    ``evaluate`` must NEVER raise on malformed input (a bad SBOM yields
    ``result="fail"``, not a dead ingest — see the module docstring), but the
    sync upload validator only whitelists the TOP-level structure, so any
    nested container can arrive as a scalar (``"hashes": 1``). The old
    ``value or []`` idiom passes such scalars straight into iteration →
    TypeError → the whole ingest task fails (security review, medium severity,
    feat/sbom-conformance-crosswalk). Route every nested container read
    through this guard instead.
    """
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict[str, Any]:
    """``value`` if it is a dict, else ``{}`` — same guard for objects."""
    return value if isinstance(value, dict) else {}


def sanitize_jsonb_text(value: str) -> str:
    """Persist-boundary cleaner for SBOM-derived strings headed into JSONB.

    Mirrors :func:`services.vex_import._clean_provenance`: drops C0 control
    characters except TAB (``\\x09``) and drops DEL (``\\x7f``); printable
    Unicode (incl. non-ASCII) passes through. Postgres TEXT/JSONB cannot store
    NUL (``\\x00``) — an embedded one in ``detail`` / ``missing`` / ``evidence``
    would abort the whole ingest persist with a ``DataError`` and leak the raw
    psycopg message into the user-visible ``scan.error_message``. CR/LF removal
    also blocks log/record injection through replayed check details.

    Lone surrogates (``0xD800``–``0xDFFF``) are dropped too: a hostile JSON
    document can carry ``"x\\ud800"``, which ``json.loads`` happily decodes
    into a Python str holding an UNPAIRED surrogate — not encodable to UTF-8,
    so any downstream ``.encode("utf-8")`` (psycopg's wire encode, the JSONB
    size guard's byte measurement) raises ``UnicodeEncodeError`` and sinks
    the whole persist. A surrogate-range code point inside an already-decoded
    str is by definition invalid (``json.loads`` combines VALID pairs into a
    single non-BMP character), so dropping the range never loses real text.
    """
    return "".join(
        ch
        for ch in value
        if ch == "\t"
        or (ord(ch) >= 0x20 and ord(ch) != 0x7F and not (0xD800 <= ord(ch) <= 0xDFFF))
    ).strip()


def document_components(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Every component the document describes: its subject, then its list.

    jq: ``[.metadata.component // empty] + [.components[]?]``

    ``metadata.component`` is what the document is *about*, and CycloneDX says
    it is a component like any other. Reading only ``components[]`` is how an
    ML-BOM whose subject is the model comes to report that it contains no
    models: the thing being described is not in the list of things it depends
    on, and nothing else claims to be a model.

    Order matters to callers that report the first match, and the subject comes
    first because it is the document's own claim about itself.

    Shared by the G7 evaluator's subject binding and the AI usage-verdict
    axis, which had the same question and must not answer it two ways.
    """
    out: list[dict[str, Any]] = []
    metadata = doc.get("metadata")
    if isinstance(metadata, dict):
        subject = metadata.get("component")
        if isinstance(subject, dict):
            out.append(subject)
    components = doc.get("components")
    if isinstance(components, list):
        out.extend(c for c in components if isinstance(c, dict))
    return out


@dataclass
class Check:
    id: str
    label: str
    required: bool
    status: str  # "pass" | "fail" | "warn"
    detail: str
    missing: list[str] = field(default_factory=list)
    # G7 AI-SBOM advisory extensions (services.g7_conformance). None on the 9
    # core checks; ``as_dict`` omits None fields so the core serialisation is
    # byte-identical to the pre-G7 shape (backwards-compatible persisted rows).
    cluster: str | None = None
    source: str | None = None
    role: str | None = None
    evidence: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        # ``as_dict`` IS the persist boundary (the ingest task writes its output
        # straight into the ``sbom_conformance.checks`` JSONB column), so every
        # SBOM-derived string — ``detail`` (timestamps, component names),
        # ``missing[]`` (component names) and ``evidence[]`` (PURLs, license
        # ids) — passes the NUL / control-char cleaner here. ``id`` / ``label``
        # are our own catalogue constants and need no cleaning.
        out: dict[str, Any] = {
            "id": self.id,
            "label": self.label,
            "required": self.required,
            "status": self.status,
            "detail": sanitize_jsonb_text(self.detail)[:_ITEM_CHARS_CAP],
            "missing": [
                sanitize_jsonb_text(m)[:_ITEM_CHARS_CAP] for m in self.missing
            ],
        }
        if self.cluster is not None:
            out["cluster"] = self.cluster
        if self.source is not None:
            out["source"] = self.source
        if self.role is not None:
            out["role"] = self.role
        if self.evidence is not None:
            out["evidence"] = [
                sanitize_jsonb_text(v)[:_ITEM_CHARS_CAP] for v in self.evidence
            ]
        return out


@dataclass
class ConformanceResult:
    source_format: str
    result: str  # "pass" | "warn" | "fail"
    checks: list[Check]
    n_fail: int
    n_warn: int
    component_count: int
    purl_coverage_pct: int | None
    license_coverage_pct: int | None
    hash_coverage_pct: int | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_format": self.source_format,
            "result": self.result,
            "n_fail": self.n_fail,
            "n_warn": self.n_warn,
            "component_count": self.component_count,
            "purl_coverage_pct": self.purl_coverage_pct,
            "license_coverage_pct": self.license_coverage_pct,
            "hash_coverage_pct": self.hash_coverage_pct,
            "checks": [c.as_dict() for c in self.checks],
        }


# ---------------------------------------------------------------------------
# Format detection — same rules as validate-sbom.sh / convert-to-cdx.sh.
# ---------------------------------------------------------------------------
def detect_format(raw: bytes) -> tuple[str, dict[str, Any] | None]:
    """Return ``(format, parsed_json_or_None)``.

    JSON is parsed once here and reused by the per-format scorers. Tag-Value is
    line-oriented text, so ``parsed`` is None for it.
    """
    text = raw.decode("utf-8", errors="replace")
    doc: dict[str, Any] | None = None
    try:
        loaded = json.loads(text)
        if isinstance(loaded, dict):
            doc = loaded
    except (ValueError, json.JSONDecodeError):
        doc = None

    if doc is not None:
        if doc.get("bomFormat") == "CycloneDX" and doc.get("specVersion") is not None:
            return FORMAT_CYCLONEDX, doc
        if doc.get("spdxVersion") is not None:
            return FORMAT_SPDX_JSON, doc

    # Tag-Value: a top-of-file ``SPDXVersion:`` line.
    if re.search(r"(?m)^SPDXVersion:", text):
        return FORMAT_SPDX_TV, None

    return FORMAT_UNKNOWN, None


# ---------------------------------------------------------------------------
# CycloneDX scorer.
# ---------------------------------------------------------------------------
def _cdx_checks(doc: dict[str, Any]) -> _ScoreResult:
    # Nested components are scored too: a document that identifies every
    # top-level entry while leaving what they contain unidentified is not a
    # document that answered the question (services/sbom_component_walk).
    components = sbom_component_walk.iter_components(doc.get("components"))
    tot = len(components)
    metadata = _as_dict(doc.get("metadata"))

    tools = metadata.get("tools")
    if isinstance(tools, list):
        n_tools = len(tools)
    elif isinstance(tools, dict):
        n_tools = len(_as_list(tools.get("components"))) + len(
            _as_list(tools.get("services"))
        )
    else:
        n_tools = 0

    def _name(c: dict[str, Any]) -> str:
        # str() rather than the raw value: a component may carry a non-string
        # name, and every string produced here reaches the JSONB persist
        # boundary, whose sanitiser iterates characters. A number there took
        # the whole ingest down rather than costing the row one bad name.
        return str(c.get("name") or c.get("purl") or "(unnamed)")

    # name+version, purl and the regulatory per-component fields are PACKAGE
    # questions, so they are measured over ``pkg`` rather than every component
    # (BomLens #456/#457/#636 parity). Two component types cannot answer them
    # and are excluded: a "data" component — a training dataset, say — has no
    # package version and no purl type, and neither has a "file" component,
    # because purl defines no type for a file on disk. Counting either fails a
    # document for fields it could not carry: upstream measured a firmware SBOM
    # whose packages were all identified at 10% PURL coverage because fourteen
    # file entries sat in the denominator, and 18% once they did not. License
    # and checksum coverage still count them, because those they can carry.
    pkg = [c for c in components if not _is_unmeasurable(c)]
    ptot = len(pkg)
    files = [c for c in components if _str_type(c) == "file"]
    # A file is still expected to be identified — by the identifier it CAN
    # carry. Reported as a recommendation rather than counted against the
    # package fields.
    files_hashed = sum(1 for c in files if _as_list(c.get("hashes")))
    miss_file_hash = [_name(c) for c in files if not _as_list(c.get("hashes"))]

    miss_nv = [_name(c) for c in pkg if not c.get("name") or not c.get("version")]
    miss_purl = [c.get("name") or "(unnamed)" for c in pkg if not c.get("purl")]
    generic = [
        c.get("name") or c.get("purl")
        for c in components
        if isinstance(c.get("purl"), str) and c["purl"].startswith("pkg:generic")
    ]
    lic_ok = sum(1 for c in components if (c.get("licenses") or []))
    hash_ok = sum(1 for c in components if (c.get("hashes") or []))
    dep_edges = sum(
        len(_as_list(d.get("dependsOn")))
        for d in _as_list(doc.get("dependencies"))
        if isinstance(d, dict)
    )
    ts = metadata.get("timestamp") or ""
    top = _as_dict(metadata.get("component"))
    purl_ok = ptot - len(miss_purl)

    # Regulatory field tallies (BSI TR-03183-2 / NTIA — see the crosswalk).
    # SHA-512 counts every component (a dataset can carry a checksum); the
    # rest are package-scoped like name+version above.
    def _props(c: dict[str, Any]) -> list[dict[str, Any]]:
        return [p for p in _as_list(c.get("properties")) if isinstance(p, dict)]

    creator_ok = sum(
        1
        for c in pkg
        if (c.get("authors") or [])
        or (c.get("publisher") or "")
        or (c.get("supplier") or {})
        or (c.get("manufacturer") or {})
    )
    fname_ok = sum(
        1
        for c in pkg
        if any(p.get("name") == "bsi:component:filename" for p in _props(c))
    )
    sha512_ok = sum(
        1
        for c in components
        if any(
            isinstance(h, dict) and h.get("alg") == "SHA-512"
            for h in _as_list(c.get("hashes"))
        )
    )
    uri_ok = sum(
        1
        for c in pkg
        if any(
            isinstance(r, dict) and r.get("type") in ("vcs", "distribution")
            for r in _as_list(c.get("externalReferences"))
        )
    )
    _FPROP_NAMES = (
        "bsi:component:executable",
        "bsi:component:archive",
        "bsi:component:structured",
    )
    fprops_ok = sum(
        1
        for c in pkg
        if all(
            any(p.get("name") == want for p in _props(c)) for want in _FPROP_NAMES
        )
    )

    purl_pct = _pct(purl_ok, ptot)
    lic_pct = _pct(lic_ok, tot)
    hash_pct = _pct(hash_ok, tot)
    purlmin, licmin, hashmin = _purl_min_pct(), _license_min_pct(), _hash_min_pct()
    fieldmin = _field_min_pct()

    def _cov(n: int, d: int) -> str:
        """Coverage detail with the empty-denominator guard (BomLens #457):
        zero subjects is "nothing to measure", NOT "0%, the worst score"."""
        return "no packages to measure" if d == 0 else f"{_pct(n, d)}% ({n}/{d})"

    # Anti-evasion (security review, low severity). Typing every component
    # "data" — or, since the exclusion widened, every component "file" — zeroes
    # the package denominator and would slide a shell SBOM past the mandatory
    # name-version / purl checks on the empty-denominator guard. Neither shape
    # is a plausible submission of the kind those checks exist to judge: an
    # all-dataset document is not an ML-BOM (the model itself is not type
    # "data"), and a document that recovered nothing but a file listing has
    # identified no package at all. Both downgrade the two checks to warn.
    #
    # Deliberate divergence from upstream, which passes both: a report-only CLI
    # can afford that, a governance badge cannot. Widening the exclusion
    # without widening this guard would have moved the evasion from one type to
    # another rather than closing it.
    no_packages = tot > 0 and ptot == 0
    # How many components sat outside the package denominator. A reviewer
    # cannot otherwise see that "100% PURL coverage" was measured over two of
    # fifty-two components — re-typing real packages as files is not something
    # this check can detect, so it at least shows the shape it measured.
    excluded_count = tot - ptot
    _MEASURED = (
        f" [{count_noun(ptot, 'package component')} measured,"
        f" {excluded_count} file/data excluded]"
        if excluded_count
        else ""
    )
    _DATA_ONLY_DETAIL = (
        "no package components to measure — every component is typed "
        '"data" or "file"'
    )

    checks = [
        Check("timestamp", "Timestamp (metadata.timestamp)", True,
              "pass" if ts else "fail", str(ts)),
        Check("tools", "Tool info (metadata.tools)", True,
              "pass" if n_tools > 0 else "fail", count_noun(n_tools, "tool")),
        Check("top-component", "Top-level component name+version", True,
              "pass" if top.get("name") and top.get("version") else "fail",
              f"{top.get('name') or '(none)'}@{top.get('version') or ''}"),
        Check("name-version", "Component name+version coverage (100%)", True,
              "warn" if no_packages else ("pass" if not miss_nv else "fail"),
              _DATA_ONLY_DETAIL if no_packages
              else f"{ptot - len(miss_nv)}/{ptot}{_MEASURED}", _cap(miss_nv)),
        Check("purl", f"PURL coverage (>= {purlmin}%)", True,
              "warn" if no_packages
              else ("pass" if ptot == 0 or purl_pct >= purlmin else "fail"),
              _DATA_ONLY_DETAIL if no_packages
              else _cov(purl_ok, ptot) + _MEASURED, _cap(miss_purl)),
        Check("no-generic", "No pkg:generic / custom PURL (0)", True,
              "pass" if not generic else "fail",
              f"{len(generic)} offending", _cap([str(g) for g in generic])),
        Check("transitive", "Transitive dependencies (graph edges)", True,
              "pass" if dep_edges > 0 else "fail", count_noun(dep_edges, "edge")),
        Check("license", f"License coverage (>= {licmin}%, recommended)", False,
              "pass" if lic_pct >= licmin else "warn", f"{lic_pct}% ({lic_ok}/{tot})"),
        Check("hash", f"Hash coverage (>= {hashmin}%, recommended)", False,
              "pass" if hash_pct >= hashmin else "warn", f"{hash_pct}% ({hash_ok}/{tot})"),
        # Regulatory field checks — advisory AND verdict-neutral (excluded
        # from n_warn in ``evaluate``; see REGULATORY_FIELD_CHECK_IDS).
        Check("hash-algorithm",
              f"SHA-512 checksum coverage (>= {fieldmin}%, recommended)", False,
              "pass" if tot == 0 or _pct(sha512_ok, tot) >= fieldmin else "warn",
              "nothing to measure" if tot == 0
              else f"{_pct(sha512_ok, tot)}% ({sha512_ok}/{tot})"),
        Check("component-creator",
              f"Component creator coverage (>= {fieldmin}%, recommended)", False,
              "pass" if ptot == 0 or _pct(creator_ok, ptot) >= fieldmin else "warn",
              _cov(creator_ok, ptot)),
        Check("component-filename",
              f"Component filename coverage (>= {fieldmin}%, recommended)", False,
              "pass" if ptot == 0 or _pct(fname_ok, ptot) >= fieldmin else "warn",
              _cov(fname_ok, ptot)),
        Check("artifact-uri",
              f"Source or distribution URI coverage (>= {fieldmin}%, recommended)",
              False,
              "pass" if ptot == 0 or _pct(uri_ok, ptot) >= fieldmin else "warn",
              _cov(uri_ok, ptot)),
        # ``source`` mirrors upstream: "auto" when the SBOM actually carries
        # the bsi:component:* trio somewhere, "na" (human review) when no
        # producer in this chain inspected the delivered files — the check
        # then reads as a review item, not a coverage failure.
        # Files are excluded from the package denominators, so they are asked
        # for what they CAN carry. Recommended, not mandatory: a document with
        # no file components answers it trivially, and one whose files are all
        # hashed has said everything a file entry can say about itself. Unlike
        # the regulatory field checks it DOES count toward n_warn, same as
        # license and hash coverage — a file entry with no hash carries no
        # identifier at all, which is worth a reader's attention.
        Check("file-hash",
              "File components carrying a hash (recommended)", False,
              "pass" if not files or not miss_file_hash else "warn",
              "no file components" if not files
              else _cov(files_hashed, len(files)), _cap(miss_file_hash)),
        Check("file-properties",
              "Delivered-file properties (executable/archive/structured)", False,
              "pass" if ptot == 0 or _pct(fprops_ok, ptot) >= fieldmin else "warn",
              "no packages to measure" if ptot == 0
              else ("requires inspecting the delivered files "
                    "(no automated source in this scan)" if fprops_ok == 0
                    else f"{_pct(fprops_ok, ptot)}% ({fprops_ok}/{ptot})"),
              source="auto" if (ptot == 0 or fprops_ok > 0) else "na"),
    ]

    # Declarative advisory baselines. Whether one applies to this document is
    # the baseline's own statement (``RegistrySpec.applies_when``), not a test
    # written here — G7 measures documents that carry a machine-learning-model
    # component, and a baseline that measures every SBOM says so by saying
    # nothing. Imported lazily: ``g7_conformance`` imports ``Check`` from THIS
    # module, so a top-level import here would be a cycle.
    from services import cisa_conformance, g7_conformance, registry_conformance

    for spec, evaluate_baseline in (
        (cisa_conformance.CISA_SPEC, cisa_conformance.evaluate_cisa),
        (g7_conformance.G7_SPEC, g7_conformance.evaluate_g7),
    ):
        if registry_conformance.applies(doc, spec):
            checks.extend(evaluate_baseline(doc))

    return checks, tot, purl_pct, lic_pct, hash_pct


# ---------------------------------------------------------------------------
# SPDX-JSON scorer.
# ---------------------------------------------------------------------------
def _spdx_json_checks(doc: dict[str, Any]) -> _ScoreResult:
    packages = [p for p in _as_list(doc.get("packages")) if isinstance(p, dict)]
    tot = len(packages)
    creation = _as_dict(doc.get("creationInfo"))
    creators = _as_list(creation.get("creators"))
    n_tools = sum(
        1 for c in creators if isinstance(c, str) and c.startswith("Tool:")
    )
    ts = creation.get("created") or ""

    def _ext_purls(p: dict[str, Any]) -> list[str]:
        return [
            ref.get("referenceLocator") or ""
            for ref in _as_list(p.get("externalRefs"))
            if isinstance(ref, dict) and ref.get("referenceType") == "purl"
        ]

    miss_nv = [
        p.get("name") or "(unnamed)"
        for p in packages
        if not p.get("name") or not p.get("versionInfo")
    ]
    miss_purl = [
        p.get("name") or "(unnamed)" for p in packages if not _ext_purls(p)
    ]
    generic = [
        loc
        for p in packages
        for loc in _ext_purls(p)
        if loc.startswith("pkg:generic")
    ]

    def _has_license(p: dict[str, Any]) -> bool:
        return (p.get("licenseConcluded") or "NOASSERTION") != "NOASSERTION" or (
            p.get("licenseDeclared") or "NOASSERTION"
        ) != "NOASSERTION"

    lic_ok = sum(1 for p in packages if _has_license(p))
    hash_ok = sum(1 for p in packages if (p.get("checksums") or []))
    dep_edges = sum(
        1
        for r in _as_list(doc.get("relationships"))
        if isinstance(r, dict) and r.get("relationshipType") == "DEPENDS_ON"
    )
    docname = doc.get("name") or ""
    describes = len(_as_list(doc.get("documentDescribes")))
    purl_ok = tot - len(miss_purl)

    purl_pct = _pct(purl_ok, tot)
    lic_pct = _pct(lic_ok, tot)
    hash_pct = _pct(hash_ok, tot)
    purlmin, licmin, hashmin = _purl_min_pct(), _license_min_pct(), _hash_min_pct()

    checks = [
        Check("timestamp", "Timestamp (creationInfo.created)", True,
              "pass" if ts else "fail", str(ts)),
        Check("tools", "Tool info (creationInfo.creators Tool:)", True,
              "pass" if n_tools > 0 else "fail", count_noun(n_tools, "tool")),
        Check("top-component", "Document name + described root", True,
              "pass" if docname and (describes > 0 or tot > 0) else "fail",
              str(docname)),
        Check("name-version", "Package name+version coverage (100%)", True,
              "pass" if not miss_nv else "fail",
              f"{tot - len(miss_nv)}/{tot}", _cap(miss_nv)),
        Check("purl", f"PURL coverage (>= {purlmin}%)", True,
              "pass" if tot == 0 or purl_pct >= purlmin else "fail",
              "no packages to measure" if tot == 0
              else f"{purl_pct}% ({purl_ok}/{tot})", _cap(miss_purl)),
        Check("no-generic", "No pkg:generic / custom PURL (0)", True,
              "pass" if not generic else "fail",
              f"{len(generic)} offending", _cap(generic)),
        Check("transitive", "Transitive dependencies (DEPENDS_ON)", True,
              "pass" if dep_edges > 0 else "fail", count_noun(dep_edges, "edge")),
        Check("license", f"License coverage (>= {licmin}%, recommended)", False,
              "pass" if lic_pct >= licmin else "warn", f"{lic_pct}% ({lic_ok}/{tot})"),
        Check("hash", f"Hash coverage (>= {hashmin}%, recommended)", False,
              "pass" if hash_pct >= hashmin else "warn", f"{hash_pct}% ({hash_ok}/{tot})"),
    ]
    return checks, tot, purl_pct, lic_pct, hash_pct


# ---------------------------------------------------------------------------
# SPDX Tag-Value scorer — coarse, presence-based (per-package coverage is not
# computed for Tag-Value; JSON formats above are exact). Matches BomLens.
# ---------------------------------------------------------------------------
def _spdx_tv_checks(text: str) -> _ScoreResult:
    def g(pattern: str) -> int:
        return len(re.findall(pattern, text, flags=re.MULTILINE))

    ts = g(r"^Created:")
    n_tools = g(r"^Creator: ?Tool:")
    names = g(r"^PackageName:")
    vers = g(r"^PackageVersion:")
    purls = g(r"^ExternalRef: ?PACKAGE-MANAGER purl")
    generic = g(r"purl +pkg:generic")
    deps = g(r"^Relationship:.*DEPENDS_ON")
    lics = g(r"^PackageLicenseConcluded:")
    hashes = g(r"^PackageChecksum:")

    checks = [
        Check("timestamp", "Timestamp (Created:)", True,
              "pass" if ts > 0 else "fail", f"{ts} found"),
        Check("tools", "Tool info (Creator: Tool:)", True,
              "pass" if n_tools > 0 else "fail", count_noun(n_tools, "tool")),
        Check("top-component", "Document/package present", True,
              "pass" if names > 0 else "fail", count_noun(names, "package")),
        Check("name-version", "PackageName + PackageVersion present", True,
              "pass" if names > 0 and vers >= names else "fail",
              f"names={names}, versions={vers}"),
        Check("purl", "PURL external refs present", True,
              "pass" if purls > 0 and purls >= names else "fail",
              f"{count_noun(purls, 'purl ref')} for {count_noun(names, 'package')}"),
        Check("no-generic", "No pkg:generic / custom PURL (0)", True,
              "pass" if generic == 0 else "fail", f"{generic} offending"),
        Check("transitive", "Transitive dependencies (DEPENDS_ON)", True,
              "pass" if deps > 0 else "fail", count_noun(deps, "relationship")),
        Check("license", "License present (recommended)", False,
              "pass" if lics > 0 else "warn", count_noun(lics, "license field")),
        Check("hash", "Checksums present (recommended)", False,
              "pass" if hashes > 0 else "warn", count_noun(hashes, "checksum")),
    ]
    return checks, names, None, None, None


def _cap(items: list[str]) -> list[str]:
    return list(items[:_MISSING_CAP])


# ---------------------------------------------------------------------------
# Public entrypoint.
# ---------------------------------------------------------------------------
def evaluate(raw: bytes) -> ConformanceResult:
    """Score ``raw`` SBOM bytes. Never raises on malformed input."""
    fmt, doc = detect_format(raw)

    purl_pct = lic_pct = hash_pct = None
    component_count = 0
    if fmt == FORMAT_CYCLONEDX and doc is not None:
        checks, component_count, purl_pct, lic_pct, hash_pct = _cdx_checks(doc)
    elif fmt == FORMAT_SPDX_JSON and doc is not None:
        checks, component_count, purl_pct, lic_pct, hash_pct = _spdx_json_checks(doc)
    elif fmt == FORMAT_SPDX_TV:
        text = raw.decode("utf-8", errors="replace")
        checks, component_count, purl_pct, lic_pct, hash_pct = _spdx_tv_checks(text)
    else:
        checks = [
            Check("format", "Recognized SBOM format", True, "fail",
                  "not CycloneDX or SPDX (JSON / Tag-Value)")
        ]

    # Aggregation contract: G7 advisory checks (the cluster-tagged ones from
    # ``g7_conformance``) surface per-element verdicts ONLY — they never move
    # the overall result or its counters (BomLens g7_ai_checks parity: the G7
    # text defines no required matrix, see the registry note). They are all
    # ``required=False`` so ``n_fail`` skips them structurally; ``n_warn``
    # skips them explicitly via the cluster tag. The regulatory field checks
    # (REGULATORY_FIELD_CHECK_IDS) are likewise verdict-neutral — upstream:
    # "they describe how well the SBOM would answer a regulator, and never
    # move the submission verdict". A unit test locks all three exclusions.
    n_fail = sum(1 for c in checks if c.required and c.status == "fail")
    n_warn = sum(
        1
        for c in checks
        if c.status == "warn"
        and c.cluster is None
        and c.id not in REGULATORY_FIELD_CHECK_IDS
    )
    if n_fail > 0:
        result = "fail"
    elif n_warn > 0:
        result = "warn"
    else:
        result = "pass"

    return ConformanceResult(
        source_format=fmt,
        result=result,
        checks=checks,
        n_fail=n_fail,
        n_warn=n_warn,
        component_count=component_count,
        purl_coverage_pct=purl_pct,
        license_coverage_pct=lic_pct,
        hash_coverage_pct=hash_pct,
    )
