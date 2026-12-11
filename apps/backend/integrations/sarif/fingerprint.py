# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Fingerprint rule version 1 (spec 6.1, 6.2, 6.4, 6.7).

Every function takes the values as they are stored in the database columns, so
a later rule change can recompute fingerprints from stored rows. Identity
values longer than their column must already have been through
:func:`integrations.sarif.text.bound_identity`.
"""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import unquote

from .text import MAX_IDENTITY_INPUT_CHARS, bound_identity, clean_identity, scrub_urls

FINGERPRINT_VERSION = 1

BASIS_RESOURCE = "resource"
BASIS_LINE = "line"
BASIS_PACKAGE = "package"

PACKAGE_KIND_PURL = "purl"
PACKAGE_KIND_REF = "ref"

PACKAGE_VALUE_MAX = 1024
VULNERABILITY_REF_MAX = 128

#: A snippet longer than this yields no resource value. Hashing a prefix could
#: merge two findings, and the contract prefers the line number when in doubt.
MAX_SNIPPET_CHARS = 65536
_MAX_HEADER_CHARS = 1024

_TERRAFORM_HEADERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"'), "{0}.{1}"),
    (re.compile(r'data\s+"([^"]+)"\s+"([^"]+)"'), "data.{0}.{1}"),
    (re.compile(r'module\s+"([^"]+)"'), "module.{0}"),
)
# A line that is nothing but a block opener. Only such lines are kept as the raw
# header input: a Dockerfile or YAML first line can be a secret assignment.
_BLOCK_OPENER = re.compile(r'[a-z_]+(?:\s+"[^"]*")*\s*\{?')


def _digest(parts: list[object]) -> str:
    encoded = json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def tool_fingerprint(
    check_type: str,
    tool_family: str,
    rule_id: str,
    location_uri: str | None,
    basis: str,
    value: str,
) -> str:
    """The formula for everything except non-secret package findings."""
    return _digest(
        [FINGERPRINT_VERSION, check_type, tool_family, rule_id, location_uri or "", basis, value]
    )


def package_fingerprint(
    check_type: str, package_kind: str, package_value: str, vulnerability_ref: str
) -> str:
    """The SCA and container formula: no tool, rule or location."""
    return _digest(
        [
            FINGERPRINT_VERSION,
            check_type,
            BASIS_PACKAGE,
            package_kind,
            package_value,
            vulnerability_ref,
        ]
    )


def line_value(start_line: int | None) -> str:
    return "" if start_line is None else str(start_line)


def secret_line_value(commit: str, start_line: int | None) -> str:
    """``commit:start_line``; the commit is empty for file scans."""
    return f"{commit}:{line_value(start_line)}"


def snippet_sha256(text: object) -> str | None:
    """Spec 6.4: hash of the snippet with whitespace normalized."""
    if not isinstance(text, str) or len(text) > MAX_SNIPPET_CHARS:
        return None
    lines = (" ".join(line.split()) for line in text.split("\n"))
    joined = "\n".join(line for line in lines if line)
    if not joined:
        return None
    return hashlib.sha256(joined.encode("utf-8", errors="surrogatepass")).hexdigest()


def snippet_first_line(text: object) -> str:
    if not isinstance(text, str):
        return ""
    head = text[: _MAX_HEADER_CHARS + 1].partition("\n")[0]
    return "" if len(head) > _MAX_HEADER_CHARS else head


def _header_body(first_line: str) -> str:
    return first_line.strip().removesuffix("{").strip()


def checkov_block_header(first_line: str) -> str | None:
    """Terraform resource address from a block header line, or ``None``."""
    body = _header_body(clean_identity(first_line))
    for pattern, template in _TERRAFORM_HEADERS:
        match = pattern.fullmatch(body)
        if match:
            return template.format(*match.groups())
    return None


def is_block_opener(first_line: str) -> bool:
    return _BLOCK_OPENER.fullmatch(first_line.strip()) is not None


def normalize_purl(purl: str) -> tuple[str, str, str, str] | None:
    """Spec 6.7: ``(canonical, namespace, name, version)`` or ``None``.

    Each component is percent-decoded, qualifiers and the subpath are dropped,
    the type is lower-cased and the result is written back unencoded. This is
    the same function BomLens Portal's own matching (stage 2b) applies to
    ``component_versions.purl_with_version``.
    """
    # An over-long purl cannot be parsed safely: the digest that keeps it
    # distinct would land in a part that normalization drops.
    if len(purl) > MAX_IDENTITY_INPUT_CHARS:
        return None
    value = clean_identity(purl).strip()
    if value[:4].lower() != "pkg:":
        return None
    path = value[4:].partition("#")[0].partition("?")[0].strip("/")
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) < 2:
        return None
    package_type = unquote(segments[0]).lower()
    # In an encoded purl the only literal "@" in the last segment separates the
    # version. A name may start with "@" when the producer did not encode it.
    last = segments[-1]
    at = last.rfind("@")
    name_part, version_part = (last[:at], last[at + 1 :]) if at > 0 else (last, "")
    namespace = "/".join(unquote(segment) for segment in segments[1:-1])
    name = unquote(name_part)
    version = unquote(version_part)
    prefix = f"pkg:{package_type}/{namespace}/" if namespace else f"pkg:{package_type}/"
    canonical = prefix + name + (f"@{version}" if version else "")
    canonical = scrub_urls(clean_identity(canonical))
    return canonical, clean_identity(namespace), clean_identity(name), clean_identity(version)


def scrub_purl_input(purl: str) -> str:
    """A raw purl without URL userinfo, including in encoded qualifiers."""
    head, separator, query = purl.partition("?")
    decoded_head = unquote(head)
    scrubbed_head = scrub_urls(decoded_head)
    if scrubbed_head != decoded_head:
        head = clean_identity(scrubbed_head)
    if not separator:
        return head
    qualifiers = []
    for qualifier in query.split("&"):
        decoded = unquote(qualifier)
        scrubbed = scrub_urls(decoded)
        # Left exactly as received unless a credential had to be removed.
        qualifiers.append(qualifier if scrubbed == decoded else clean_identity(scrubbed))
    return f"{head}?{'&'.join(qualifiers)}"


def trivy_package_ref(location_message: str) -> str | None:
    """``name@version`` from ``<target>: <name>@<version>``."""
    _, separator, package = location_message.partition(": ")
    package = package.strip()
    if not separator or package.rfind("@") <= 0:
        return None
    return package


def normalize_vulnerability_ref(vulnerability_id: str) -> str:
    return clean_identity(vulnerability_id).strip().upper()


def grype_vulnerability_id(rule_id: str, namespace: str, name: str) -> str:
    """``ruleId`` minus ``-<package name>``; the whole id when it does not end so.

    grype writes the full package name into ``ruleId``, which for scoped npm and
    Go modules includes what a purl calls the namespace, so those longer forms
    are tried first.
    """
    candidates = [name]
    if namespace:
        candidates = [f"{namespace}/{name}", f"{namespace}:{name}", name]
    lowered = rule_id.lower()
    for candidate in candidates:
        suffix = f"-{candidate}".lower()
        if candidate and len(lowered) > len(suffix) and lowered.endswith(suffix):
            return rule_id[: -len(suffix)]
    return rule_id


def portal_package_fingerprint(
    check_type: str, purl_with_version: str, vulnerability_id: str
) -> str | None:
    """Fingerprint of a BomLens Portal matching result, comparable with a grype upload."""
    parsed = normalize_purl(purl_with_version)
    if parsed is None:
        return None
    return package_fingerprint(
        check_type,
        PACKAGE_KIND_PURL,
        bound_identity(parsed[0], PACKAGE_VALUE_MAX),
        bound_identity(normalize_vulnerability_ref(vulnerability_id), VULNERABILITY_REF_MAX),
    )


__all__ = [
    "BASIS_LINE",
    "BASIS_PACKAGE",
    "BASIS_RESOURCE",
    "FINGERPRINT_VERSION",
    "MAX_SNIPPET_CHARS",
    "PACKAGE_KIND_PURL",
    "PACKAGE_KIND_REF",
    "PACKAGE_VALUE_MAX",
    "VULNERABILITY_REF_MAX",
    "checkov_block_header",
    "grype_vulnerability_id",
    "is_block_opener",
    "line_value",
    "normalize_purl",
    "normalize_vulnerability_ref",
    "package_fingerprint",
    "scrub_purl_input",
    "secret_line_value",
    "snippet_first_line",
    "snippet_sha256",
    "tool_fingerprint",
    "trivy_package_ref",
    "portal_package_fingerprint",
]
