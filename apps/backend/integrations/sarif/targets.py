# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""``tool_family`` and ``scan_target`` normalization (spec 6.3).

Both feed the verdict unit, so changing what an existing input maps to splits
(or merges) verdict units and, for ``tool_family``, changes fingerprints.
"""

from __future__ import annotations

import re

from .errors import SarifError
from .text import clean_identity

TOOL_NAME_MAX = 128
TOOL_FAMILY_MAX = 128
SCAN_TARGET_MAX = 255
SCAN_TARGET_RAW_MAX = 4096

#: Spec 6.3 table: lower-cased ``tool.driver.name`` to ``tool_family``. Adding
#: an alias is backward compatible; changing an existing mapping is not.
TOOL_FAMILY_ALIASES: dict[str, str] = {
    "gitleaks": "gitleaks",
    "semgrep": "semgrep",
    "semgrep oss": "semgrep",
    "checkov": "checkov",
    "trivy": "trivy",
    "grype": "grype",
    "zap": "zap",
    "owasp zap": "zap",
}

# The lookbehind lets the whitespace run match from its first character only, so
# a name made of spaces cannot cause quadratic backtracking.
_VERSION_TAIL = re.compile(r"(?<!\s)\s+[0-9][0-9.]*$")
_MULTI_SLASH = re.compile(r"/{2,}")


def clean_tool_name(name: object) -> str:
    """``tool.driver.name`` as stored: control characters removed, 128 chars."""
    return clean_identity(name)[:TOOL_NAME_MAX]


def normalize_tool_family(name: object) -> str:
    """Spec 6.3. Returns ``""`` when there is no usable name."""
    lowered = clean_tool_name(name).strip().lower()
    mapped = TOOL_FAMILY_ALIASES.get(lowered)
    if mapped is not None:
        return mapped
    return _VERSION_TAIL.sub("", lowered)[:TOOL_FAMILY_MAX]


def bound_scan_target_raw(raw: str) -> str:
    """The received value as kept in ``scan_target_raw`` (4096 characters)."""
    return clean_identity(raw)[:SCAN_TARGET_RAW_MAX]


def _image_repository(value: str) -> str:
    """Repository part of an image reference, with Docker's implicit defaults."""
    value = value.partition("@")[0]
    head, slash, last = value.rpartition("/")
    value = head + slash + last.partition(":")[0]
    value = value.rstrip("/")
    if not value:
        return ""
    first, slash, rest = value.partition("/")
    if slash and ("." in first or ":" in first or first.lower() == "localhost"):
        registry, path = first.lower(), rest
    else:
        registry, path = "docker.io", value
    # ``library/`` is Docker Hub's namespace for single-level names. Applying
    # it to another registry would invent a repository that does not exist.
    if registry == "docker.io" and "/" not in path:
        path = f"library/{path}"
    return f"{registry}/{path}"


def normalize_scan_target(raw: str, *, check_type: str) -> str:
    """Spec 6.3 ``scan_target`` key.

    Raises :class:`SarifError` (``scan_target_too_long``) when the normalized
    value exceeds 255 characters; the upload API turns that into a 422.
    """
    if len(raw) > SCAN_TARGET_RAW_MAX:
        raise SarifError("scan_target_too_long", "scan_target is too long.")
    value = clean_identity(raw).strip().replace("\\", "/")
    value = _MULTI_SLASH.sub("/", value)
    start = 0
    while value.startswith("./", start):
        start += 2
    value = value[start:].rstrip("/")
    if check_type == "container" and value:
        value = _image_repository(value)
    # Removing a prefix or suffix can expose whitespace again; stripping it
    # keeps the function idempotent, which re-application relies on.
    stripped = value.strip()
    if stripped != value:
        return normalize_scan_target(stripped, check_type=check_type)
    if len(value) > SCAN_TARGET_MAX:
        raise SarifError(
            "scan_target_too_long",
            f"scan_target is longer than {SCAN_TARGET_MAX} characters after normalization.",
        )
    return value


__all__ = [
    "SCAN_TARGET_MAX",
    "SCAN_TARGET_RAW_MAX",
    "TOOL_FAMILY_ALIASES",
    "TOOL_FAMILY_MAX",
    "TOOL_NAME_MAX",
    "bound_scan_target_raw",
    "clean_tool_name",
    "normalize_scan_target",
    "normalize_tool_family",
]
