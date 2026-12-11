# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Rule-list kinds and tool-version trust (spec 6.9)."""

from __future__ import annotations

from .text import clean_identity

RULES_FULL = "full"
RULES_FIRED_ONLY = "fired_only"
RULES_ABSENT = "absent"
RULES_NOT_APPLICABLE = "not_applicable"

#: Gates whose rule set is a vulnerability database. Their rule ids are neither
#: checked nor stored.
PACKAGE_CHECK_TYPES: tuple[str, ...] = ("sca", "container")

#: ``(tool_family, check_type)`` to rule-list kind. A combination that is not
#: listed is ``fired_only``, or ``absent`` when the document has no rule list.
RULES_LISTING_CATALOG: dict[tuple[str, str], str] = {
    ("gitleaks", "secret_detection"): RULES_FULL,
    ("semgrep", "sast"): RULES_FULL,
    ("semgrep", "secret_detection"): RULES_FULL,
    ("semgrep", "iac"): RULES_FULL,
    ("checkov", "iac"): RULES_FIRED_ONLY,
    ("checkov", "secret_detection"): RULES_FIRED_ONLY,
    ("zap", "dast"): RULES_FIRED_ONLY,
    ("trivy", "sca"): RULES_NOT_APPLICABLE,
    ("trivy", "container"): RULES_NOT_APPLICABLE,
    ("grype", "sca"): RULES_NOT_APPLICABLE,
    ("grype", "container"): RULES_NOT_APPLICABLE,
}

#: ``(tool_family, version)`` pairs whose version says nothing about the tool.
UNTRUSTED_TOOL_VERSIONS: frozenset[tuple[str, str]] = frozenset({("gitleaks", "v8.0.0")})

TOOL_VERSION_MAX = 64


def rules_listing_for(tool_family: str, check_type: str, *, has_rule_list: bool) -> str:
    listing = RULES_LISTING_CATALOG.get((tool_family, check_type))
    if listing is not None:
        return listing
    return RULES_FIRED_ONLY if has_rule_list else RULES_ABSENT


def effective_tool_version(
    tool_family: str, version: object, semantic_version: object
) -> str | None:
    """``version``, else ``semanticVersion``; ``None`` means unknown.

    A value longer than the column is unknown rather than truncated: two
    versions sharing a prefix must not compare equal.
    """
    for candidate in (version, semantic_version):
        value = clean_identity(candidate).strip()
        if not value:
            continue
        if len(value) > TOOL_VERSION_MAX or (tool_family, value) in UNTRUSTED_TOOL_VERSIONS:
            return None
        return value
    return None


def tool_versions_match(left: str | None, right: str | None) -> bool:
    """Unknown equals nothing, not even another unknown."""
    return left is not None and left == right


__all__ = [
    "PACKAGE_CHECK_TYPES",
    "RULES_ABSENT",
    "RULES_FIRED_ONLY",
    "RULES_FULL",
    "RULES_LISTING_CATALOG",
    "RULES_NOT_APPLICABLE",
    "TOOL_VERSION_MAX",
    "UNTRUSTED_TOOL_VERSIONS",
    "effective_tool_version",
    "rules_listing_for",
    "tool_versions_match",
]
