# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Rule descriptors of one SARIF run, with per-rule values computed once.

A document chooses how large a rule is and how many results point at it.
Anything derived from a rule is therefore cached on :class:`RuleInfo`: scanning
a huge tag or purl list once per result would be quadratic.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import cached_property

from models.security_check import RAW_INPUTS_MAX_BYTES

from .fingerprint import PACKAGE_VALUE_MAX, normalize_purl
from .text import as_dict, as_list, bound_identity, clean_display, clean_identity

RULE_ID_MAX = 255
TAG_MAX_CHARS = 255
SHORT_DESCRIPTION_MAX = 2000
HELP_URI_MAX = 2048
#: A grype rule lists one purl per matched package version.
MAX_PURLS_PER_RULE = 100
#: Distinct tags kept per list for display; classification scans all of them.
MAX_TAGS_KEPT = 20


def secret_markers(tags: list[object]) -> tuple[bool, bool]:
    """``(has a "secret" tag, has a CWE-798 tag)`` over every tag."""
    has_secret = False
    has_cwe_798 = False
    for tag in tags:
        if not isinstance(tag, str):
            continue
        lowered = tag[:TAG_MAX_CHARS].lower()
        if "secret" in lowered:
            has_secret = True
        if lowered.startswith("cwe-798") and not lowered[7:8].isdigit():
            has_cwe_798 = True
    return has_secret, has_cwe_798


def clean_tags(tags: list[object]) -> list[str]:
    kept: dict[str, None] = {}
    for tag in tags:
        value = clean_display(tag, TAG_MAX_CHARS).strip()
        if value:
            kept[value] = None
            if len(kept) >= MAX_TAGS_KEPT:
                break
    return list(kept)


def clean_help_uri(value: object) -> str | None:
    """http and https only; anything else (``javascript:``, ``file:``) is dropped.

    A URL carrying credentials is dropped too, and so is one longer than the
    column, which would not work once cut.
    """
    uri = clean_identity(value).strip()
    scheme, separator, rest = uri.partition("://")
    if not separator or scheme.lower() not in ("http", "https") or len(uri) > HELP_URI_MAX:
        return None
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority or "@" in authority or "\\" in authority or " " in uri:
        return None
    return uri


class RuleInfo:
    """One ``reportingDescriptor``. Every accessor is computed at most once."""

    def __init__(self, descriptor: dict[str, object]) -> None:
        self._descriptor = descriptor
        self._properties = as_dict(descriptor.get("properties"))

    @cached_property
    def _raw_tags(self) -> list[object]:
        return as_list(self._properties.get("tags"))

    @cached_property
    def secret_markers(self) -> tuple[bool, bool]:
        return secret_markers(self._raw_tags)

    @cached_property
    def tags(self) -> list[str]:
        return clean_tags(self._raw_tags)

    @cached_property
    def tag_words(self) -> frozenset[str]:
        return frozenset(tag for tag in self._raw_tags if isinstance(tag, str) and len(tag) < 16)

    @property
    def name(self) -> object:
        return self._descriptor.get("name")

    @property
    def security_severity(self) -> object:
        return self._properties.get("security-severity")

    @property
    def default_level(self) -> object:
        return as_dict(self._descriptor.get("defaultConfiguration")).get("level")

    @cached_property
    def short_description(self) -> str:
        text = as_dict(self._descriptor.get("shortDescription")).get("text")
        return clean_display(text, SHORT_DESCRIPTION_MAX, keep_newlines=True)

    def message_string(self, message_id: object) -> str:
        if not isinstance(message_id, str):
            return ""
        entry = as_dict(as_dict(self._descriptor.get("messageStrings")).get(message_id))
        return clean_display(entry.get("text"), SHORT_DESCRIPTION_MAX, keep_newlines=True)

    @cached_property
    def help_uri(self) -> str | None:
        return clean_help_uri(self._descriptor.get("helpUri"))

    @cached_property
    def raw_purls(self) -> list[str]:
        """``properties.purls`` before normalization."""
        purls: list[str] = []
        for purl in as_list(self._properties.get("purls"))[:MAX_PURLS_PER_RULE]:
            value = clean_identity(purl)
            if value:
                purls.append(value)
        return purls

    @cached_property
    def purls(self) -> list[tuple[str, str, str, str]]:
        """Normalized purls, one per distinct canonical form."""
        parsed: dict[str, tuple[str, str, str, str]] = {}
        for purl in self.raw_purls:
            item = normalize_purl(purl)
            if item is not None:
                parsed.setdefault(item[0], item)
        return list(parsed.values())

    @cached_property
    def purls_by_version(self) -> dict[str, list[tuple[str, str, str, str]]]:
        grouped: dict[str, list[tuple[str, str, str, str]]] = {}
        for item in self.purls:
            grouped.setdefault(item[3], []).append(item)
        return grouped

    @cached_property
    def joined_purls(self) -> str:
        joined = ",".join(sorted(item[0] for item in self.purls))
        return bound_identity(joined, PACKAGE_VALUE_MAX)

    @cached_property
    def raw_purl_input(self) -> str | list[str] | None:
        """``raw_inputs.purl``: a string, or the array when there are several.

        ``None`` when it would not fit the column, decided once per rule.
        """
        purls = self.raw_purls
        if not purls:
            return None
        value: str | list[str] = purls[0] if len(purls) == 1 else purls
        size = len(json.dumps({"purl": value}, ensure_ascii=False).encode("utf-8"))
        return value if size <= RAW_INPUTS_MAX_BYTES else None


_EMPTY_RULE = RuleInfo({})


class RuleIndex:
    """Rules of ``tool.driver`` and ``tool.extensions[]`` for one run."""

    def __init__(self, tool: dict[str, object]) -> None:
        driver = as_dict(tool.get("driver"))
        self._components: list[list[object]] = [as_list(driver.get("rules"))]
        self.has_rule_list = isinstance(driver.get("rules"), list)
        for extension in as_list(tool.get("extensions")):
            rules = as_dict(extension).get("rules")
            self.has_rule_list = self.has_rule_list or isinstance(rules, list)
            self._components.append(as_list(rules))
        self._infos: dict[tuple[int, int], RuleInfo] = {}
        self._by_id: dict[str, tuple[int, int]] = {}
        for component, rules in enumerate(self._components):
            for position, descriptor in enumerate(rules):
                rule_id = as_dict(descriptor).get("id")
                if isinstance(rule_id, str):
                    self._by_id.setdefault(rule_id, (component, position))

    def iter_rule_ids(self) -> Iterator[str]:
        """Stored form of every listed rule id (same bounding as results)."""
        for rule_id in self._by_id:
            cleaned = clean_identity(rule_id)
            if cleaned:
                yield bound_identity(cleaned, RULE_ID_MAX)

    def _info(self, key: tuple[int, int]) -> RuleInfo:
        info = self._infos.get(key)
        if info is None:
            info = RuleInfo(as_dict(self._components[key[0]][key[1]]))
            self._infos[key] = info
        return info

    def _by_position(self, component: int, position: object) -> tuple[int, int] | None:
        if type(position) is not int or not 0 <= component < len(self._components):
            return None
        if not 0 <= position < len(self._components[component]):
            return None
        return component, position

    def lookup(self, result: dict[str, object]) -> tuple[str, RuleInfo]:
        """``(rule id, rule)`` for a result.

        The id comes from ``ruleId``, then ``rule.id``, then the descriptor the
        index points at. A result with none of these keeps an empty id.
        """
        reference = as_dict(result.get("rule"))
        rule_id = result.get("ruleId")
        if not isinstance(rule_id, str):
            rule_id = reference.get("id")
        component_index = as_dict(reference.get("toolComponent")).get("index")
        # SARIF component indexes address ``extensions``; the driver has none.
        component = component_index + 1 if type(component_index) is int else 0
        position = result.get("ruleIndex")
        if position is None:
            position = reference.get("index")
        key = self._by_position(component, position)
        if key is not None:
            indexed_id = as_dict(self._components[key[0]][key[1]]).get("id")
            if not isinstance(rule_id, str):
                rule_id = indexed_id
            elif indexed_id != rule_id:
                key = None
        if key is None and isinstance(rule_id, str):
            key = self._by_id.get(rule_id)
        info = self._info(key) if key is not None else _EMPTY_RULE
        return (rule_id if isinstance(rule_id, str) else ""), info


__all__ = [
    "HELP_URI_MAX",
    "MAX_PURLS_PER_RULE",
    "RULE_ID_MAX",
    "TAG_MAX_CHARS",
    "RuleIndex",
    "RuleInfo",
    "clean_help_uri",
    "clean_tags",
    "secret_markers",
]
