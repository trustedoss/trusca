# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Rule descriptors of one SARIF run, with per-rule values computed once.

A document chooses how large a rule is and how many results point at it.
Anything derived from a rule is therefore cached on :class:`RuleInfo`: scanning
a huge tag or purl list once per result would be quadratic.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cached_property
from typing import NamedTuple

from models.security_check import RAW_INPUTS_MAX_BYTES

from .fingerprint import (
    PACKAGE_VALUE_MAX,
    VULNERABILITY_REF_MAX,
    grype_vulnerability_id,
    normalize_purl,
    normalize_vulnerability_ref,
    scrub_purl_input,
)
from .text import (
    MAX_IDENTITY_INPUT_CHARS,
    as_dict,
    as_list,
    bound_identity,
    clean_display,
    clean_identity,
    strip_unsafe,
)

RULE_ID_MAX = 255
TAG_MAX_CHARS = 255
SHORT_DESCRIPTION_MAX = 2000
HELP_URI_MAX = 2048
#: A grype rule lists one purl per matched package version.
MAX_PURLS_PER_RULE = 100
#: Distinct tags kept per list for display; classification scans all of them.
MAX_TAGS_KEPT = 20
#: Deepest hierarchical rule id (``a/b/c``) whose parents are looked up. A
#: deeper one is treated as secret rather than left unchecked.
MAX_RULE_ID_PARENTS = 32

# A ``secrets`` segment of a dot or slash separated rule id. Searched in place:
# splitting a long id builds thousands of strings.
_SECRETS_SEGMENT = re.compile(r"(?:\A|[./])secrets(?:[./]|\Z)", re.IGNORECASE | re.ASCII)
_CHECKOV_SECRET_PREFIX = "CKV_SECRET_"  # noqa: S105 - a rule id prefix


class RuleTraits(NamedTuple):
    """What the descriptors behind a rule id say about secrets."""

    secret_tag: bool = False
    cwe_798: bool = False
    #: A descriptor is named ``Secret`` (Trivy).
    named_secret: bool = False

    def merged(self, other: RuleTraits) -> RuleTraits:
        return RuleTraits(
            self.secret_tag or other.secret_tag,
            self.cwe_798 or other.cwe_798,
            self.named_secret or other.named_secret,
        )


_NO_TRAITS = RuleTraits()


class RuleIdentity:
    """Everything derived from one rule id string, computed once per id.

    Many results can share one id (through ``ruleIndex``), and a document
    chooses how long it is.
    """

    def __init__(self, raw: str) -> None:
        self.raw = raw
        self._grype_refs: dict[tuple[str, str], str] = {}

    @cached_property
    def cleaned(self) -> str:
        return clean_identity(self.raw)

    @cached_property
    def bounded(self) -> str:
        """The ``rule_id`` column value."""
        return bound_identity(self.cleaned, RULE_ID_MAX)

    @cached_property
    def has_secrets_segment(self) -> bool:
        # Past the cap ``cleaned`` no longer holds the whole id.
        text = self.cleaned if len(self.raw) <= MAX_IDENTITY_INPUT_CHARS else strip_unsafe(self.raw)
        return _SECRETS_SEGMENT.search(text) is not None

    @cached_property
    def has_checkov_secret_prefix(self) -> bool:
        head = self.cleaned[: len(_CHECKOV_SECRET_PREFIX)]
        return head.upper() == _CHECKOV_SECRET_PREFIX

    @cached_property
    def vulnerability_ref(self) -> str:
        """The id itself as a vulnerability reference (Trivy)."""
        return bound_identity(normalize_vulnerability_ref(self.cleaned), VULNERABILITY_REF_MAX)

    def grype_vulnerability_ref(self, namespace: str, name: str) -> str:
        key = (namespace, name)
        reference = self._grype_refs.get(key)
        if reference is None:
            vulnerability_id = grype_vulnerability_id(self.cleaned, namespace, name)
            reference = bound_identity(
                normalize_vulnerability_ref(vulnerability_id), VULNERABILITY_REF_MAX
            )
            self._grype_refs[key] = reference
        return reference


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


@dataclass(frozen=True)
class RuleText:
    """One ``security_check_rules`` row. Shared by every result of a rule."""

    description: str | None
    help_uri: str | None
    tags: tuple[str, ...] = ()

    @cached_property
    def content_sha256(self) -> str:
        content = json.dumps([self.description, self.help_uri, self.tags], ensure_ascii=False)
        return hashlib.sha256(content.encode("utf-8")).hexdigest()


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

    @cached_property
    def traits(self) -> RuleTraits:
        secret_tag, cwe_798 = self.secret_markers
        return RuleTraits(secret_tag, cwe_798, self._descriptor.get("name") == "Secret")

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

    @cached_property
    def _message_cache(self) -> dict[str, str]:
        return {}

    def message_string(self, message_id: object) -> str:
        """``messageStrings[id].text``; one string object shared by every row."""
        if not isinstance(message_id, str):
            return ""
        cached = self._message_cache.get(message_id)
        if cached is None:
            table = as_dict(self._descriptor.get("messageStrings"))
            if message_id not in table:
                # Not cached: the cache stays no larger than the rule's table.
                return ""
            entry = as_dict(table[message_id])
            cached = clean_display(entry.get("text"), SHORT_DESCRIPTION_MAX, keep_newlines=True)
            self._message_cache[message_id] = cached
        return cached

    @cached_property
    def help_uri(self) -> str | None:
        return clean_help_uri(self._descriptor.get("helpUri"))

    @cached_property
    def secret_help_uri(self) -> str | None:
        """For secret results: without query or fragment, which could echo a value."""
        if self.help_uri is None:
            return None
        return self.help_uri.partition("#")[0].partition("?")[0]

    def _stored(self, help_uri: str | None) -> RuleText | None:
        description = self.short_description or None
        if description is None and help_uri is None and not self.tags:
            return None
        return RuleText(description, help_uri, tuple(self.tags))

    @cached_property
    def stored(self) -> RuleText | None:
        return self._stored(self.help_uri)

    @cached_property
    def secret_stored(self) -> RuleText | None:
        return self._stored(self.secret_help_uri)

    @cached_property
    def _message_texts(self) -> dict[str, RuleText]:
        return {}

    def message_text(self, text: str) -> RuleText:
        """A ``messageStrings`` entry as a row of its own: description only."""
        row = self._message_texts.get(text)
        if row is None:
            row = self._message_texts[text] = RuleText(text, None)
        return row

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
        purls = [scrub_purl_input(purl) for purl in self.raw_purls]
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
        #: Every descriptor of an id: classification reads all of them.
        self._all_by_id: dict[str, list[tuple[int, int]]] = {}
        self._longest_id = 0
        shared: dict[str, str] = {}
        for component, rules in enumerate(self._components):
            for position, descriptor in enumerate(rules):
                rule_id = as_dict(descriptor).get("id")
                if isinstance(rule_id, str):
                    # One object per distinct id. A result reaches its id
                    # through ``ruleIndex``, and looking up an equal copy of
                    # the dictionary key compares the two character by
                    # character, once per result, however long the id is.
                    first = shared.setdefault(rule_id, rule_id)
                    if first is not rule_id:
                        rule_id = as_dict(descriptor)["id"] = first
                    self._by_id.setdefault(rule_id, (component, position))
                    self._all_by_id.setdefault(rule_id, []).append((component, position))
                    self._longest_id = max(self._longest_id, len(rule_id))
        self._identities: dict[str, RuleIdentity] = {}
        self._traits_by_descriptor_id: dict[str, RuleTraits] = {}
        self._traits_by_rule_id: dict[str, RuleTraits] = {}

    def identity(self, rule_id: str) -> RuleIdentity:
        """Cached for listed ids only.

        A listed id is the one many results can share through ``ruleIndex``. An
        id a result spells out itself costs no more than its own size, and
        caching those would grow with the number of results.
        """
        identity = self._identities.get(rule_id)
        if identity is None:
            identity = RuleIdentity(rule_id)
            if rule_id in self._by_id:
                self._identities[rule_id] = identity
        return identity

    def iter_rule_ids(self) -> Iterator[str]:
        """Stored form of every listed rule id (same bounding as results)."""
        for rule_id in self._by_id:
            identity = self.identity(rule_id)
            if identity.cleaned:
                yield identity.bounded

    def _descriptor_id_traits(self, descriptor_id: str) -> RuleTraits:
        """All descriptors sharing one id, OR-ed together once."""
        keys = self._all_by_id.get(descriptor_id)
        if keys is None:
            return _NO_TRAITS
        traits = self._traits_by_descriptor_id.get(descriptor_id)
        if traits is None:
            traits = _NO_TRAITS
            for key in keys:
                traits = traits.merged(self._info(key).traits)
            self._traits_by_descriptor_id[descriptor_id] = traits
        return traits

    def _rule_id_traits(self, rule_id: str) -> RuleTraits:
        """The id itself and, for ``parent/variant`` ids, each parent."""
        traits = self._traits_by_rule_id.get(rule_id)
        if traits is None:
            traits = self._descriptor_id_traits(rule_id)
            if rule_id.count("/") > MAX_RULE_ID_PARENTS:
                traits = traits.merged(RuleTraits(secret_tag=True))
            else:
                end = rule_id.find("/")
                # A prefix longer than every listed id cannot match one.
                while 0 <= end <= self._longest_id:
                    traits = traits.merged(self._descriptor_id_traits(rule_id[:end]))
                    end = rule_id.find("/", end + 1)
            if rule_id in self._by_id:
                self._traits_by_rule_id[rule_id] = traits
        return traits

    def descriptor_classifier(
        self,
    ) -> Callable[[int, int], tuple[RuleIdentity, RuleInfo, RuleTraits]]:
        """:meth:`lookup` for a result that names one descriptor and nothing
        else, for asking about **every** descriptor.

        ``lookup`` caches what it reads, which suits the rules results refer to.
        Asked about each of millions of descriptors it would keep several
        objects for every one. Here only the ids that carry a trait are kept.
        """
        flagged: dict[str, RuleTraits] = {}
        for rule_id, keys in self._all_by_id.items():
            traits = _NO_TRAITS
            for component, position in keys:
                traits = traits.merged(
                    RuleInfo(as_dict(self._components[component][position])).traits
                )
            if traits != _NO_TRAITS:
                flagged[rule_id] = traits
        lengths = {len(rule_id) for rule_id in flagged}

        def classify(component: int, position: int) -> tuple[RuleIdentity, RuleInfo, RuleTraits]:
            descriptor = as_dict(self._components[component][position])
            info = RuleInfo(descriptor)
            listed = descriptor.get("id")
            rule_id = listed if isinstance(listed, str) else ""
            traits = info.traits.merged(flagged.get(rule_id, _NO_TRAITS))
            if rule_id.count("/") > MAX_RULE_ID_PARENTS:
                traits = traits.merged(RuleTraits(secret_tag=True))
            elif flagged:
                end = rule_id.find("/")
                while end >= 0:
                    if end in lengths:
                        traits = traits.merged(flagged.get(rule_id[:end], _NO_TRAITS))
                    end = rule_id.find("/", end + 1)
            return RuleIdentity(rule_id), info, traits

        return classify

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

    def lookup(self, result: dict[str, object]) -> tuple[RuleIdentity, RuleInfo, RuleTraits]:
        """``(rule id, rule, secret traits)`` for a result.

        The id comes from ``ruleId``, then ``rule.id``, then the descriptor the
        index points at. A result with none of these keeps an empty id. The
        rule is one descriptor; the traits fail closed and take in every
        descriptor that could be meant: all with this id or a parent of it, and
        the indexed one even when its id differs.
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
        indexed_traits = _NO_TRAITS
        if key is not None:
            indexed_traits = self._info(key).traits
            indexed_id = as_dict(self._components[key[0]][key[1]]).get("id")
            if not isinstance(rule_id, str):
                rule_id = indexed_id
            elif indexed_id != rule_id:
                key = None
        if key is None and isinstance(rule_id, str):
            key = self._by_id.get(rule_id)
        info = self._info(key) if key is not None else _EMPTY_RULE
        identity = self.identity(rule_id if isinstance(rule_id, str) else "")
        return identity, info, indexed_traits.merged(self._rule_id_traits(identity.raw))


__all__ = [
    "HELP_URI_MAX",
    "MAX_PURLS_PER_RULE",
    "RULE_ID_MAX",
    "TAG_MAX_CHARS",
    "RuleIdentity",
    "RuleIndex",
    "RuleInfo",
    "RuleText",
    "RuleTraits",
    "clean_help_uri",
    "clean_tags",
    "secret_markers",
]
