# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``location_uri`` normalization (spec 6.1 and 6.6)."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from .text import (
    MAX_IDENTITY_INPUT_CHARS,
    as_dict,
    as_str,
    bound_identity,
    clean_identity,
    remove_invisible,
    scrub_urls,
    strip_leading_userinfo,
    strip_unsafe,
)

#: Column length of ``location_uri``.
LOCATION_URI_MAX = 1024

#: ``originalUriBaseIds`` may chain through ``uriBaseId``; deeper is hostile.
_MAX_BASE_CHAIN = 8
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:")
_DEFAULT_PORTS = {"http": ":80", "https": ":443"}
#: Whitespace, ``./``, ``/`` and ``file:`` in any order. Possessive: linear.
_PREFIXES = re.compile(r"(?:\s|\./|/|[Ff][Ii][Ll][Ee]:)*+")
# Exactly two slashes: three are an empty authority followed by a path.
_AUTHORITY_END = re.compile(r"(?<![/.])//\Z")
_QUERY_NAME = re.compile(r"(?:\A|&)([^=&]*+)")
# A web scheme and at least one slash: clients read such a URL as having a
# host however many slashes follow.
_WEB_SCHEME = re.compile(r"(?:https?|wss?|ftp):/", re.IGNORECASE)
# ``scheme:/`` where a URI's prefixes end. Two characters at least: ``C:/`` is a
# drive letter.
_SCHEME_LEAD = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,31}+:/")
#: Rounds of "remove prefix, remove userinfo" before giving up.
_MAX_SCRUB_ROUNDS = 8
# A scheme other than ``file`` followed by ``//`` and a host.
_SCHEME_HOST = re.compile(r"(?!file:)[A-Za-z][A-Za-z0-9+.-]{1,31}://(?=[^/?#])", re.IGNORECASE)
#: Resolved base ids remembered per run. A document chooses how many it names;
#: beyond this the chain (at most eight steps) is walked again.
_MAX_CACHED_BASES = 4096


def _query_names(query: str) -> str:
    """Sorted parameter names, values removed.

    A query too long to split into a list is reduced to a digest of its names,
    read one at a time and in document order.
    """
    if len(query) <= MAX_IDENTITY_INPUT_CHARS:
        names = sorted(
            name for name in (part.partition("=")[0] for part in query.split("&")) if name
        )
        return _scrub_nested("&".join(names))
    digest = hashlib.sha256()
    for match in _QUERY_NAME.finditer(query):
        digest.update(match.group(1).encode("utf-8") + b"&")
    return f"~{digest.hexdigest()}"


#: A web URL inside another one, written with one slash or percent-encoded
#: (once), and an encoded ``//`` without a scheme, none of which
#: :func:`scrub_urls` reads.
#:
#: Known limits, left as they are: encoded twice; one slash with a scheme that
#: is not a web one, or with a scheme letter encoded; and an encoded ``//`` with
#: no scheme and no ``:`` in the userinfo.
_NESTED_WEB_PREFIX = re.compile(
    r"(?:https?|wss?|ftp)(?::|%3A)(?:/|%2F)++|(?:%2F){2}", re.IGNORECASE
)
#: What can hold the userinfo. Behind literal slashes, an encoded ``/ ? #`` is
#: part of a password; behind encoded ones, it ends the authority. Possessive,
#: because a backtracking repeat keeps state for every character and a URI in a
#: document can be tens of megabytes.
_LITERAL_AUTHORITY = re.compile(r"[^/?#\s]*+")
_ENCODED_AUTHORITY = re.compile(r"(?>[^/?#\s%]++|%(?!2F|3F|23))*+", re.IGNORECASE)


def _scrub_nested(value: str) -> str:
    value = scrub_urls(value)
    kept: list[str] = []
    done = 0
    for prefix in _NESTED_WEB_PREFIX.finditer(value):
        start = prefix.end()
        if start < done:
            continue
        written = prefix.group()
        authority = _LITERAL_AUTHORITY if written.endswith("/") else _ENCODED_AUTHORITY
        found = authority.match(value, start)
        run = found.group() if found else ""
        at, encoded = run.rfind("@"), run.rfind("%40")
        end = max(at + 1 if at >= 0 else 0, encoded + 3 if encoded >= 0 else 0)
        # Without a scheme, only ``user:password@`` is taken for userinfo.
        if end and written.startswith("%"):
            userinfo = run[:end].lower()
            if ":" not in userinfo and "%3a" not in userinfo:
                end = 0
        if end:
            kept.append(value[done:start])
            done = start + end
    kept.append(value[done:])
    return "".join(kept)


def normalize_dast_url(raw: str) -> str:
    """Spec 6.6.

    Lower-case scheme and host, drop default ports and the fragment, and keep
    only the sorted query parameter names. Path case and a trailing slash stay.
    ``user:password@`` is removed as well, from the URL itself and from a URL
    written inside its path: it is a credential, and nothing in the finding
    identity needs it. A result too long to carry is cut and ends
    in a digest of itself, computed after the credential and query values are
    gone.
    """
    url = reveal_url(strip_unsafe(raw).strip()).strip()
    without_fragment = url.partition("#")[0]
    base, _, query = without_fragment.partition("?")
    try:
        parts = urlsplit(base)
    except ValueError:
        parts = None
    if parts is not None and parts.netloc:
        scheme = parts.scheme.lower()
        host = parts.netloc.rpartition("@")[2].lower()
        default = _DEFAULT_PORTS.get(scheme)
        if default and host.endswith(default):
            host = host[: -len(default)]
        base = f"{scheme}://{host}{parts.path}" if scheme else f"//{host}{parts.path}"
    else:
        base = _scrub_behind_prefixes(base)
    # A URL inside the path (a proxy or redirect route) can carry one too.
    base = _scrub_nested(base)
    names = _query_names(query)
    return clean_identity(f"{base}?{names}" if names else base)


def _scrub_behind_prefixes(value: str) -> str:
    """Remove userinfo behind any prefixes, keeping the prefixes (DAST)."""
    for _ in range(_MAX_SCRUB_ROUNDS):
        prefix = _PREFIXES.match(value)
        end = prefix.end() if prefix else 0
        rest = value[end:]
        scrubbed = strip_leading_userinfo(rest, authority=_is_authority(value[:end]))
        if scrubbed == rest:
            return value
        value = value[:end] + scrubbed
    return ""


def _is_url_root(root: str) -> bool:
    """Whether an absolute base is a URL with a host.

    ``file:`` bases and ``name:`` forms without ``//host`` are not: what
    follows them is a file name, where ``?`` and ``#`` are ordinary characters.
    """
    if root.startswith("//"):
        return root[2:3] not in ("", "/")
    return _SCHEME_HOST.match(root) is not None or _WEB_SCHEME.match(root) is not None


def _is_authority(prefix: str) -> bool:
    """Whether the removed prefix ended in the ``//`` that introduces a host."""
    return _AUTHORITY_END.search(prefix[-3:]) is not None


def _without_query(value: str) -> str:
    return value.partition("#")[0].partition("?")[0]


def _reads_as_url(value: str) -> bool:
    """Whether ``value`` is a URL or carries userinfo, as the rules below see it:
    ``scheme:/`` or ``//host`` behind the prefixes, a leading
    ``name:password@``, or a ``scheme://x@`` anywhere."""
    value = value.replace("\\", "/").strip()
    prefix = _PREFIXES.match(value)
    end = prefix.end() if prefix else 0
    rest = value[end:]
    return (
        _is_authority(value[:end])
        or _SCHEME_LEAD.match(rest) is not None
        or strip_leading_userinfo(rest, authority=False) != rest
        or scrub_urls(value) != value
    )


def reveal_url(value: str) -> str:
    """``value`` without its invisible characters, when that makes it a URL.

    Wherever they stand: in front of the URL, inside its scheme, between its
    slashes or in its host. Anything else keeps them, since a file name may.
    """
    visible = remove_invisible(value)
    if visible is value or not _reads_as_url(visible):
        return value
    return visible


def _scrub_uri_parts(uri: str, *, url: bool) -> tuple[str, str]:
    """``(prefixes, rest)``: userinfo removed, whatever precedes it.

    The prefixes are whitespace and ``file:``/``./``/``/`` in any order. The
    userinfo is looked for behind all of them, in rounds, so that a prefix in
    front of ``https://user:password@host`` does not shield it. A URL with a
    host (``scheme://host`` or ``//host``, a web scheme with any number of
    slashes, or ``url`` because it was resolved against such a base) also loses
    its query and fragment, which can carry tokens. ``file:`` URIs, ``name:``
    forms without a host and plain paths keep them: an unencoded ``?`` or ``#``
    there is usually part of a file name.
    """
    value = reveal_url(uri).strip()
    kept = ""
    for _ in range(_MAX_SCRUB_ROUNDS):
        prefix = _PREFIXES.match(value)
        end = prefix.end() if prefix else 0
        consumed, rest = value[:end], value[end:]
        authority = _is_authority(consumed)
        host = authority and "file:" not in consumed.lower()
        url = url or host or _SCHEME_HOST.match(rest) is not None
        url = url or _WEB_SCHEME.match(rest) is not None
        scrubbed = strip_leading_userinfo(rest, authority=authority)
        if scrubbed == rest:
            # A kept query or a nested URL must not carry a credential either.
            return kept + consumed, scrub_urls(_without_query(rest) if url else rest)
        kept += consumed
        value = scrubbed
    # Only a value built to defeat the loop gets here. Keep nothing of it.
    return "", ""


def _relative_path(uri: str, *, url: bool = False) -> str:
    """The stored path: scrubbed, without its prefixes."""
    return _scrub_uri_parts(uri, url=url)[1]


def scrub_uri(uri: str) -> str:
    """A URI that stays where it was found: scrubbed, its prefixes kept.

    Control and bidirectional characters are removed first and backslashes
    become slashes, as :class:`UriResolver` does for ``location_uri``; the rest
    is the rule that column follows (:func:`_scrub_uri_parts`).
    """
    value = strip_unsafe(uri).replace("\\", "/")
    prefixes, rest = _scrub_uri_parts(value, url=False)
    return prefixes + rest


class UriResolver:
    """Resolve ``artifactLocation`` objects of one SARIF run.

    A base that resolves to a *relative* prefix is part of the repository path
    and is prepended. A base that resolves to an *absolute* location is the
    scan machine's checkout root: it is never prepended, and it is removed from
    absolute artifact URIs under it. Otherwise the same file would get a
    different fingerprint on every runner.

    Base resolution and ``artifacts[]`` lookups are cached, so a document
    cannot make each result repeat that work.
    """

    def __init__(self, bases: object, artifacts: object, *, dast: bool) -> None:
        self._bases = as_dict(bases)
        self._artifacts = artifacts if isinstance(artifacts, list) else []
        self._dast = dast
        self._base_cache: dict[str, tuple[str, str, bool]] = {}
        self._entry_cache: dict[str, tuple[str, str, bool]] = {}
        self._artifact_cache: dict[int, str] = {}

    def _entry(self, base_id: str) -> tuple[str, str, bool]:
        """``(relative_segment, absolute_root, root_is_url)``, computed once.

        A root can be as long as the document and is shared by any number of
        results, so everything read from it is decided here.
        """
        cached = self._entry_cache.get(base_id)
        if cached is not None:
            return cached
        raw = as_dict(self._bases.get(base_id)).get("uri")
        uri = ""
        if isinstance(raw, str):
            uri = reveal_url(strip_unsafe(raw).strip().replace("\\", "/")).strip()
        segment = root = ""
        if uri.startswith("/") or _SCHEME.match(strip_leading_userinfo(uri, authority=False)):
            # Only compared against artifact URIs, never stored.
            root = uri if uri.endswith("/") else f"{uri}/"
        elif uri:
            # A segment becomes part of the path: no credential may ride along.
            segment = strip_leading_userinfo(uri, authority=False)
            if segment != uri:
                # It held a credential, so it is a host and not a directory.
                segment = _without_query(segment)
            segment = bound_identity(segment.rstrip("/"), LOCATION_URI_MAX) + "/"
        result = (segment, root, bool(root) and _is_url_root(root))
        self._entry_cache[base_id] = result
        return result

    def _base(self, base_id: str) -> tuple[str, str, bool]:
        """``(relative_prefix, absolute_root, root_is_url)``.

        At most one of the first two comes from the same entry; the prefix is
        what lies below the root.
        """
        cached = self._base_cache.get(base_id)
        if cached is not None:
            return cached
        segments: list[str] = []
        root = ""
        root_is_url = False
        seen: set[str] = set()
        current: str | None = base_id
        while current is not None and current not in seen and len(seen) < _MAX_BASE_CHAIN:
            seen.add(current)
            segment, root, root_is_url = self._entry(current)
            if root:
                break
            if segment:
                segments.append(segment)
            current = as_str(as_dict(self._bases.get(current)).get("uriBaseId"))
        prefix = "".join(reversed(segments))
        if len(prefix) > LOCATION_URI_MAX:
            # Too long for the column whatever follows; the digest keeps two
            # different chains apart.
            prefix = bound_identity(prefix.rstrip("/"), LOCATION_URI_MAX) + "/"
        result = (prefix, root, root_is_url)
        if len(self._base_cache) < _MAX_CACHED_BASES:
            self._base_cache[base_id] = result
        return result

    def _normalize(self, uri: str, base_id: str | None) -> str:
        """The stored ``location_uri``, already fitted to its column."""
        if self._dast:
            return bound_identity(normalize_dast_url(uri), LOCATION_URI_MAX)
        uri = reveal_url(strip_unsafe(uri).strip().replace("\\", "/")).strip()
        url = False
        if base_id is not None:
            prefix, root, root_is_url = self._base(base_id)
            relative = not (uri.startswith("/") or _SCHEME.match(uri))
            if root and uri.startswith(root):
                # What is left no longer shows that it was a URL.
                url = root_is_url
                uri = uri[len(root) :]
            elif relative:
                uri = prefix + uri
                url = root_is_url
        # Cut and digest only now, so a digest never covers a credential.
        path = _relative_path(uri, url=url)
        return bound_identity(clean_identity(path), LOCATION_URI_MAX)

    def resolve(self, artifact_location: object) -> str:
        """The normalized URI, or ``""`` when the location names none."""
        location = as_dict(artifact_location)
        uri = as_str(location.get("uri"))
        if uri:
            return self._normalize(uri, as_str(location.get("uriBaseId")))
        index = location.get("index")
        if type(index) is not int or not 0 <= index < len(self._artifacts):
            return ""
        cached = self._artifact_cache.get(index)
        if cached is None:
            target = as_dict(as_dict(self._artifacts[index]).get("location"))
            target_uri = as_str(target.get("uri"))
            target_base = as_str(target.get("uriBaseId"))
            cached = self._normalize(target_uri, target_base) if target_uri else ""
            self._artifact_cache[index] = cached
        return cached


__all__ = [
    "LOCATION_URI_MAX",
    "UriResolver",
    "normalize_dast_url",
    "reveal_url",
    "scrub_uri",
]
