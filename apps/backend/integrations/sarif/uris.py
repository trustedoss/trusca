# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""``location_uri`` normalization (spec 6.1 and 6.6)."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .text import as_dict, as_str, clean_identity, strip_url_userinfo

#: ``originalUriBaseIds`` may chain through ``uriBaseId``; deeper is hostile.
_MAX_BASE_CHAIN = 8
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:")
_DEFAULT_PORTS = {"http": ":80", "https": ":443"}


def normalize_dast_url(raw: str) -> str:
    """Spec 6.6.

    Lower-case scheme and host, drop default ports and the fragment, and keep
    only the sorted query parameter names. Path case and a trailing slash stay.
    ``user:password@`` is removed as well: it is a credential, and nothing in
    the finding identity needs it.
    """
    url = clean_identity(raw).strip()
    without_fragment = url.partition("#")[0]
    base, _, query = without_fragment.partition("?")
    names = sorted(name for name in (part.partition("=")[0] for part in query.split("&")) if name)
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
        base = strip_url_userinfo(base)
    return f"{base}?{'&'.join(names)}" if names else base


def _relative_path(uri: str) -> str:
    """Strip ``file:``, flip backslashes, drop leading ``./`` and ``/``."""
    uri = uri.replace("\\", "/")
    if uri[:7].lower() == "file://":
        uri = uri[7:]
    elif uri[:5].lower() == "file:":
        uri = uri[5:]
    elif _SCHEME.match(uri):
        return strip_url_userinfo(uri)
    start = 0
    while True:
        if uri.startswith("./", start):
            start += 2
        elif uri.startswith("/", start):
            start += 1
        else:
            return uri[start:]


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
        self._base_cache: dict[str, tuple[str, str]] = {}
        self._artifact_cache: dict[int, str] = {}

    def _base(self, base_id: str) -> tuple[str, str]:
        """``(relative_prefix, absolute_root)``; one of the two is empty."""
        cached = self._base_cache.get(base_id)
        if cached is not None:
            return cached
        segments: list[str] = []
        root = ""
        seen: set[str] = set()
        current: str | None = base_id
        while current is not None and current not in seen and len(seen) < _MAX_BASE_CHAIN:
            seen.add(current)
            entry = as_dict(self._bases.get(current))
            uri = clean_identity(entry.get("uri")).replace("\\", "/")
            if uri.startswith("/") or _SCHEME.match(uri):
                root = uri if uri.endswith("/") else f"{uri}/"
                break
            if uri:
                segments.append(uri if uri.endswith("/") else f"{uri}/")
            current = as_str(entry.get("uriBaseId"))
        result = ("".join(reversed(segments))[:4096], root)
        self._base_cache[base_id] = result
        return result

    def _normalize(self, uri: str, base_id: str | None) -> str:
        if self._dast:
            return normalize_dast_url(uri)
        uri = uri.replace("\\", "/")
        if base_id is not None:
            prefix, root = self._base(base_id)
            if root and uri.startswith(root):
                uri = uri[len(root) :]
            elif prefix and not (uri.startswith("/") or _SCHEME.match(uri)):
                uri = prefix + uri
        return _relative_path(uri)

    def resolve(self, artifact_location: object) -> str:
        """The normalized URI, or ``""`` when the location names none."""
        location = as_dict(artifact_location)
        uri = clean_identity(location.get("uri"))
        base_id = as_str(location.get("uriBaseId"))
        if uri:
            return self._normalize(uri, base_id)
        index = location.get("index")
        if type(index) is not int or not 0 <= index < len(self._artifacts):
            return ""
        cached = self._artifact_cache.get(index)
        if cached is None:
            target = as_dict(as_dict(self._artifacts[index]).get("location"))
            target_uri = clean_identity(target.get("uri"))
            target_base = as_str(target.get("uriBaseId"))
            cached = self._normalize(target_uri, target_base) if target_uri else ""
            self._artifact_cache[index] = cached
        return cached


__all__ = ["UriResolver", "normalize_dast_url"]
