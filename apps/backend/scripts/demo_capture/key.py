# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Request keys for the static demo bundle, the capture side.

The reading side is apps/frontend/src/lib/demoStatic/key.ts. Both follow
FORMAT.md in that folder and both are tested against key-vectors.json there,
so a request the app makes and the file the capture wrote get the same name.
"""

from __future__ import annotations

import hashlib
import re
from urllib.parse import quote, unquote

# What JavaScript's encodeURIComponent leaves alone.
_SAFE = "-_.!~*'()"
_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")


def _decode_once(raw: str) -> str:
    """Percent-decode *raw* once, or return it as written if it is malformed.

    ``decodeURIComponent`` throws on a ``%`` that does not start an escape and
    on escapes that are not UTF-8; the TypeScript side then keeps the raw
    text. ``unquote`` never fails, so both cases are detected here.
    """
    if "%" in raw and len(_ESCAPE.findall(raw)) != raw.count("%"):
        return raw
    escaped = bytes(int(m[1:], 16) for m in _ESCAPE.findall(raw))
    try:
        escaped.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    return unquote(raw, encoding="utf-8", errors="strict")


def _encode(text: str) -> str:
    return quote(text, safe=_SAFE, encoding="utf-8")


def _canonical_path(raw_path: str) -> str:
    path = raw_path or "/"
    return "/".join(_encode(_decode_once(segment)) for segment in path.split("/"))


def _canonical_query(raw_query: str) -> str:
    pairs: list[tuple[str, str]] = []
    for part in raw_query.split("&"):
        if not part:
            continue
        raw_key, sep, raw_value = part.partition("=")
        if not sep:
            raw_value = ""
        pairs.append(
            (
                _encode(_decode_once(raw_key.replace("+", " "))),
                _encode(_decode_once(raw_value.replace("+", " "))),
            )
        )
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def canonical_request_key(method: str, path_and_query: str) -> str:
    """The canonical key for *method* and a path (with optional query)."""
    without_fragment = path_and_query.split("#", 1)[0]
    raw_path, _, raw_query = without_fragment.partition("?")
    key = f"{method.upper()} {_canonical_path(raw_path)}"
    query = _canonical_query(raw_query)
    return f"{key}?{query}" if query else key


def request_key_hash(key: str) -> str:
    """Lower-case hex SHA-256 of the UTF-8 bytes of *key* (the file name)."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
