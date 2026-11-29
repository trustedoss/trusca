# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""String handling for untrusted SARIF values.

Every string that leaves this package goes through here. Inputs are sliced
before any regular expression or ``translate`` runs, so the work done per value
does not grow with what the document author chose to put in it.
"""

from __future__ import annotations

import hashlib
import re

#: Longest raw string examined for an identity value (rule id, URI, purl).
#: Beyond this the remainder is dropped before hashing. Real values are far
#: shorter. The cap is also what keeps one huge value shared by many results
#: (a rule id, an ``artifacts[]`` entry) from costing its full length each time.
MAX_IDENTITY_INPUT_CHARS = 8192

_HASH_SUFFIX_LEN = 65  # "~" + 64 hex digits

# C0, DEL, C1, UTF-16 surrogates (PostgreSQL and UTF-8 both reject them) and the
# bidirectional formatting characters used for display spoofing.
_UNSAFE_CODEPOINTS: tuple[tuple[int, int], ...] = (
    (0x0000, 0x001F),
    (0x007F, 0x009F),
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
    (0xD800, 0xDFFF),
)

_UNSAFE_ALL: dict[int, None] = {
    cp: None for low, high in _UNSAFE_CODEPOINTS for cp in range(low, high + 1)
}
#: Same set, but tab and line feed survive (multi-line display text).
_UNSAFE_KEEP_NEWLINES: dict[int, None] = {cp: None for cp in _UNSAFE_ALL if cp not in (0x09, 0x0A)}

_URL_USERINFO = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,31}://)[^/?#]*@")


def strip_unsafe(value: str, *, keep_newlines: bool = False) -> str:
    """Remove control, bidi and surrogate characters."""
    return value.translate(_UNSAFE_KEEP_NEWLINES if keep_newlines else _UNSAFE_ALL)


def as_str(value: object) -> str | None:
    """``value`` if it is a string, otherwise ``None``."""
    return value if isinstance(value, str) else None


def as_dict(value: object) -> dict[str, object]:
    """``value`` if it is a JSON object, otherwise an empty one."""
    return value if isinstance(value, dict) else {}


def as_list(value: object) -> list[object]:
    """``value`` if it is a JSON array, otherwise an empty one."""
    return value if isinstance(value, list) else []


def clean_display(value: object, limit: int, *, keep_newlines: bool = False) -> str:
    """Sanitized free text cut to ``limit`` characters. Non-strings are ``""``."""
    if not isinstance(value, str):
        return ""
    # Slice generously first so removed characters do not shorten the result in
    # ordinary input, while work stays proportional to ``limit``.
    return strip_unsafe(value[: limit * 4], keep_newlines=keep_newlines)[:limit]


def clean_identity(value: object) -> str:
    """Sanitized, untruncated-for-practical-purposes identity string."""
    if not isinstance(value, str):
        return ""
    return strip_unsafe(value[:MAX_IDENTITY_INPUT_CHARS])


def bound_identity(value: str, limit: int) -> str:
    """Fit an identity value into a column without merging distinct values.

    Values within ``limit`` are returned unchanged. Longer ones keep a prefix
    and end in the SHA-256 of the whole value: plain truncation would give two
    different rules or paths the same fingerprint, and the fingerprint has to be
    recomputable from the stored column.
    """
    if len(value) <= limit:
        return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{value[: limit - _HASH_SUFFIX_LEN]}~{digest}"


def strip_url_userinfo(value: str) -> str:
    """Drop ``user:password@`` from a ``scheme://`` URL."""
    return _URL_USERINFO.sub(r"\1", value, count=1)


__all__ = [
    "MAX_IDENTITY_INPUT_CHARS",
    "as_dict",
    "as_list",
    "as_str",
    "bound_identity",
    "clean_display",
    "clean_identity",
    "strip_unsafe",
    "strip_url_userinfo",
]
