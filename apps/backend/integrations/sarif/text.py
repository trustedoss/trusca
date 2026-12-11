# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""String handling for untrusted SARIF values.

Every string that leaves this package goes through here. Inputs are sliced
before any regular expression or ``translate`` runs, so the work done per value
does not grow with what the document author chose to put in it.
"""

from __future__ import annotations

import hashlib
import re

#: Longest part of an identity value (rule id, purl, package string) that is
#: carried forward. A longer one keeps this much and ends in the SHA-256 of the
#: whole original, so two values sharing a long prefix never merge. Hashing
#: reads the whole value, so callers cache the outcome for every value that many
#: results can share (a rule id, an ``artifacts[]`` entry, a URI base).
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


def _character_class(codepoints: dict[int, None]) -> re.Pattern[str]:
    return re.compile("[" + "".join(f"\\U{cp:08x}" for cp in codepoints) + "]")


#: Zero-width space, non-joiner and joiner, word joiner, byte order mark. They
#: display as nothing, so a URL holding one reads as the URL without it.
#: :func:`strip_unsafe` keeps them: they are legitimate in text and file names.
#: ``core.pii_mask`` mirrors the list (a test holds the two together).
INVISIBLE_CHARS = "\u200b\u200c\u200d\u2060\ufeff"
_INVISIBLE_PATTERN = re.compile(f"[{INVISIBLE_CHARS}]")

_UNSAFE_PATTERN = _character_class(_UNSAFE_ALL)
_UNSAFE_PATTERN_KEEP_NEWLINES = _character_class(_UNSAFE_KEEP_NEWLINES)

# ``scheme://user:password@`` at the start of a value, and anywhere inside one.
# The lookbehind limits attempts to the start of a scheme run, and the slash run
# is possessive, so both stay linear. A password holding "/", "?" or "#" is not
# valid in a URL and is not recognized (documented residual risk).
# At the start of a value one slash is enough (``https:/u:p@host``, left where
# repeated slashes were collapsed). Then something must precede the ``@``, and
# the scheme has two characters at least: ``x:/@scope`` and ``C:/`` are paths.
_URL_USERINFO = re.compile(
    r"^(?:([A-Za-z][A-Za-z0-9+.-]{0,31}:/{2,}+)[^/?#]*@"
    r"|([A-Za-z][A-Za-z0-9+.-]{1,31}:/)(?!/)[^/?#]+@)"
)
_URL_USERINFO_ANYWHERE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}:/{2,}+)[^/?#\s]*@"
)
_FIRST_SEGMENT = re.compile(r"[^/?#]*+")
#: ``name:tag@sha256:...`` is an image reference, not a credential.
_DIGEST_PREFIXES = ("sha256:", "sha512:")


def remove_invisible(value: str) -> str:
    """``value`` as it reads. The same object when it holds none of them."""
    if _INVISIBLE_PATTERN.search(value) is None:
        return value
    return _INVISIBLE_PATTERN.sub("", value)


def strip_unsafe(value: str, *, keep_newlines: bool = False) -> str:
    """Remove control, bidi and surrogate characters.

    A clean value is returned as is: ``translate`` always builds a copy, even
    when it removes nothing, and rows would each hold their own.
    """
    unsafe = _UNSAFE_PATTERN_KEEP_NEWLINES if keep_newlines else _UNSAFE_PATTERN
    if unsafe.search(value) is None:
        return value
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
    """Sanitized identity string, see :data:`MAX_IDENTITY_INPUT_CHARS`."""
    if not isinstance(value, str):
        return ""
    if len(value) <= MAX_IDENTITY_INPUT_CHARS:
        return strip_unsafe(value)
    digest = hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()
    return f"{strip_unsafe(value[:MAX_IDENTITY_INPUT_CHARS])}~{digest}"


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
    """Drop ``user:password@`` from a value that starts with ``scheme://``."""
    return _URL_USERINFO.sub(r"\1\2", value, count=1)


def scrub_urls(value: str) -> str:
    """Drop the userinfo of every ``scheme://`` URL inside free text."""
    return _URL_USERINFO_ANYWHERE.sub(r"\1", value) if "@" in value else value


def strip_leading_userinfo(value: str, *, authority: bool) -> str:
    """Drop userinfo from the start of a URI or path.

    ``authority`` says the first segment is what a removed ``//`` or
    ``file://`` left over, so any ``@`` in it separates userinfo. Otherwise
    only the ``name:secret@host`` shape is removed: a path segment may hold an
    ``@`` of its own (``@scope/package``).
    """
    if _URL_USERINFO.match(value):
        return strip_url_userinfo(value)
    segment = _FIRST_SEGMENT.match(value)
    head = segment.group() if segment else ""
    at = head.rfind("@")
    if at < 0:
        return value
    credential = 0 <= head.find(":") < at and not head[at + 1 :].startswith(_DIGEST_PREFIXES)
    return value[at + 1 :] if authority or credential else value


__all__ = [
    "MAX_IDENTITY_INPUT_CHARS",
    "as_dict",
    "as_list",
    "as_str",
    "bound_identity",
    "clean_display",
    "clean_identity",
    "scrub_urls",
    "strip_leading_userinfo",
    "strip_unsafe",
    "strip_url_userinfo",
]
