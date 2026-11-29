# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""``tool_family`` and ``scan_target`` normalization (spec 6.3).

Both feed the verdict unit, so changing what an existing input maps to splits
(or merges) verdict units and, for ``tool_family``, changes fingerprints.
"""

from __future__ import annotations

import re

from .errors import SarifError
from .text import clean_identity, strip_unsafe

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
#: A real image digest. Not userinfo, although it follows an ``@``.
_DIGEST = re.compile(r"@(?:sha256|sha384|sha512):[0-9A-Fa-f]{32,}+(?=\Z|[/?#])", re.IGNORECASE)
# ``scheme:/`` with any number of slashes, so that the form left after repeated
# slashes are collapsed is still recognized. Two characters at least: ``C:/`` is
# a drive letter.
_SCHEME_SLASH = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{1,31}:/++")
# ``scheme://something@`` anywhere in the value: scheme, slashes, authority.
_EMBEDDED_USERINFO = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,31}):(/++)([^/?#]*)@"
)
_AUTHORITY = re.compile(r"[^/?#]*+")
_PORT = re.compile(r"[0-9]*+")
#: Leading slashes, whitespace and ``./`` of an image reference.
_IMAGE_PREFIX = re.compile(r"(?:\s|\./|/)*+")
#: Leading whitespace and ``./`` in any order, removed in one pass.
_TARGET_PREFIX = re.compile(r"(?:\s|\./)*+")


def clean_tool_name(name: object) -> str:
    """``tool.driver.name`` as stored: control characters removed, 128 chars."""
    return clean_identity(name)[:TOOL_NAME_MAX]


def normalize_tool_family(name: object) -> str:
    """Spec 6.3. Returns ``""`` when there is no usable name."""
    lowered = clean_tool_name(name).strip().lower()
    mapped = TOOL_FAMILY_ALIASES.get(lowered)
    if mapped is not None:
        return mapped
    untailed = _VERSION_TAIL.sub("", lowered)
    # Looked up again: ``Semgrep OSS 1.0`` is the same tool as ``Semgrep OSS``.
    return TOOL_FAMILY_ALIASES.get(untailed, untailed)[:TOOL_FAMILY_MAX]


def _image_repository(value: str) -> str:
    """Repository part of an image reference, with Docker's implicit defaults."""
    value = value.partition("@")[0]
    head, slash, last = value.rpartition("/")
    value = head + slash + last.partition(":")[0]
    leading = _IMAGE_PREFIX.match(value)
    value = value[leading.end() if leading else 0 :]
    end = len(value)
    while end and (value[end - 1] == "/" or value[end - 1].isspace()):
        end -= 1
    value = value[:end]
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


def _trim(value: str) -> str:
    """Remove leading whitespace and ``./``, trailing whitespace and ``/``."""
    prefix = _TARGET_PREFIX.match(value)
    start = prefix.end() if prefix else 0
    end = len(value)
    while end > start and (value[end - 1] == "/" or value[end - 1].isspace()):
        end -= 1
    return value[start:end]


def _is_authority_url(scheme: str, slashes: int) -> bool:
    """Whether what follows ``scheme:`` and its slashes names a host.

    ``file:`` does only with exactly two: ``file:///path`` has an empty
    authority, and collapses to ``file:/path``.
    """
    return scheme.lower() != "file" or slashes == 2


def _carries_userinfo(value: str) -> bool:
    """Whether ``value`` holds ``user:password@`` or any URL userinfo.

    Recognized: ``scheme://x@`` (also with the slashes collapsed to one),
    ``//x@``, and a leading ``user:password@`` with no scheme. ``@scope`` in a
    path and ``@sha256:<digest>`` are not userinfo. For a URL, a host followed
    by something that is not a port, with an ``@`` further on, is a password
    holding ``/``, ``?`` or ``#``, and counts too.
    """
    value = _DIGEST.sub("", value)
    if "@" not in value:
        return False
    for match in _EMBEDDED_USERINFO.finditer(value):
        scheme_name, run, userinfo = match.groups()
        # In a path only the ``name:password@`` shape is a credential.
        if _is_authority_url(scheme_name, len(run)) or ":" in userinfo:
            return True
    scheme = _SCHEME_SLASH.match(value)
    if scheme:
        start = scheme.end()
        name, _, run = scheme.group().partition(":")
        has_authority = _is_authority_url(name, len(run))
    else:
        start = len(value) - len(value.lstrip("/"))
        has_authority = start >= 2
    segment = _AUTHORITY.match(value, start)
    authority = segment.group() if segment else ""
    at = authority.rfind("@")
    if at >= 0:
        # In an authority any ``@`` separates userinfo.
        return has_authority or 0 <= authority.find(":") < at
    if has_authority:
        host, colon, port = authority.rpartition(":")
        if colon and not host.endswith(":") and "]" not in port and not _PORT.fullmatch(port):
            return "@" in value[start + len(authority) :]
    return False


def _inspect(value: str) -> tuple[str, bool, bool]:
    """``(collapsed, carries userinfo, URL-shaped)`` for a backslash-free value.

    Looked at before slashes are collapsed (``//host`` is an authority only
    until then) and again after.
    """
    uncollapsed = _trim(value)
    collapsed = _trim(_MULTI_SLASH.sub("/", value))
    userinfo = _carries_userinfo(uncollapsed) or _carries_userinfo(collapsed)
    url_shaped = uncollapsed.startswith("//") or _SCHEME_SLASH.match(collapsed) is not None
    return collapsed, userinfo, url_shaped


def _without_query(value: str) -> str:
    return value.partition("#")[0].partition("?")[0]


def _normalize_once(value: str, check_type: str) -> str:
    """One round of spec 6.3. Raises if the value carries userinfo."""
    # Checked before the container rules, which cut at ``@`` and would hide it.
    collapsed, userinfo, url_shaped = _inspect(value.replace("\\", "/"))
    if userinfo:
        raise SarifError(
            "scan_target_userinfo", "scan_target must not contain a user name or password."
        )
    if url_shaped:
        # A URL's query and fragment can carry tokens.
        collapsed = _trim(_without_query(collapsed))
    if check_type == "container" and collapsed:
        collapsed = _image_repository(collapsed)
    return collapsed


def bound_scan_target_raw(raw: str) -> str:
    """The value kept in ``scan_target_raw``: as received, up to 4096 characters.

    Control characters are removed, and a URL-shaped value (as defined for
    :func:`normalize_scan_target`) loses its query and fragment. The caller
    normalizes first and refuses the upload on an error. Should a value with
    userinfo reach this function anyway, the result is ``""``.
    """
    if not isinstance(raw, str):
        return ""
    # The whole value is inspected before the cut: cutting first could drop the
    # ``@`` and leave a password that no longer looks like one.
    value = strip_unsafe(raw)
    _, userinfo, url_shaped = _inspect(value.replace("\\", "/"))
    if userinfo:
        return ""
    if url_shaped:
        value = _without_query(value)
    return value[:SCAN_TARGET_RAW_MAX]


def normalize_scan_target(raw: str, *, check_type: str) -> str:
    """Spec 6.3 ``scan_target`` key. Idempotent.

    A URL-shaped value (a scheme followed by ``/``, or a leading ``//``) loses
    its query and fragment. Plain paths and image references are unaffected.

    Raises :class:`SarifError` only; the upload API turns these into a 422:

    * ``scan_target_userinfo``: the value carries URL userinfo;
    * ``scan_target_too_long``: more than 4096 characters received, or more
      than 255 after normalization;
    * ``invalid_argument``: not a string;
    * ``internal_error``: no fixed point was reached.

    The message never quotes the value.
    """
    if not isinstance(raw, str):
        raise SarifError("invalid_argument", "scan_target must be a string.")
    if len(raw) > SCAN_TARGET_RAW_MAX:
        raise SarifError("scan_target_too_long", "scan_target is too long.")
    value = clean_identity(raw)
    # A fixed point, reached by iteration: removing a prefix or suffix can
    # expose another. Every useful step shortens the value or is the one that
    # adds Docker's defaults, which bounds the number of rounds.
    for _ in range(len(value) + 3):
        following = _normalize_once(value, check_type)
        if following == value:
            break
        value = following
    else:
        raise SarifError("internal_error", "scan_target could not be normalized.")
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
