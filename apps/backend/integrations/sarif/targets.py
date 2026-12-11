# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``tool_family`` and ``scan_target`` normalization (spec 6.3).

Both feed the verdict unit, so changing what an existing input maps to splits
(or merges) verdict units and, for ``tool_family``, changes fingerprints.
"""

from __future__ import annotations

import re

from .errors import SarifError
from .text import clean_identity, remove_invisible, strip_unsafe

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
#: A real image digest at the end of the value (a query, fragment or trailing
#: slash may follow). Not userinfo, although it follows an ``@``.
_DIGEST = re.compile(
    r"@(?:sha256|sha384|sha512):[0-9A-Fa-f]{32,}+(?=[?#]|[\s/]*+\Z)", re.IGNORECASE
)
# What makes the text after an ``@`` a host. A domain is dot-separated labels
# ending in an alphabetic (or punycode) top-level label. The last alternative
# is the dot-less host of the scp form ``user@host:path``. Labels cannot
# contain a dot, so backtracking over them is linear.
_IPV4 = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_IPV6 = r"\[[0-9A-Fa-f:.%]++\]"
_DOMAIN = r"(?:[A-Za-z0-9_-]++\.)+(?P<tld>(?i:xn--)[A-Za-z0-9-]++|[A-Za-z]{2,63}+)\.?"
_HOST_AFTER_AT = re.compile(
    rf"(?i:localhost)(?![A-Za-z0-9_.-])"
    rf"|{_IPV4}(?![A-Za-z0-9_-]|\.[A-Za-z0-9])"
    rf"|{_IPV6}"
    rf"|{_DOMAIN}(?![A-Za-z0-9_-])"
    r"|[A-Za-z][A-Za-z0-9_-]*+:"
)
# A version after ``@``. The WHOLE token, up to ``/ ? # :``, another ``@`` or
# the end, must be one: ``v?`` numbers joined by dots, known qualifiers, and
# ``-`` or ``+`` suffixes whose own dotted parts are again numbers or
# qualifiers. A dotted tail of anything else is a domain, so ``1.0.example.com``
# and ``10.0.nip.io`` are not versions. No qualifier is a top-level domain
# (``.GA`` is left out for that reason). Anything beginning like an IPv4
# address is judged as a host instead.
_QUALIFIER = r"(?i:release|final|snapshot|x|(?:sr|sp|m|rc|cr|beta|alpha|post|dev|jre)[0-9]++)"
_VERSION_PART = rf"(?:\.(?:[0-9]++(?![A-Za-z_])|{_QUALIFIER}(?![A-Za-z0-9_])))"
_VERSION_AFTER_AT = re.compile(
    rf"[vV]?[0-9]++{_VERSION_PART}*+"
    rf"(?:[-+][0-9A-Za-z_~-]++{_VERSION_PART}*+)*+"
    r"(?=\s*+(?:[/?#:@]|\Z))"
)
_IPV4_PREFIX = re.compile(_IPV4)
#: A first segment that is a host: what follows it is a web address's path.
_HOST_SEGMENT = re.compile(
    rf"(?:(?i:localhost)|{_IPV4}|{_IPV6}|(?P<domain>{_DOMAIN}))(?::(?P<port>[0-9]*+))?"
)
#: Final labels that name a file, not a top-level domain, in a first segment
#: without a port: ``package.json`` and ``app.war`` are files. Some are also
#: real top-level domains (``md``, ``py``, ``sh``, ``rs``, ``so``, ``pl``,
#: ``pm``, ``mm``, ``cc``, ``zip``); a scan target ending in one is far more
#: often a file. Changing this set moves verdict units.
FILE_NAME_SUFFIXES: frozenset[str] = frozenset(
    """
    apk aab bak bash bat bicep bin bz cc cdx cfg cjs class cmd conf containerfile
    cpp cs csproj css csv deb dll dockerfile dylib ear egg env exe fsproj gem
    gemspec go gradle groovy gz hcl hpp htm html img ini ipa iso jar java js json
    jsonc jsx kt kts lock lockfile log md mjs mm mod msi nuspec php phar pl
    plist pm podspec pom properties props ps py pyc pyz rar rb rpm rs rst sarif
    sbom sbt scala sh sln so spdx sum svelte swift tar targets tf tfvars tgz toml
    ts tsx txt vbproj vue war whl xml xz yaml yml zip zsh
    """.split()
)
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


def _names_a_host(value: str, start: int) -> bool:
    """Whether the text at ``start`` (just after an ``@``) is a host."""
    if _VERSION_AFTER_AT.match(value, start) and not _IPV4_PREFIX.match(value, start):
        return False
    return _HOST_AFTER_AT.match(value, start) is not None


def _has_user_at_host(value: str) -> bool:
    """``something@host`` anywhere, whatever precedes it and with no scheme.

    An ``@`` that starts a path segment has nothing before it in that segment:
    it is a package scope (``@scope/package``).
    """
    at = value.find("@")
    while at >= 0:
        if at > 0 and value[at - 1] != "/" and _names_a_host(value, at + 1):
            return True
        at = value.find("@", at + 1)
    return False


def _starts_with_host(value: str) -> bool:
    """Whether a value without a scheme reads as a web address.

    Judged on the first segment, up to the first ``/``, ``?`` or ``#``:
    ``localhost``, an IP address, or a domain, each with an optional numeric
    port. A domain without a port whose last label is a file name suffix is a
    file (:data:`FILE_NAME_SUFFIXES`). A leading ``/`` makes it a path.
    """
    segment = _AUTHORITY.match(value)
    match = _HOST_SEGMENT.fullmatch(segment.group().rstrip() if segment else "")
    if match is None:
        return False
    if match.group("domain") is None or match.group("port") is not None:
        return True
    return match.group("tld").lower() not in FILE_NAME_SUFFIXES


def _carries_userinfo(value: str) -> bool:
    """Whether ``value`` holds ``user@host`` or any URL userinfo.

    Recognized: ``x@host`` anywhere, with or without a scheme or a password
    (``git@github.com:org/repo`` included); ``scheme://x@`` (also with the
    slashes collapsed to one) and ``//x@`` whatever follows; and a leading
    ``name:password@`` unless a version follows (``group:artifact@1.0``).
    ``@scope`` starting a path segment and a trailing ``@sha256:<digest>`` are
    not userinfo, nor is ``name@1.0``. For a URL, a host followed by something
    that is not a port, with an ``@`` further on, is a password holding ``/``,
    ``?`` or ``#``, and counts too.
    """
    value = _DIGEST.sub("", value)
    if "@" not in value:
        return False
    if _has_user_at_host(value):
        return True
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
        if has_authority:
            return True
        # ``name:password@``; ``group:artifact@1.0`` is a coordinate.
        versioned = _VERSION_AFTER_AT.match(authority, at + 1) is not None
        return 0 <= authority.find(":") < at and not versioned
    if has_authority:
        host, colon, port = authority.rpartition(":")
        if colon and not host.endswith(":") and "]" not in port and not _PORT.fullmatch(port):
            return "@" in value[start + len(authority) :]
    return False


def _inspect(value: str) -> tuple[str, bool, bool]:
    """``(collapsed, carries userinfo, URL-shaped)`` for a backslash-free value.

    URL-shaped: a leading ``//``, ``scheme:/``, or a host as the first segment.

    Looked at before slashes are collapsed (``//host`` is an authority only
    until then) and again after.
    """
    uncollapsed = _trim(value)
    collapsed = _trim(_MULTI_SLASH.sub("/", value))
    userinfo = _carries_userinfo(uncollapsed) or _carries_userinfo(collapsed)
    url_shaped = (
        uncollapsed.startswith("//")
        or _SCHEME_SLASH.match(collapsed) is not None
        or _starts_with_host(collapsed)
    )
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
    if url_shaped or check_type == "container":
        # A URL's query and fragment can carry tokens. An image reference has
        # neither, and its key must not be built from one: cut before the
        # registry is added, so ``?x`` is empty and not ``library/library``.
        collapsed = _trim(_without_query(collapsed))
    if check_type == "container" and collapsed:
        collapsed = _image_repository(collapsed)
    return collapsed


def _as_read(value: str, check_type: str) -> str:
    """``value`` without its invisible characters, when the rule acts on that.

    It does when what remains carries userinfo (so that ``x@ho<ZWSP>st.com`` is
    refused), is URL-shaped (so that its query goes), or names an image.
    A plain path or name keeps them. Everything below judges and stores the
    value this returns.
    """
    visible = remove_invisible(value)
    if visible is value:
        return value
    _, userinfo, url_shaped = _inspect(visible.replace("\\", "/"))
    return visible if userinfo or url_shaped or check_type == "container" else value


def bound_scan_target_raw(raw: str, *, check_type: str) -> str:
    """The value kept in ``scan_target_raw``: as received, up to 4096 characters.

    Control characters are removed, and invisible ones wherever the rule acts
    on the value without them (:func:`_as_read`). Wherever :func:`normalize_scan_target`
    drops the query and fragment (a URL-shaped value, and every ``container``
    value) they are dropped here too, so this column never keeps one that the
    key lost. The caller normalizes first and refuses the upload on an error.
    Should a value with userinfo reach this function anyway, the result is
    ``""``.
    """
    if not isinstance(raw, str):
        return ""
    # The whole value is inspected before the cut: cutting first could drop the
    # ``@`` and leave a password that no longer looks like one.
    value = _as_read(strip_unsafe(raw), check_type)
    _, userinfo, url_shaped = _inspect(value.replace("\\", "/"))
    if userinfo:
        return ""
    if url_shaped or check_type == "container":
        value = _without_query(value)
    return value[:SCAN_TARGET_RAW_MAX]


def normalize_scan_target(raw: str, *, check_type: str) -> str:
    """Spec 6.3 ``scan_target`` key. Idempotent.

    A URL-shaped value (a scheme followed by ``/``, a leading ``//``, or a
    host as the first segment) loses its query and fragment. Plain paths and
    file names keep them. A ``container`` value always loses them, before the
    image rules; one that is only a query or fragment gives ``""``.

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
    value = _as_read(clean_identity(raw), check_type)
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
    "FILE_NAME_SUFFIXES",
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
