# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""Validation and normalization of the upload's form fields.

Pure functions over the upload contract (version 1, sections 2.1, 2.2 and the
``scan_target`` half of 6.3). Every value is untrusted. Vocabularies come from
:mod:`models.security_check_vocab`; nothing here restates one.

An unknown value for a known field is refused rather than replaced by a
default, because ``trigger`` decides whether a run can be baseline evidence.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

from models.security_check_vocab import (
    CHECK_TYPE_VALUES,
    DEFAULT_REPORTED_OUTCOME,
    DEFAULT_TRIGGER,
    REPORTED_OUTCOME_VALUES,
    TRIGGER_VALUES,
)
from services.scan_service import normalize_ref
from services.security_check_errors import UploadInvalidField

#: The file part's name. It is a part, not a field.
FILE_PART_NAME = "sarif"

#: Field names the contract defines. Any other name is ignored and reported.
KNOWN_FIELDS: frozenset[str] = frozenset(
    {
        "check_type",
        "scan_target",
        "commit_sha",
        "executed_at",
        "trigger",
        "run_key",
        "ref",
        "ci_run_url",
        "reported_outcome",
    }
)

SCAN_TARGET_MAX_CHARS = 255
RUN_KEY_MAX_CHARS = 255
REF_MAX_CHARS = 255
CI_RUN_URL_MAX_CHARS = 2048
#: Older than any pipeline that could be uploading. A value before it is a
#: unit mistake or an attempt to sort a run before all others.
EXECUTED_AT_EARLIEST = datetime(2000, 1, 1, tzinfo=UTC)

_COMMIT_SHA = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
_RFC3339 = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt ]([0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})"
)
_REPEATED_SLASH = re.compile(r"/{2,}")

# Control (C0, DEL, C1), bidirectional formatting and surrogate characters.
# Removed from ``scan_target`` before it is judged or stored.
_UNSAFE_CHARS: dict[int, None] = {
    codepoint: None
    for low, high in (
        (0x0000, 0x001F),
        (0x007F, 0x009F),
        (0x061C, 0x061C),
        (0x200E, 0x200F),
        (0x202A, 0x202E),
        (0x2066, 0x2069),
        (0xD800, 0xDFFF),
    )
    for codepoint in range(low, high + 1)
}

# A trailing ``@sha256:<hex>`` pins an image and is not user information.
_TRAILING_IMAGE_DIGEST = re.compile(r"@sha(?:256|512):[0-9a-fA-F]{32,}$")
# ``scheme://`` or the collapsed ``scheme:/``, then the authority. Two or more
# scheme characters, so a drive letter is not a scheme. The lookbehind lets a
# match start only at the head of a token, which keeps the search linear.
_SCHEME_AUTHORITY = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]+:/+([^/?#]*)")
_LEADING_PATH_PREFIX = re.compile(r"^(?:\./|/)+")
_AUTHORITY = re.compile(r"[^/?#]*")
_HOST = (
    r"(?:localhost|(?:[A-Za-z0-9_-]+\.)+[A-Za-z]{2,}\.?"
    r"|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|\[[0-9A-Fa-f:.]+\])"
)
_HOST_AUTHORITY = re.compile(_HOST + r"(?::[^/?#]*)?")
# A scheme-less value that starts like a web address: a host with a dot or
# ``localhost``, an optional port, then a path.
_BARE_HOST_PATH = re.compile(_HOST + r"(?::[0-9]+)?/")
_QUERY_OR_FRAGMENT = re.compile(r"[?#]")


@dataclass(frozen=True)
class UploadFields:
    """The validated fields, with contract defaults applied."""

    check_type: str
    scan_target: str
    scan_target_raw: str | None
    commit_sha: str | None
    executed_at: datetime | None
    trigger: str
    run_key: str | None
    ref: str | None
    ci_run_url: str | None
    reported_outcome: str


def _invalid(field: str, why: str) -> UploadInvalidField:
    return UploadInvalidField(f"{field} {why}", field=field)


def has_control_characters(value: str) -> bool:
    return any(unicodedata.category(ch) == "Cc" for ch in value)


def _vocabulary(field: str, value: str, allowed: tuple[str, ...]) -> str:
    # Compared exactly: no case folding, no trimming.
    if value not in allowed:
        raise _invalid(field, "must be one of: " + ", ".join(allowed))
    return value


def _has_non_numeric_port(authority: str) -> bool:
    host, colon, port = authority.partition(":")
    return bool(colon) and "[" not in host and bool(port) and not port.isdigit()


def _has_url_userinfo(value: str) -> bool:
    """Whether the value carries ``user[:password]@`` in a URL position.

    Looks at every ``scheme:/`` form, a leading ``//host``, and a scheme-less
    start (``user:password@host``, ``token@host.tld/path``). An ``@`` later in
    a path (``apps/@scope/pkg``) or a plain ``name@version`` is not one.
    """
    probe = _TRAILING_IMAGE_DIGEST.sub("", value.replace("\\", "/").strip())
    for match in _SCHEME_AUTHORITY.finditer(probe):
        authority = match.group(1)
        if "@" in authority:
            return True
        # ``user:pa?ss@host``: the ``?`` ends the authority early and leaves
        # something that is not a port where the port should be.
        if _has_non_numeric_port(authority) and "@" in probe[match.end() :]:
            return True

    prefix = _LEADING_PATH_PREFIX.match(probe)
    lead = probe[prefix.end() :] if prefix else probe
    if _SCHEME_AUTHORITY.match(lead):
        return False  # judged above
    found = _AUTHORITY.match(lead)
    authority = found.group(0) if found else ""
    rest = lead[len(authority) :]
    before, at, after = authority.rpartition("@")
    if at:
        if not before:
            return False  # ``@scope/pkg``
        if probe.startswith("//") or ":" in before:
            return True
        return _HOST_AUTHORITY.fullmatch(after) is not None and (
            rest.startswith("/") or ":" in after
        )
    return (
        rest.startswith(("?", "#"))
        and _has_non_numeric_port(authority)
        and "@" in rest.split("/", 1)[0]
    )


def _is_url_shaped(value: str) -> bool:
    probe = value.replace("\\", "/").strip()
    if probe.startswith("//") or _SCHEME_AUTHORITY.search(probe):
        return True
    prefix = _LEADING_PATH_PREFIX.match(probe)
    return _BARE_HOST_PATH.match(probe, prefix.end() if prefix else 0) is not None


def sanitize_scan_target(raw: str) -> str:
    """The received value as it may be kept, or 422.

    Applied before anything is stored, so neither column, nor the audit log
    that copies them and cannot be edited, holds a credential from a URL:
    user information is refused, and the query and fragment of a URL-shaped
    value are cut off (that is where tokens travel).
    """
    value = raw.translate(_UNSAFE_CHARS)
    if _has_url_userinfo(value):
        raise _invalid("scan_target", "must not carry user information")
    if _is_url_shaped(value):
        value = _QUERY_OR_FRAGMENT.split(value, maxsplit=1)[0]
    return value


def normalize_scan_target(check_type: str, raw: str) -> str:
    """Contract section 6.3. The result is the fourth column of a verdict unit."""
    value = sanitize_scan_target(raw).strip().replace("\\", "/")
    value = _REPEATED_SLASH.sub("/", value)
    start = 0
    while value.startswith("./", start):
        start += 2
    value = value[start:].rstrip("/")
    if check_type == "container" and value:
        value = _image_repository(value)
    # Removing a prefix or suffix can expose whitespace or another prefix.
    # Running until nothing changes keeps the function idempotent, which
    # re-applying it to stored values relies on.
    stripped = value.strip()
    if stripped != value:
        return normalize_scan_target(check_type, stripped)
    return value


def _image_repository(value: str) -> str:
    """Drop tag and digest, make the registry explicit, lower-case it only."""
    # User information was refused earlier, so ``@`` here starts a digest.
    value = value.partition("@")[0]
    head, slash, last = value.rpartition("/")
    value = (head + slash + last.partition(":")[0]).rstrip("/")
    if not value:
        return ""
    first, slash, rest = value.partition("/")
    if slash and ("." in first or ":" in first or first.lower() == "localhost"):
        registry, path = first.lower(), rest
    else:
        registry, path = "docker.io", value
    # ``library/`` is Docker Hub's namespace for single-segment names.
    if registry == "docker.io" and "/" not in path:
        path = f"library/{path}"
    return f"{registry}/{path}"


def parse_executed_at(value: str) -> datetime:
    """RFC 3339 with a mandatory offset, returned in UTC.

    Whether the time is in the future is decided where the receive time is
    known (the INSERT), not here.
    """
    match = _RFC3339.fullmatch(value)
    if match is None:
        raise _invalid("executed_at", "must be an RFC 3339 time with a time zone")
    date_part, time_part, fraction, offset = match.groups()
    # datetime holds microseconds; RFC 3339 allows any number of digits.
    fraction = (fraction or "")[:7]
    offset = "+00:00" if offset in ("Z", "z") else offset
    try:
        parsed = datetime.fromisoformat(f"{date_part}T{time_part}{fraction}{offset}")
        # An offset can push year 1 or year 9999 out of range.
        converted = parsed.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise _invalid("executed_at", "is not a valid time") from exc
    if converted < EXECUTED_AT_EARLIEST:
        raise _invalid("executed_at", "must not be earlier than 2000-01-01T00:00:00Z")
    return converted


def validate_ci_run_url(value: str) -> str:
    """https only, a host, and no userinfo. The server never requests it."""
    if len(value) > CI_RUN_URL_MAX_CHARS:
        raise _invalid("ci_run_url", f"must be at most {CI_RUN_URL_MAX_CHARS} characters")
    # A backslash is a path separator to a browser and part of the authority to
    # urlsplit, so the two would disagree about which host the link opens.
    if has_control_characters(value) or "\\" in value or any(ch.isspace() for ch in value):
        raise _invalid("ci_run_url", "contains a character a URL may not carry")
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise _invalid("ci_run_url", "is not a valid URL") from exc
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise _invalid("ci_run_url", "must be an https URL")
    if "@" in parts.netloc:
        raise _invalid("ci_run_url", "must not carry user information")
    return value


def validate_upload_fields(values: Mapping[str, str]) -> UploadFields:
    """Validate the known fields received. An empty string counts as not sent."""
    sent = {name: value for name, value in values.items() if value != ""}
    for name, value in sent.items():
        # PostgreSQL cannot store U+0000 in any text column.
        if "\x00" in value:
            raise _invalid(name, "must not contain a NUL character")

    check_type = sent.get("check_type")
    if check_type is None:
        raise _invalid("check_type", "is required")
    check_type = _vocabulary("check_type", check_type, CHECK_TYPE_VALUES)

    scan_target_raw = sent.get("scan_target")
    scan_target = ""
    if scan_target_raw is not None:
        # "As received", except for what may never be stored.
        scan_target_raw = sanitize_scan_target(scan_target_raw)
        scan_target = normalize_scan_target(check_type, scan_target_raw)
        if len(scan_target) > SCAN_TARGET_MAX_CHARS:
            raise _invalid(
                "scan_target",
                f"must be at most {SCAN_TARGET_MAX_CHARS} characters after normalization",
            )

    commit_sha = sent.get("commit_sha")
    if commit_sha is not None:
        if _COMMIT_SHA.fullmatch(commit_sha) is None:
            raise _invalid("commit_sha", "must be 40 or 64 hexadecimal characters")
        commit_sha = commit_sha.lower()

    executed_at_raw = sent.get("executed_at")
    executed_at = None if executed_at_raw is None else parse_executed_at(executed_at_raw)

    trigger = _vocabulary("trigger", sent.get("trigger", DEFAULT_TRIGGER), TRIGGER_VALUES)
    reported_outcome = _vocabulary(
        "reported_outcome",
        sent.get("reported_outcome", DEFAULT_REPORTED_OUTCOME),
        REPORTED_OUTCOME_VALUES,
    )

    run_key = sent.get("run_key")
    if run_key is not None:
        run_key = run_key.strip() or None
    if run_key is not None:
        if len(run_key) > RUN_KEY_MAX_CHARS:
            raise _invalid("run_key", f"must be at most {RUN_KEY_MAX_CHARS} characters")
        if has_control_characters(run_key):
            raise _invalid("run_key", "must not contain control characters")

    ref = sent.get("ref")
    if ref is not None:
        if len(ref) > REF_MAX_CHARS:
            raise _invalid("ref", f"must be at most {REF_MAX_CHARS} characters")
        # Display and filtering only; the shared rule drops a ref it cannot key.
        ref = normalize_ref(ref)

    ci_run_url = sent.get("ci_run_url")
    if ci_run_url is not None:
        ci_run_url = validate_ci_run_url(ci_run_url)

    return UploadFields(
        check_type=check_type,
        scan_target=scan_target,
        scan_target_raw=scan_target_raw,
        commit_sha=commit_sha,
        executed_at=executed_at,
        trigger=trigger,
        run_key=run_key,
        ref=ref,
        ci_run_url=ci_run_url,
        reported_outcome=reported_outcome,
    )


__all__ = [
    "CI_RUN_URL_MAX_CHARS",
    "EXECUTED_AT_EARLIEST",
    "FILE_PART_NAME",
    "KNOWN_FIELDS",
    "REF_MAX_CHARS",
    "RUN_KEY_MAX_CHARS",
    "SCAN_TARGET_MAX_CHARS",
    "UploadFields",
    "has_control_characters",
    "normalize_scan_target",
    "parse_executed_at",
    "sanitize_scan_target",
    "validate_ci_run_url",
    "validate_upload_fields",
]
