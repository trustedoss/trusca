"""Credential hygiene, time bounds and capacity limits, without a database."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest

import services.security_check_capacity as capacity
import services.security_check_fields as fields_module
from core.audit import mask_sensitive_columns
from core.pii_mask import mask_scan_target
from integrations.sarif import SarifError, normalize_scan_target
from services.security_check_errors import (
    UploadInFlightLimit,
    UploadInvalidField,
    UploadRateLimited,
    UploadServerBusy,
    UploadTooSlow,
)
from services.security_check_fields import (
    parse_executed_at,
    validate_upload_fields,
)
from services.security_check_multipart import DocumentSink

DIGEST = "sha256:" + "ab12" * 16
SECRET = "S3cr3tT0ken"

# ---------------------------------------------------------------------------
# L-1: user information is refused
# ---------------------------------------------------------------------------

WITH_USERINFO = [
    f"https://user:{SECRET}@host.example/app",
    f"https://{SECRET}@host.example/app",
    "https://@host.example/app",
    f"https:/user:{SECRET}@host.example/app",
    f"//{SECRET}@host.example/app",
    f"//{SECRET}@host",
    f"user:{SECRET}@registry.example.com/app",
    f"user:{SECRET}@registry",
    f"{SECRET}@github.com/org/repo",
    f"{SECRET}@github.com:org/repo",
    "git@github.com:org/repo",
    f"{SECRET}@10.0.0.1:/srv/repo",
    f"{SECRET}@localhost/repo",
    f"{SECRET}@registry.example.com/app:1",
    f"user:pa#{SECRET}@host.example.com/app",
    f"user:pa/{SECRET}@host.example.com/app",
    f"./https://user:{SECRET}@host.example/app",
    f"  https://user:{SECRET}@host.example/app  ",
    f"https:\\\\user:{SECRET}@host.example\\app",
    f"docker://user:{SECRET}@registry.example.com/app",
    f"git+https://{SECRET}@host.example/repo",
    f"mirror/https://user:{SECRET}@host.example/app",
    # ``?`` and ``#`` inside a password end the authority early.
    f"https://user:pa?{SECRET}@host.example/app",
    # Removed characters must not hide the shape.
    f"https:\u202e//user:{SECRET}@host.example/app",
    f"https://user:{SECRET}@{DIGEST}x",
    f"user:{SECRET}@host.example/app@{DIGEST}",
]


@pytest.mark.parametrize("check_type", ["sast", "container", "dast"])
@pytest.mark.parametrize("value", WITH_USERINFO)
def test_scan_target_with_url_user_information_is_422(check_type, value) -> None:
    with pytest.raises(UploadInvalidField) as raised:
        validate_upload_fields({"check_type": check_type, "scan_target": value})

    assert raised.value.extensions == {"field": "scan_target"}
    assert SECRET not in raised.value.detail


@pytest.mark.parametrize(
    "value",
    [
        "apps/@scope/pkg",
        "@scope/pkg",
        "pkg@1.2.3",
        "services/api@v2",
        "poetry.lock",
        f"nginx@{DIGEST}",
        f"nginx:1.27@{DIGEST}",
        f"ghcr.io/org/app:1@{DIGEST}",
        f"registry.example.com:5000/app@{DIGEST}",
        f"docker://nginx@{DIGEST}",
        "https://host.example:8443/a/b@v2",
        "https://[::1]:8443/a",
        "C:/Users/build/app",
        "pkg:npm/lodash@4.17.21",
    ],
)
def test_values_without_user_information_are_accepted(value) -> None:
    for check_type in ("sast", "container"):
        validate_upload_fields({"check_type": check_type, "scan_target": value})


def test_an_image_digest_is_still_dropped_from_the_key() -> None:
    assert normalize_scan_target(f"nginx:1.27@{DIGEST}", check_type="container") == (
        "docker.io/library/nginx"
    )


@pytest.mark.parametrize(
    "code",
    ["scan_target_userinfo", "scan_target_too_long", "invalid_argument", "internal_error"],
)
def test_every_refusal_of_the_shared_rule_is_422_without_the_value(monkeypatch, code) -> None:
    def refuse(raw: str, *, check_type: str) -> str:
        # Even a message that quoted the value must not reach the caller.
        raise SarifError(code, f"cannot normalize {raw}")

    monkeypatch.setattr(fields_module, "normalize_scan_target", refuse)

    with pytest.raises(UploadInvalidField) as raised:
        validate_upload_fields({"check_type": "sast", "scan_target": SECRET})

    assert raised.value.status_code == 422
    assert raised.value.extensions == {"field": "scan_target"}
    assert SECRET not in raised.value.detail


def test_the_raw_column_is_bounded_only_after_the_value_is_accepted(monkeypatch) -> None:
    calls: list[str] = []

    def normalize(raw: str, *, check_type: str) -> str:
        calls.append("normalize")
        return "key"

    def bound(raw: str, *, check_type: str) -> str:
        calls.append(f"bound:{check_type}")
        return "bounded"

    monkeypatch.setattr(fields_module, "normalize_scan_target", normalize)
    monkeypatch.setattr(fields_module, "bound_scan_target_raw", bound)

    fields = validate_upload_fields({"check_type": "sast", "scan_target": "x"})

    assert (fields.scan_target, fields.scan_target_raw) == ("key", "bounded")
    assert calls == ["normalize", "bound:sast"]


# ---------------------------------------------------------------------------
# What the shared rule accepts and the audit layer must still keep out
# ---------------------------------------------------------------------------

#: Still accepted by the shared rule, so the row holds them: a host without a
#: dot is no host, a version is no host, and a URL inside a plain path keeps its
#: query. The audit diff cannot be edited, so none of it may reach that.
ACCEPTED_BY_UPLOAD_ONLY = [
    f"file:///{SECRET}@host/app",
    f"{SECRET}@buildserver/org/app",
    f"{SECRET}@registry",
    f"pkg:{SECRET}@1.0",
    f"mirror/https://host.example.com/app?token={SECRET}",
    f"apps/api?token={SECRET}",
]


@pytest.mark.parametrize("check_type", ["sast", "container", "dast"])
@pytest.mark.parametrize("value", ACCEPTED_BY_UPLOAD_ONLY)
def test_what_the_upload_accepts_still_reaches_no_audit_diff(check_type, value) -> None:
    fields = validate_upload_fields({"check_type": check_type, "scan_target": value})

    diff = mask_sensitive_columns(
        {"scan_target": fields.scan_target, "scan_target_raw": fields.scan_target_raw}
    )

    assert SECRET not in diff["scan_target"] + diff["scan_target_raw"], diff


@pytest.mark.parametrize(
    ("value", "key"),
    [
        (f"{SECRET}@buildserver/org/app", f"docker.io/library/{SECRET}"),
        (f"{SECRET}@registry", f"docker.io/library/{SECRET}"),
        (f"file:///{SECRET}@host/app", f"file:/{SECRET}"),
        # An ordinary name and version trips the same rule: over-redaction.
        ("pkg@1.2.3", "docker.io/library/pkg"),
    ],
)
def test_the_promoted_key_rule_is_still_reached_by_accepted_uploads(value, key) -> None:
    """Not dead code: the shared rule still accepts values whose container key
    is what preceded the ``@``, and only the pair shows that."""
    fields = validate_upload_fields({"check_type": "container", "scan_target": value})
    assert fields.scan_target == key
    # The per-column mask alone would keep this key.
    assert mask_scan_target(fields.scan_target) == key

    diff = mask_sensitive_columns(
        {"scan_target": fields.scan_target, "scan_target_raw": fields.scan_target_raw}
    )

    assert diff["scan_target"] == "***"


def test_a_key_made_from_what_preceded_the_at_sign_is_not_audited() -> None:
    """The audit rule alone: the key carries no sign of what it was."""
    diff = mask_sensitive_columns(
        {
            "scan_target": f"docker.io/library/{SECRET}",
            "scan_target_raw": f"{SECRET}@host.example/app",
        }
    )

    assert diff["scan_target"] == "***"
    assert SECRET not in diff["scan_target_raw"]


@pytest.mark.parametrize(
    ("key", "raw"),
    [
        ("docker.io/library/nginx", f"nginx:1.27@{DIGEST}"),
        ("apps/api", "apps/api"),
        ("docker.io/library/app", "app?x=1"),
        ("ghcr.io/org/app", "ghcr.io/org/app:1"),
        # Already redacted when received: nothing new was removed.
        ("docker.io/library/app", "***@host/app"),
    ],
)
def test_an_ordinary_key_stays_in_the_audit_diff(key, raw) -> None:
    assert (
        mask_sensitive_columns({"scan_target": key, "scan_target_raw": raw})["scan_target"] == key
    )


@pytest.mark.parametrize(
    ("check_type", "raw", "kept_raw", "key"),
    [
        (
            "dast",
            f"https://host.example/app?token={SECRET}#frag",
            "https://host.example/app",
            "https:/host.example/app",
        ),
        (
            "dast",
            f"https:/host.example/app?k={SECRET}",
            "https:/host.example/app",
            "https:/host.example/app",
        ),
        ("dast", f"//host.example/a?x={SECRET}", "//host.example/a", "/host.example/a"),
        (
            "dast",
            f"staging.example.com/app?token={SECRET}",
            "staging.example.com/app",
            "staging.example.com/app",
        ),
        ("dast", f"localhost:3000/x#{SECRET}", "localhost:3000/x", "localhost:3000/x"),
        (
            "dast",
            f"host.example.com:8443?token={SECRET}",
            "host.example.com:8443",
            "host.example.com:8443",
        ),
        (
            "container",
            f"ghcr.io/org/app:1?x={SECRET}",
            "ghcr.io/org/app:1",
            "ghcr.io/org/app",
        ),
        ("dast", f"https://host.example#{SECRET}", "https://host.example", "https:/host.example"),
    ],
)
def test_query_and_fragment_are_cut_from_both_columns(check_type, raw, kept_raw, key) -> None:
    fields = validate_upload_fields({"check_type": check_type, "scan_target": raw})

    assert (fields.scan_target_raw, fields.scan_target) == (kept_raw, key)


@pytest.mark.parametrize(
    "value", ["C#/project", "src/#generated?x", "app?name", "a#b", "what?.txt", "app.war?x"]
)
def test_a_value_that_is_not_a_url_keeps_its_characters(value) -> None:
    fields = validate_upload_fields({"check_type": "sast", "scan_target": value})

    assert (fields.scan_target, fields.scan_target_raw) == (value, value)


@pytest.mark.parametrize(
    "value",
    ["./a / ", " ././x/ /", "https://h.example//p/?q=1", "docker.io/library/nginx", "a\\\\b/./"],
)
def test_normalization_stays_idempotent(value) -> None:
    for check_type in ("sast", "container"):
        once = normalize_scan_target(value, check_type=check_type)
        assert normalize_scan_target(once, check_type=check_type) == once


def test_unsafe_characters_are_removed_from_both_columns() -> None:
    fields = validate_upload_fields(
        {"check_type": "sast", "scan_target": "apps/\u202eapi\x07\ud800"}
    )

    assert (fields.scan_target, fields.scan_target_raw) == ("apps/api", "apps/api")


def test_a_huge_hostile_value_is_judged_quickly() -> None:
    started = datetime.now(tz=UTC)
    for value in (
        "a" * 4096,
        "a." * 2048,
        "a:/" * 1365,
        "@" * 4096,
        "a+" * 2048,
        " /" * 2048,
        "./ " * 1365,
        "x@" + "a." * 2046 + "1",
        "x@1" * 1365,
    ):
        try:
            validate_upload_fields({"check_type": "sast", "scan_target": value})
        except UploadInvalidField:
            pass
        mask_scan_target(value)

    assert (datetime.now(tz=UTC) - started).total_seconds() < 2


# ---------------------------------------------------------------------------
# L-1 second layer: the audit redaction, tested without the parser
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("column", ["scan_target", "scan_target_raw"])
@pytest.mark.parametrize(
    "value",
    [
        f"https://user:{SECRET}@host.example/app",
        f"https:/user:{SECRET}@host.example/app",
        f"https:/{SECRET}@host.example/app",
        f"user:{SECRET}@registry.example.com/app",
        f"{SECRET}@github.com/org/repo",
        f"./user:{SECRET}@host/app",
        f"//{SECRET}@host/app",
        f"https:\\\\{SECRET}@host\\app",
        f"https://user:pa?{SECRET}@host.example/app",
        f"user:pa#{SECRET}@host.example/app",
        f"https://host.example/app?token={SECRET}",
        f"host.example/app#{SECRET}",
        f"https://u:{SECRET}@registry.example.com/app@{DIGEST}",
    ],
)
def test_the_audit_writer_never_keeps_the_secret(column, value) -> None:
    masked = mask_sensitive_columns({column: value})[column]

    assert SECRET not in masked, masked


@pytest.mark.parametrize(
    "value",
    [
        "apps/api",
        "@scope/pkg",
        "apps/@scope/pkg",
        "docker.io/library/nginx",
        f"ghcr.io/org/app@{DIGEST}",
        f"registry.example.com:5000/app@{DIGEST}",
        "https:/host.example/app",
        "",
    ],
)
def test_the_audit_writer_leaves_ordinary_values_readable(value) -> None:
    assert mask_scan_target(value) == value


# ---------------------------------------------------------------------------
# L-3
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "1999-12-31T23:59:59Z",
        "2000-01-01T08:00:00+09:00",
        "1970-01-01T00:00:00Z",
        "0001-01-01T00:00:00Z",
    ],
)
def test_executed_at_before_2000_is_422(value) -> None:
    with pytest.raises(UploadInvalidField) as raised:
        parse_executed_at(value)
    assert raised.value.extensions == {"field": "executed_at"}


@pytest.mark.parametrize("value", ["2000-01-01T00:00:00Z", "1999-12-31T20:00:00-05:00"])
def test_executed_at_from_2000_is_accepted(value) -> None:
    assert parse_executed_at(value) >= datetime(2000, 1, 1, tzinfo=UTC)


# ---------------------------------------------------------------------------
# M-2: time bounds, slots, executor, no extra copy
# ---------------------------------------------------------------------------


async def _chunks(delays: list[float]) -> AsyncIterator[bytes]:
    for delay in delays:
        await asyncio.sleep(delay)
        yield b"x"


async def _drain(delays: list[float]) -> int:
    count = 0
    async for _ in capacity.bounded_chunks(_chunks(delays)):
        count += 1
    return count


def _timeouts(monkeypatch: pytest.MonkeyPatch, *, total: float, idle: float) -> None:
    monkeypatch.setattr(capacity, "security_check_upload_deadline_seconds", lambda: total)
    monkeypatch.setattr(capacity, "security_check_upload_idle_timeout_seconds", lambda: idle)


async def test_a_silent_body_is_given_up(monkeypatch) -> None:
    _timeouts(monkeypatch, total=30, idle=0.1)

    with pytest.raises(UploadTooSlow):
        await asyncio.wait_for(_drain([0, 5]), 3)


async def test_a_trickling_body_cannot_outlast_the_deadline(monkeypatch) -> None:
    # Every gap is well inside the idle limit.
    _timeouts(monkeypatch, total=0.4, idle=5)

    with pytest.raises(UploadTooSlow):
        await asyncio.wait_for(_drain([0.05] * 100), 3)


async def test_a_body_inside_both_limits_arrives_whole(monkeypatch) -> None:
    _timeouts(monkeypatch, total=10, idle=5)

    assert await _drain([0, 0.01, 0.01]) == 3


def _caps(monkeypatch: pytest.MonkeyPatch, *, principal: int, process: int) -> None:
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_principal", lambda: principal)
    monkeypatch.setattr(capacity, "security_check_max_inflight_per_process", lambda: process)


def test_the_principal_cap_is_429_and_the_process_cap_is_503(monkeypatch) -> None:
    _caps(monkeypatch, principal=2, process=3)
    slots = capacity.UploadSlots()
    with slots.hold("a"), slots.hold("a"):
        with pytest.raises(UploadInFlightLimit) as mine, slots.hold("a"):
            pass
        with slots.hold("b"):
            with pytest.raises(UploadServerBusy) as full, slots.hold("c"):
                pass
            assert slots.total == 3

    assert (mine.value.status_code, full.value.status_code) == (429, 503)
    assert isinstance(mine.value, UploadRateLimited), "recorded once a minute like 429"
    assert mine.value.headers["Retry-After"] and full.value.headers["Retry-After"]
    assert (slots.total, slots.held_by("a")) == (0, 0)


def test_a_slot_is_returned_when_the_upload_fails(monkeypatch) -> None:
    _caps(monkeypatch, principal=1, process=1)
    slots = capacity.UploadSlots()
    for _ in range(3):
        with pytest.raises(RuntimeError), slots.hold("a"):
            raise RuntimeError("boom")

    assert slots.total == 0


def test_default_capacity_limits() -> None:
    from core import config

    assert (
        0
        < config.security_check_max_inflight_per_principal()
        < config.security_check_max_inflight_per_process()
    )
    assert config.security_check_upload_idle_timeout_seconds() == 30
    assert config.security_check_upload_deadline_seconds() == 120
    assert config.security_check_max_pending_runs_per_project() == 200
    assert config.security_check_rejection_record_rate_limit() == "20/minute"


async def test_parsing_runs_on_its_own_bounded_pool() -> None:
    from core.config import security_check_parser_threads

    name = await capacity.run_in_parser(lambda: threading.current_thread().name)

    assert name.startswith("security-check-parser")
    assert capacity.parser_executor()._max_workers == security_check_parser_threads()


def test_the_stored_copy_is_handed_over_not_duplicated() -> None:
    sink = DocumentSink(1024)
    sink.write(b'{"a":1}')
    buffer = sink._stored

    digest = sink.finish()

    assert digest.compressed is buffer
    assert sink._stored is not buffer, "the sink still holds the document"


@pytest.mark.parametrize(
    "value",
    [" " * 100_000 + "x", "a:/" * 30_000, "A" * 100_000 + ":"],
    ids=["leading-space", "schemes", "letters"],
)
def test_the_audit_mask_stays_linear_on_long_input(value: str) -> None:
    # A backtracking pattern took seconds on the leading-whitespace case.
    started = time.perf_counter()
    mask_scan_target(value)
    assert time.perf_counter() - started < 1.0
