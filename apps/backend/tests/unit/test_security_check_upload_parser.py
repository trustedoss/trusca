"""The streaming upload parser and field rules, without a database.

Contract: upload contract version 1, sections 2.1 to 2.4 and 6.3.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import random
import zlib
from datetime import UTC, datetime

import pytest

from integrations.sarif import normalize_scan_target
from services import security_check_multipart as mp
from services.security_check_errors import (
    SecurityCheckUploadError,
    UploadDuplicateField,
    UploadInvalidField,
    UploadMultipartOrder,
    UploadNestingTooDeep,
    UploadNotJsonObject,
    UploadPayloadTooLarge,
    UploadTooManyParts,
    UploadUnsupportedMediaType,
)
from services.security_check_fields import (
    KNOWN_FIELDS,
    validate_upload_fields,
)
from tests._security_check_upload import (
    BOUNDARY,
    CLOSING,
    SARIF,
    build_body,
    field_part,
    file_part,
)

DOC_LIMIT = 1024 * 1024


def _parse(body: bytes, *, chunk: int | None = None, limit: int = DOC_LIMIT) -> mp.ParsedUpload:
    parser = mp.SarifUploadParser(BOUNDARY.encode(), max_document_bytes=limit)
    step = chunk or max(len(body), 1)
    for start in range(0, len(body), step):
        parser.feed(body[start : start + step])
    return parser.finish()


def _stored(upload: mp.ParsedUpload) -> bytes:
    return gzip.decompress(upload.document.compressed)


# ---------------------------------------------------------------------------
# Document: hash, gzip, storage copy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chunk", [1, 7, None])
@pytest.mark.parametrize(
    "encode",
    [
        pytest.param(lambda d: d, id="plain"),
        pytest.param(lambda d: gzip.compress(d, mtime=1), id="gzip"),
        pytest.param(lambda d: gzip.compress(d[:9]) + gzip.compress(d[9:]), id="two-members"),
    ],
)
def test_hash_and_stored_copy_are_the_decompressed_bytes(encode, chunk) -> None:
    upload = _parse(build_body(document=encode(SARIF)), chunk=chunk)

    assert upload.document.sha256 == hashlib.sha256(SARIF).hexdigest()
    assert upload.document.size == len(SARIF)
    assert _stored(upload) == SARIF


def test_recompressing_with_another_header_time_keeps_the_hash() -> None:
    first = _parse(build_body(document=gzip.compress(SARIF, mtime=1)))
    second = _parse(build_body(document=gzip.compress(SARIF, mtime=2)))

    assert first.document.sha256 == second.document.sha256


@pytest.mark.parametrize(
    "declared",
    [
        "application/sarif+json",
        "application/json",
        "application/gzip",
        "application/x-gzip",
        "application/octet-stream",
        "Application/JSON; charset=utf-8",
        None,
    ],
)
def test_accepted_file_media_types_and_content_decides_gzip(declared) -> None:
    upload = _parse(build_body(document=gzip.compress(SARIF), content_type=declared))

    assert upload.document.size == len(SARIF)


def test_other_file_media_type_is_415() -> None:
    with pytest.raises(UploadUnsupportedMediaType):
        _parse(build_body(content_type="text/xml"))


@pytest.mark.parametrize(
    "content_type",
    [None, "application/json", "multipart/mixed; boundary=x", "multipart/form-data"],
)
def test_request_that_is_not_form_data_is_415(content_type) -> None:
    with pytest.raises(UploadUnsupportedMediaType):
        mp.boundary_from_content_type(content_type)


def test_form_data_media_type_is_case_insensitive() -> None:
    assert mp.boundary_from_content_type("Multipart/Form-Data; boundary=Ab") == b"Ab"


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(gzip.compress(SARIF)[:-3], id="truncated"),
        pytest.param(b"\x1f\x8b\x08\x00garbage-after-magic", id="corrupt"),
        pytest.param(gzip.compress(SARIF) + b"trailing", id="trailing-bytes"),
    ],
)
def test_broken_gzip_is_422(document) -> None:
    with pytest.raises(UploadInvalidField) as raised:
        _parse(build_body(document=document))
    assert raised.value.extensions == {"field": "sarif"}


def test_decompression_bomb_stops_at_the_limit_without_inflating_it_all(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bomb = gzip.compress(b'{"a":"' + b"0" * (32 * 1024 * 1024) + b'"}')
    produced: list[int] = []
    original = mp.DocumentSink._consume

    def spy(self, data):
        produced.append(len(data))
        original(self, data)

    monkeypatch.setattr(mp.DocumentSink, "_consume", spy)

    with pytest.raises(UploadPayloadTooLarge) as raised:
        _parse(build_body(document=bomb), limit=256 * 1024)

    assert raised.value.extensions == {
        "limit_name": "document_bytes",
        "limit_bytes": 256 * 1024,
    }
    assert max(produced) <= mp.CHUNK_BYTES
    assert sum(produced) <= 256 * 1024 + mp.CHUNK_BYTES


@pytest.mark.parametrize("size", [mp.CHUNK_BYTES - 1, mp.CHUNK_BYTES, 3 * mp.CHUNK_BYTES])
def test_output_held_inside_zlib_is_not_lost(size) -> None:
    # Compresses so well that one input slice yields many output steps, and
    # lands on and around exact multiples of the step.
    document = b'{"a":"' + b"0" * (size - 8) + b'"}'
    upload = _parse(build_body(document=gzip.compress(document)), limit=4 * mp.CHUNK_BYTES)

    assert upload.document.size == size
    assert _stored(upload) == document


def test_document_exactly_at_the_limit_passes_and_one_more_byte_does_not() -> None:
    _parse(build_body(), limit=len(SARIF))
    with pytest.raises(UploadPayloadTooLarge):
        _parse(build_body(), limit=len(SARIF) - 1)


def test_too_many_gzip_members_is_refused() -> None:
    members = gzip.compress(b"{}") + gzip.compress(b"") * mp.MAX_GZIP_MEMBERS
    with pytest.raises(UploadInvalidField):
        _parse(build_body(document=members))


# ---------------------------------------------------------------------------
# Document: byte-level checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chunk", [1, None])
@pytest.mark.parametrize(
    "document",
    [b"{}", b"\xef\xbb\xbf{}", b"\xef\xbb\xbf \r\n\t{}", b"  \n{}"],
)
def test_object_after_bom_and_whitespace(document, chunk) -> None:
    upload = _parse(build_body(document=document), chunk=chunk)

    # The BOM stays: the hash is over the bytes as received.
    assert _stored(upload) == document


@pytest.mark.parametrize(
    "document",
    [b"", b" ", b"[]", b'"{"', b"\xef\xbb{}", b" \xef\xbb\xbf{}", b"x{}", b"\xff\xfe{\x00"],
)
def test_not_a_json_object(document) -> None:
    with pytest.raises(UploadNotJsonObject):
        _parse(build_body(document=document))


def _nested(depth: int) -> bytes:
    return b'{"a":' + b"[" * (depth - 1) + b"]" * (depth - 1) + b"}"


def test_nesting_limit_is_64() -> None:
    _parse(build_body(document=_nested(64)))
    with pytest.raises(UploadNestingTooDeep):
        _parse(build_body(document=_nested(65)))


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, None])
def test_brackets_inside_strings_do_not_count(chunk) -> None:
    text = "[{" * 100 + '"' + "\\" + "[" * 100
    document = json.dumps({"a": text, "b\\": "\\", "c": ['\\"[[']}).encode()

    _parse(build_body(document=document), chunk=chunk)


def _reference_max_depth(raw: bytes) -> int:
    depth = highest = 0
    in_string = escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in b"{[":
            depth += 1
            highest = max(highest, depth)
        elif byte in b"}]":
            depth -= 1
    return highest


def test_scanner_agrees_with_a_byte_by_byte_reading_at_any_chunking() -> None:
    rng = random.Random(20261129)

    def value(level: int) -> object:
        if level > 9 or rng.random() < 0.3:
            return "".join(rng.choice('\\"[]{}a\n') for _ in range(rng.randint(0, 8)))
        if rng.random() < 0.5:
            return [value(level + 1) for _ in range(rng.randint(1, 3))]
        return {str(value(99)): value(level + 1) for _ in range(rng.randint(1, 3))}

    for _ in range(300):
        raw = json.dumps({"r": value(0)}).encode()
        expected = _reference_max_depth(raw)
        for limit, refused in ((expected, False), (expected - 1, True)):
            scanner = mp.NestingScanner(max_depth=limit)
            position = 0
            try:
                while position < len(raw):
                    step = rng.randint(1, 11)
                    scanner.feed(raw[position : position + step])
                    position += step
                raised = False
            except UploadNestingTooDeep:
                raised = True
            assert raised is refused, (raw, expected, limit)


def test_nesting_across_chunks_is_added_up() -> None:
    scanner = mp.NestingScanner(max_depth=64)
    scanner.feed(b"[" * 40)
    with pytest.raises(UploadNestingTooDeep):
        scanner.feed(b"[" * 40)


def test_no_json_parsing_happens() -> None:
    """Invalid JSON that passes the byte checks is the normalizer's business."""
    _parse(build_body(document=b"{not json at all"))


# ---------------------------------------------------------------------------
# Multipart rules
# ---------------------------------------------------------------------------


class _Tripwire(Exception):
    pass


def test_file_before_check_type_is_refused_before_a_file_byte_is_looked_at(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def trip(self, data):
        raise _Tripwire

    monkeypatch.setattr(mp.DocumentSink, "write", trip)
    body = file_part(SARIF) + field_part("check_type", "sast") + CLOSING

    with pytest.raises(UploadMultipartOrder):
        _parse(body)


@pytest.mark.parametrize("value", [""])
def test_empty_check_type_counts_as_not_sent(value) -> None:
    with pytest.raises(UploadMultipartOrder):
        _parse(build_body({"check_type": value}))


def test_bad_field_is_refused_before_a_file_byte_is_looked_at(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def trip(self, data):
        raise _Tripwire

    monkeypatch.setattr(mp.DocumentSink, "write", trip)

    with pytest.raises(UploadInvalidField):
        _parse(build_body({"check_type": "sast", "trigger": "merge_request"}))


def test_part_after_the_file_is_an_order_error() -> None:
    body = field_part("check_type", "sast") + file_part(SARIF) + field_part("ref", "x") + CLOSING
    with pytest.raises(UploadMultipartOrder):
        _parse(body)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            field_part("check_type", "sast") + file_part(SARIF) + file_part(SARIF) + CLOSING,
            id="second-sarif",
        ),
        pytest.param(
            field_part("check_type", "sast") + file_part(SARIF, name="other") + CLOSING,
            id="other-file-part",
        ),
        pytest.param(
            b"".join(field_part(f"x{i}", "1") for i in range(33)) + CLOSING,
            id="thirty-three-fields",
        ),
    ],
)
def test_too_many_parts(body) -> None:
    with pytest.raises(UploadTooManyParts):
        _parse(body)


def test_thirty_two_field_parts_pass() -> None:
    fields = [("check_type", "sast")] + [(f"x{i}", "1") for i in range(31)]
    assert len(_parse(build_body(fields)).ignored_fields) == 31


@pytest.mark.parametrize("name", ["ref", "future_field"])
def test_duplicate_field(name) -> None:
    with pytest.raises(UploadDuplicateField) as raised:
        _parse(build_body([("check_type", "sast"), (name, "a"), (name, "")]))
    assert raised.value.extensions == ({"field": name} if name in KNOWN_FIELDS else {})


def test_unknown_fields_are_listed_and_not_used() -> None:
    upload = _parse(
        build_body([("check_type", "sast"), ("scan_scope", "full"), ("Trigger", "push")])
    )

    assert upload.ignored_fields == ("scan_scope", "Trigger")
    assert upload.fields.trigger == "other"


def test_field_part_size_limit_is_4096_bytes() -> None:
    _parse(build_body({"check_type": "sast", "future": "x" * 4096}))
    with pytest.raises(UploadPayloadTooLarge) as raised:
        _parse(build_body({"check_type": "sast", "future": "x" * 4097}), chunk=100)
    assert raised.value.extensions == {"limit_name": "field_bytes", "limit_bytes": 4096}


def test_missing_file_part() -> None:
    with pytest.raises(UploadInvalidField) as raised:
        _parse(field_part("check_type", "sast") + CLOSING)
    assert raised.value.extensions == {"field": "sarif"}


def test_missing_check_type_without_a_file() -> None:
    with pytest.raises(UploadInvalidField) as raised:
        _parse(field_part("ref", "main") + CLOSING)
    assert raised.value.extensions == {"field": "check_type"}


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(build_body()[: -len(CLOSING)], id="no-closing-boundary"),
        pytest.param(build_body()[:60], id="cut-in-headers"),
        pytest.param(b"", id="empty"),
        pytest.param(b"not multipart at all", id="no-boundary"),
        pytest.param(f"--{BOUNDARY}\r\n\r\nx\r\n".encode() + CLOSING, id="no-disposition"),
        pytest.param(
            f"--{BOUNDARY}\r\nContent-Disposition: form-data\r\n\r\nx\r\n".encode() + CLOSING,
            id="no-name",
        ),
        pytest.param(field_part("a\x01b", "1") + CLOSING, id="control-char-in-name"),
        pytest.param(
            f"--{BOUNDARY}\r\nX: ".encode() + b"y" * 20000 + b"\r\n\r\n" + CLOSING,
            id="oversized-header",
        ),
        pytest.param(
            f"--{BOUNDARY}\r\n".encode() + b"X-A: 1\r\nX-B: 1\r\n" * 20 + b"\r\n" + CLOSING,
            id="header-flood",
        ),
    ],
)
def test_malformed_multipart_is_422(body) -> None:
    with pytest.raises(UploadInvalidField):
        _parse(body)


def test_every_refusal_is_a_client_error() -> None:
    for cls in SecurityCheckUploadError.__subclasses__():
        assert 400 <= cls.status_code < 500 or cls.status_code == 503, cls


# ---------------------------------------------------------------------------
# Field rules
# ---------------------------------------------------------------------------


def _fields(**values: str):
    return validate_upload_fields({"check_type": "sast", **values})


def test_defaults() -> None:
    fields = _fields(ref="", run_key="", trigger="")

    assert (fields.trigger, fields.reported_outcome, fields.scan_target) == (
        "other",
        "unknown",
        "",
    )
    assert (fields.ref, fields.run_key, fields.scan_target_raw) == (None, None, None)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("check_type", "SAST"),
        ("check_type", " sast"),
        ("check_type", "lint"),
        ("trigger", "merge_request"),
        ("trigger", "Push"),
        ("reported_outcome", "success"),
        ("commit_sha", "abc123"),
        ("commit_sha", "g" * 40),
        ("commit_sha", "a" * 41),
        ("executed_at", "2026-11-29T10:00:00"),
        ("executed_at", "2026-11-29"),
        ("executed_at", "2026-13-29T10:00:00Z"),
        ("executed_at", "0001-01-01T00:00:00+14:00"),
        ("executed_at", "1700000000"),
        ("run_key", "a\tb"),
        ("run_key", "k" * 256),
        ("ref", "r" * 256),
        ("scan_target", "t" * 256),
        ("scan_target", "a\x00b"),
        ("ci_run_url", "http://ci.example.com/1"),
        ("ci_run_url", "javascript:alert(1)"),
        ("ci_run_url", "https://user:pw@ci.example.com/1"),
        ("ci_run_url", "https://token@ci.example.com/1"),
        ("ci_run_url", "https://@ci.example.com/1"),
        ("ci_run_url", "https://evil.example\\@ci.example.com/"),
        ("ci_run_url", "https://ci.example.com/a b"),
        ("ci_run_url", "https:///path"),
        ("ci_run_url", "https://ci.example.com:abc/"),
        ("ci_run_url", "https://[::1/"),
        ("ci_run_url", "https://ci.example.com/" + "a" * 2048),
    ],
)
def test_bad_field_values_name_the_field(name, value) -> None:
    with pytest.raises(UploadInvalidField) as raised:
        _fields(**{name: value})
    assert raised.value.extensions == {"field": name}
    if "example" in value:
        assert value not in raised.value.detail


def test_non_utf8_field_is_refused() -> None:
    body = field_part("check_type", "sast") + field_part("ref", b"\xff\xfe") + CLOSING
    with pytest.raises(UploadInvalidField) as raised:
        _parse(body)
    assert raised.value.extensions == {"field": "ref"}


def test_normalizations() -> None:
    fields = _fields(
        commit_sha="ABCDEF" + "0" * 34,
        executed_at="2026-11-29T19:00:00.123456789+09:00",
        run_key="  build-7  ",
        ref="refs/heads/main",
        ci_run_url="https://ci.example.com:8443/run/1?x=@y",
    )

    assert fields.commit_sha == "abcdef" + "0" * 34
    assert fields.executed_at == datetime(2026, 11, 29, 10, 0, 0, 123456, tzinfo=UTC)
    assert fields.run_key == "build-7"
    assert fields.ref == "main"
    assert fields.ci_run_url == "https://ci.example.com:8443/run/1?x=@y"


@pytest.mark.parametrize(
    ("check_type", "raw", "expected"),
    [
        ("sast", "  ./apps\\api//src/  ", "apps/api/src"),
        ("sast", "././x", "x"),
        ("sast", "Apps/API:v1", "Apps/API:v1"),
        ("sca", "poetry.lock", "poetry.lock"),
        ("container", "org/app:1.2", "docker.io/org/app"),
        ("container", "docker.io/org/app", "docker.io/org/app"),
        ("container", "Docker.IO/org/app", "docker.io/org/app"),
        ("container", "nginx", "docker.io/library/nginx"),
        ("container", "nginx:1.27@sha256:" + "a" * 64, "docker.io/library/nginx"),
        ("container", "GHCR.io/Org/App:latest", "ghcr.io/Org/App"),
        ("container", "ghcr.io/app", "ghcr.io/app"),
        ("container", "localhost:5000/app:2", "localhost:5000/app"),
        ("container", "localhost/app", "localhost/app"),
        ("container", "   ", ""),
    ],
)
def test_scan_target_normalization(check_type, raw, expected) -> None:
    normalized = validate_upload_fields({"check_type": check_type, "scan_target": raw}).scan_target

    assert normalized == expected
    assert normalize_scan_target(normalized, check_type=check_type) == expected


def test_scan_target_keeps_the_received_value() -> None:
    fields = _fields(scan_target="./a/")
    assert (fields.scan_target, fields.scan_target_raw) == ("a", "./a/")


# ---------------------------------------------------------------------------
# Not published yet
# ---------------------------------------------------------------------------


def test_the_upload_route_is_not_registered_in_the_application() -> None:
    """The processing step registers it. Until then nothing would process a run."""
    from fastapi.routing import APIRoute

    from main import app

    paths = [route.path for route in app.routes if isinstance(route, APIRoute)]
    assert len(paths) > 50, "the route table was not read"
    assert [p for p in paths if "security-check" in p] == []
    assert [p for p in app.openapi()["paths"] if "security-check" in p] == []


def test_the_router_declares_no_body_parameter() -> None:
    """A ``Form``/``File``/``Body`` parameter makes FastAPI read the body
    before any dependency, which would put authentication after the upload."""
    from fastapi.routing import APIRoute

    from api.v1.security_checks import router

    routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert {(route.path, tuple(sorted(route.methods))) for route in routes} == {
        ("/v1/projects/{project_id}/security-checks/sarif", ("POST",)),
        ("/v1/security-check-runs/{run_id}", ("GET",)),
    }
    assert len(routes) == len(router.routes)
    assert all(route.body_field is None for route in routes)


def test_the_router_is_not_registered_in_the_application_yet() -> None:
    """The processing queue has no consumer until the wiring step."""
    import main

    paths = {getattr(route, "path", "") for route in main.app.routes}
    assert not any("security-check" in path for path in paths)


def test_zlib_writes_a_stable_header() -> None:
    deflater = zlib.compressobj(level=6, wbits=31)
    assert (deflater.compress(b"x") + deflater.flush())[4:8] == b"\0\0\0\0"
