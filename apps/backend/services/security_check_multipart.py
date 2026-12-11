# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Streaming parser for the SARIF upload body (upload contract 2.1 to 2.4).

The route declares no ``Form`` or ``File`` parameter. FastAPI reads and spools
the whole body for such a parameter BEFORE it resolves dependencies, so an
unauthenticated caller could make the server receive any amount of data. This
module is fed the raw body chunk by chunk, after authentication,
authorization and the rate limit have passed.

What it does while streaming, without ever parsing the document:

* part order, counts, duplicate names and the size of each field part;
* all field values, checked when the file part's headers arrive and before a
  byte of the file is looked at;
* gzip detection by magic number and bounded decompression;
* ``document_sha256`` and ``document_bytes`` over the decompressed bytes;
* "first non-space byte is ``{``" and a nesting depth limit, on bytes;
* recompression into the gzip stream that is stored for the normalizer.

Memory is bounded: the document is never held decompressed. What accumulates
is the recompressed copy, whose size follows the (capped) request size or, for
highly compressible input, shrinks further.

Nothing here touches the database or the filesystem. ``feed`` and ``finish``
are CPU bound; the caller runs them off the event loop.
"""

from __future__ import annotations

import hashlib
import re
import zlib
from dataclasses import dataclass
from itertools import accumulate

from python_multipart.exceptions import FormParserError
from python_multipart.multipart import MultipartParser, parse_options_header

from services.security_check_errors import (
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
    FILE_PART_NAME,
    KNOWN_FIELDS,
    UploadFields,
    has_control_characters,
    validate_upload_fields,
)

MAX_FIELD_PARTS = 32
MAX_FIELD_BYTES = 4096
MAX_NESTING_DEPTH = 64

#: A gzip stream may be several members glued together. Real tools write one
#: (block-compressing ones about one per 64 KiB, so about 1,000 at the
#: document cap). Without a ceiling, hundreds of thousands of empty members
#: cost quadratic time in leftover-byte copying.
MAX_GZIP_MEMBERS = 2048

#: Media types the file part may declare. It may also declare none.
ALLOWED_FILE_MEDIA_TYPES: frozenset[bytes] = frozenset(
    {
        b"application/sarif+json",
        b"application/json",
        b"application/gzip",
        b"application/x-gzip",
        b"application/octet-stream",
    }
)

#: Largest slice handed to the multipart parser or the decompressor at once.
CHUNK_BYTES = 64 * 1024

_GZIP_MAGIC = b"\x1f\x8b"
_UTF8_BOM = b"\xef\xbb\xbf"
_JSON_WHITESPACE = b" \t\r\n"

_ESCAPE_PAIR = re.compile(rb"\\.", re.DOTALL)
_NOT_BRACKETS = bytes(b for b in range(256) if b not in b"{}[]")
_BRACKET_STEP = {ord("{"): 1, ord("["): 1, ord("}"): -1, ord("]"): -1}


class NestingScanner:
    """Track JSON bracket depth over a byte stream, ignoring string contents.

    All the per-byte work happens in C (regular expression, ``split``,
    ``translate``, ``accumulate``): a pure Python loop over a 64 MiB document
    would hold a worker for seconds.

    On input that is not JSON the count may be wrong. That is acceptable: such
    a document fails at its first syntax error in the normalizer's parser,
    which is before any nesting this scan could have missed.
    """

    def __init__(self, max_depth: int = MAX_NESTING_DEPTH) -> None:
        self.max_depth = max_depth
        self.depth = 0
        self._in_string = False
        self._escaped = False

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        if self._escaped:
            chunk = chunk[1:]
            self._escaped = False
        # Removing every escape pair leaves only quotes that open or close a
        # string. A backslash left at the very end escapes the next chunk.
        chunk = _ESCAPE_PAIR.sub(b"", chunk)
        if chunk.endswith(b"\\"):
            chunk = chunk[:-1]
            self._escaped = True
        pieces = chunk.split(b'"')
        outside = pieces[1 if self._in_string else 0 :: 2]
        if (len(pieces) - 1) % 2:
            self._in_string = not self._in_string
        brackets = b"".join(outside).translate(None, delete=_NOT_BRACKETS)
        if not brackets:
            return
        levels = list(accumulate(map(_BRACKET_STEP.__getitem__, brackets), initial=self.depth))
        if max(levels) > self.max_depth:
            raise UploadNestingTooDeep(f"the document nests deeper than {self.max_depth} levels")
        self.depth = max(levels[-1], 0)


@dataclass(frozen=True)
class DocumentDigest:
    """The received document. ``compressed`` is what gets stored."""

    sha256: str
    size: int
    #: Handed over by the sink, which lets go of it: not copied.
    compressed: bytes | bytearray


class DocumentSink:
    """Consume the file part's bytes: decompress, bound, hash, check, repack."""

    def __init__(self, max_document_bytes: int) -> None:
        self._max_bytes = max_document_bytes
        self._head = b""
        self._mode: str | None = None
        self._inflater: zlib._Decompress | None = None
        self._members = 0
        self._size = 0
        self._hash = hashlib.sha256()
        self._bom_candidate = b""
        self._past_bom = False
        self._seen_object_start = False
        self._scanner = NestingScanner()
        # wbits 31: gzip container. zlib writes a zero mtime, so the stored
        # bytes depend only on the document.
        self._deflater = zlib.compressobj(level=6, wbits=31)
        self._stored = bytearray()

    def write(self, data: bytes) -> None:
        if self._mode is None:
            self._head += data
            if len(self._head) < len(_GZIP_MAGIC):
                return
            data, self._head = self._head, b""
            # Content decides, whatever the part declared.
            self._mode = "gzip" if data.startswith(_GZIP_MAGIC) else "plain"
        if self._mode == "gzip":
            for start in range(0, len(data), CHUNK_BYTES):
                self._inflate(data[start : start + CHUNK_BYTES])
        else:
            self._consume(data)

    def _inflate(self, data: bytes) -> None:
        # ``pending``: the last step filled its output budget, so zlib may hold
        # more output even though it took all the input.
        pending = False
        try:
            while data or pending:
                if self._inflater is None:
                    self._members += 1
                    if self._members > MAX_GZIP_MEMBERS:
                        raise UploadInvalidField(
                            "the compressed file has too many gzip members",
                            field=FILE_PART_NAME,
                        )
                    self._inflater = zlib.decompressobj(wbits=31)
                inflater = self._inflater
                # max_length bounds each step, so a bomb is stopped as soon as
                # the running total crosses the limit.
                produced = inflater.decompress(data, CHUNK_BYTES)
                self._consume(produced)
                if inflater.eof:
                    data, pending = inflater.unused_data, False
                    self._inflater = None
                else:
                    data = inflater.unconsumed_tail
                    pending = len(produced) == CHUNK_BYTES
        except zlib.error as exc:
            raise UploadInvalidField(
                "the file is not a valid gzip stream", field=FILE_PART_NAME
            ) from exc

    def _consume(self, data: bytes) -> None:
        if not data:
            return
        self._size += len(data)
        if self._size > self._max_bytes:
            raise UploadPayloadTooLarge("document_bytes", self._max_bytes)
        self._hash.update(data)
        self._stored += self._deflater.compress(data)
        self._inspect(data)

    def _inspect(self, data: bytes) -> None:
        if not self._past_bom:
            self._bom_candidate += data
            if len(self._bom_candidate) < len(_UTF8_BOM) and _UTF8_BOM.startswith(
                self._bom_candidate
            ):
                return
            data = self._bom_candidate.removeprefix(_UTF8_BOM)
            self._bom_candidate = b""
            self._past_bom = True
        if not self._seen_object_start:
            data = data.lstrip(_JSON_WHITESPACE)
            if not data:
                return
            if not data.startswith(b"{"):
                raise UploadNotJsonObject("the document is not a JSON object")
            self._seen_object_start = True
        self._scanner.feed(data)

    def finish(self) -> DocumentDigest:
        if self._mode is None:
            self._mode = "plain"
            self._consume(self._head)
        if self._mode == "gzip" and self._inflater is not None:
            raise UploadInvalidField("the gzip stream is truncated", field=FILE_PART_NAME)
        if not self._seen_object_start:
            raise UploadNotJsonObject("the document is not a JSON object")
        self._stored += self._deflater.flush()
        stored, self._stored = self._stored, bytearray()
        return DocumentDigest(sha256=self._hash.hexdigest(), size=self._size, compressed=stored)


@dataclass(frozen=True)
class ParsedUpload:
    fields: UploadFields
    document: DocumentDigest
    ignored_fields: tuple[str, ...]


def boundary_from_content_type(content_type: str | None) -> bytes:
    """The multipart boundary, or 415 when the request is not form data."""
    media_type, options = parse_options_header(content_type or "")
    boundary = options.get(b"boundary", b"")
    if media_type.lower() != b"multipart/form-data" or not boundary or len(boundary) > 200:
        raise UploadUnsupportedMediaType("the request must be multipart/form-data")
    return boundary


def _framing_error() -> UploadInvalidField:
    return UploadInvalidField("the multipart body is malformed or incomplete")


class SarifUploadParser:
    """Push parser. Call :meth:`feed` with body chunks, then :meth:`finish`.

    Every refusal is raised from the call that delivered the offending bytes,
    so the caller stops reading at that point.
    """

    def __init__(self, boundary: bytes, *, max_document_bytes: int) -> None:
        self._max_document_bytes = max_document_bytes
        self._seen_names: set[str] = set()
        self._values: dict[str, str] = {}
        self._ignored: list[str] = []
        self._field_parts = 0

        self._headers: dict[bytes, bytes] = {}
        self._header_name = bytearray()
        self._header_value = bytearray()
        self._part_name: str | None = None
        self._field_buffer = bytearray()

        self._sink: DocumentSink | None = None
        self._in_file = False
        self._fields: UploadFields | None = None
        self._ended = False

        try:
            self._parser = MultipartParser(
                boundary,
                {
                    "on_part_begin": self._on_part_begin,
                    "on_header_field": self._on_header_field,
                    "on_header_value": self._on_header_value,
                    "on_header_end": self._on_header_end,
                    "on_headers_finished": self._on_headers_finished,
                    "on_part_data": self._on_part_data,
                    "on_part_end": self._on_part_end,
                    "on_end": self._on_end,
                },
            )
        except FormParserError as exc:
            raise UploadUnsupportedMediaType("the multipart boundary is not usable") from exc

    # -- public ---------------------------------------------------------

    def feed(self, data: bytes) -> None:
        try:
            for start in range(0, len(data), CHUNK_BYTES):
                self._parser.write(data[start : start + CHUNK_BYTES])
        except FormParserError as exc:
            raise _framing_error() from exc

    def finish(self) -> ParsedUpload:
        if not self._ended:
            raise _framing_error()
        if self._sink is None or self._fields is None:
            # No file part: report the first thing that is wrong with the fields.
            validate_upload_fields(self._values)
            raise UploadInvalidField("the sarif file part is required", field=FILE_PART_NAME)
        return ParsedUpload(
            fields=self._fields,
            document=self._sink.finish(),
            ignored_fields=tuple(self._ignored),
        )

    # -- parser callbacks ------------------------------------------------

    def _on_part_begin(self) -> None:
        self._headers = {}
        self._header_name = bytearray()
        self._header_value = bytearray()
        self._part_name = None
        self._field_buffer = bytearray()
        self._in_file = False

    def _on_header_field(self, data: bytes, start: int, end: int) -> None:
        self._header_name += data[start:end]

    def _on_header_value(self, data: bytes, start: int, end: int) -> None:
        self._header_value += data[start:end]

    def _on_header_end(self) -> None:
        name = bytes(self._header_name).lower()
        if name in self._headers:
            raise _framing_error()
        self._headers[name] = bytes(self._header_value)
        self._header_name = bytearray()
        self._header_value = bytearray()

    def _on_headers_finished(self) -> None:
        name = self._read_part_name()
        if self._sink is not None:
            if name == FILE_PART_NAME:
                raise UploadTooManyParts("only one file part is allowed")
            raise UploadMultipartOrder("the sarif file part must be the last part")

        disposition = self._headers[b"content-disposition"].decode("latin-1")
        has_filename = b"filename" in parse_options_header(disposition)[1]
        if name == FILE_PART_NAME:
            self._begin_file()
            return
        if has_filename:
            raise UploadTooManyParts("only the sarif part may be a file")

        self._field_parts += 1
        if self._field_parts > MAX_FIELD_PARTS:
            raise UploadTooManyParts(f"at most {MAX_FIELD_PARTS} field parts are allowed")
        if name in self._seen_names:
            raise UploadDuplicateField(field=name if name in KNOWN_FIELDS else None)
        self._seen_names.add(name)
        self._part_name = name

    def _read_part_name(self) -> str:
        raw = self._headers.get(b"content-disposition")
        if raw is None:
            raise _framing_error()
        disposition, options = parse_options_header(raw.decode("latin-1"))
        encoded = options.get(b"name")
        if disposition.lower() != b"form-data" or not encoded:
            raise _framing_error()
        try:
            name = encoded.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _framing_error() from exc
        # Unknown names are echoed back in ``ignored_fields``.
        if has_control_characters(name):
            raise _framing_error()
        return name

    def _begin_file(self) -> None:
        declared = self._headers.get(b"content-type")
        if declared is not None:
            # The library lower-cases the type only when it has no parameters.
            media_type = parse_options_header(declared.decode("latin-1"))[0].lower()
            if media_type not in ALLOWED_FILE_MEDIA_TYPES:
                raise UploadUnsupportedMediaType(
                    "the file part declares a media type that is not accepted"
                )
        if not self._values.get("check_type"):
            raise UploadMultipartOrder("check_type must be sent before the sarif file part")
        # Every field is judged before the first byte of the file.
        self._fields = validate_upload_fields(self._values)
        self._sink = DocumentSink(self._max_document_bytes)
        self._in_file = True

    def _on_part_data(self, data: bytes, start: int, end: int) -> None:
        if self._in_file:
            assert self._sink is not None
            self._sink.write(bytes(data[start:end]))
            return
        if len(self._field_buffer) + (end - start) > MAX_FIELD_BYTES:
            raise UploadPayloadTooLarge("field_bytes", MAX_FIELD_BYTES)
        self._field_buffer += data[start:end]

    def _on_part_end(self) -> None:
        if self._in_file or self._part_name is None:
            return
        name = self._part_name
        if name not in KNOWN_FIELDS:
            self._ignored.append(name)
            return
        try:
            self._values[name] = bytes(self._field_buffer).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UploadInvalidField(f"{name} is not valid UTF-8", field=name) from exc

    def _on_end(self) -> None:
        self._ended = True


__all__ = [
    "ALLOWED_FILE_MEDIA_TYPES",
    "CHUNK_BYTES",
    "MAX_FIELD_BYTES",
    "MAX_FIELD_PARTS",
    "MAX_GZIP_MEMBERS",
    "MAX_NESTING_DEPTH",
    "DocumentDigest",
    "DocumentSink",
    "NestingScanner",
    "ParsedUpload",
    "SarifUploadParser",
    "boundary_from_content_type",
]
