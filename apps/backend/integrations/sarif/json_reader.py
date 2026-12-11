# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Read a SARIF document one result at a time, with bounded work.

The processing flow asks for results to be read one by one, so that the object
tree of a large document is never built at once. The standard library has no
streaming parser, so this module walks the three levels that matter (the top
object, the ``runs`` array and each ``results`` array) and hands everything
below them to :meth:`json.JSONDecoder.raw_decode`. The decoded text itself is
held in memory; it is bounded by the document size limit.

:func:`check_structure_budget` runs first. It bounds the nesting depth (so the C
decoder cannot recurse too far) and the number of containers and separators (so
a small document of millions of tiny values cannot turn into gigabytes of
Python objects).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Generator, Iterator

from .errors import SarifError

# A string (closing quote optional, so an unterminated one is consumed in a
# single pass instead of being rescanned from every later quote) or a
# structural character. The quantifiers are possessive (Python 3.11+): with
# greedy ones the engine keeps a backtracking state per escape sequence, and a
# string full of escapes then costs dozens of times its size in memory. Nothing
# here ever needs to backtrack.
_TOKEN = re.compile(r'"[^"\\]*+(?:\\.[^"\\]*+)*+"?|[\[\]{},]', re.DOTALL)
_WHITESPACE = re.compile(r"[ \t\n\r]*")


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not valid JSON")


_DECODER = json.JSONDecoder(parse_constant=_reject_constant)


def check_structure_budget(text: str, *, max_depth: int, max_nodes: int) -> None:
    """Reject documents that nest too deeply or hold too many values."""
    depth = 0
    nodes = 0
    for match in _TOKEN.finditer(text):
        char = text[match.start()]
        if char == '"':
            continue
        if char in "]}":
            depth -= 1
            continue
        nodes += 1
        if nodes > max_nodes:
            raise SarifError("resource_limit", "The document holds too many JSON values.")
        if char != ",":
            depth += 1
            if depth > max_depth:
                raise SarifError(
                    "nesting_too_deep", f"JSON nesting is deeper than {max_depth} levels."
                )


def _invalid() -> SarifError:
    return SarifError("invalid_json", "The document is not valid JSON.")


def skip_ws(text: str, pos: int) -> int:
    match = _WHITESPACE.match(text, pos)
    assert match is not None  # the pattern also matches the empty string
    return match.end()


def decode_value(text: str, pos: int) -> tuple[object, int]:
    """Decode the value starting at ``pos`` (after optional whitespace)."""
    try:
        value, end = _DECODER.raw_decode(text, skip_ws(text, pos))
    except (ValueError, RecursionError):
        # ValueError covers JSONDecodeError, rejected constants and integers
        # longer than the interpreter's digit limit.
        raise _invalid() from None
    return value, end


def peek(text: str, pos: int) -> str:
    pos = skip_ws(text, pos)
    return text[pos : pos + 1]


def _walk_container(text: str, pos: int, opening: str, closing: str) -> Generator[int, int, None]:
    """Yield the position of each member; the caller sends back where it ended.

    The last value yielded is negative: minus the end of the container.
    """
    pos = skip_ws(text, pos)
    if text[pos : pos + 1] != opening:
        raise _invalid()
    pos = skip_ws(text, pos + 1)
    if text[pos : pos + 1] == closing:
        yield -(pos + 1)
        return
    while True:
        end = yield pos
        assert end is not None
        end = skip_ws(text, end)
        separator = text[end : end + 1]
        if separator == closing:
            yield -(end + 1)
            return
        if separator != ",":
            raise _invalid()
        pos = skip_ws(text, end + 1)
        if text[pos : pos + 1] == closing:
            raise _invalid()


def walk_array(text: str, pos: int, element: Callable[[int], int]) -> int:
    """Call ``element(position)`` per array member and return the end position.

    ``element`` returns the position just after the member it consumed.
    """
    walker = _walk_container(text, pos, "[", "]")
    current = next(walker)
    while current >= 0:
        current = walker.send(element(current))
    return -current


def walk_object(text: str, pos: int, member: Callable[[str, int], int]) -> int:
    """Call ``member(key, value_position)`` per member and return the end."""
    walker = _walk_container(text, pos, "{", "}")
    current = next(walker)
    while current >= 0:
        if text[current : current + 1] != '"':
            raise _invalid()
        key, after_key = decode_value(text, current)
        assert isinstance(key, str)
        colon = skip_ws(text, after_key)
        if text[colon : colon + 1] != ":":
            raise _invalid()
        current = walker.send(member(key, skip_ws(text, colon + 1)))
    return -current


def iter_array(text: str, pos: int) -> Iterator[object]:
    """Decode the array at ``pos`` lazily. The array must already be valid."""
    pos = skip_ws(text, skip_ws(text, pos) + 1)
    if text[pos : pos + 1] == "]":
        return
    while True:
        value, end = decode_value(text, pos)
        yield value
        end = skip_ws(text, end)
        if text[end : end + 1] != ",":
            return
        pos = end + 1


__all__ = [
    "check_structure_budget",
    "decode_value",
    "iter_array",
    "peek",
    "skip_ws",
    "walk_array",
    "walk_object",
]
