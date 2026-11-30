# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 TRUSCA contributors
"""The one exception type this package raises.

``security_check_runs.processing_error`` is free text shown to the user and
neither the upload contract nor the plan defines a closed vocabulary for it, so
the codes below are internal to this package. ``message`` is safe to store in
that column and to log: it never quotes document content, except tool names
(the plan requires them when one document mixes tools), which are stripped of
control characters and length capped before they get here.
"""

from __future__ import annotations

ERROR_CODES: tuple[str, ...] = (
    "invalid_argument",
    "invalid_encoding",
    "invalid_json",
    "not_json_object",
    "nesting_too_deep",
    "resource_limit",
    "unsupported_version",
    "invalid_structure",
    "too_many_runs",
    "tool_name_missing",
    "multiple_tool_families",
    "scan_target_too_long",
    "scan_target_userinfo",
    "internal_error",
    # The cleaned copy of a normalized document could not be made.
    "cleaned_copy_failed",
)


class SarifError(ValueError):
    """A document (or ``scan_target``) that cannot be normalized."""

    def __init__(self, code: str, message: str) -> None:
        assert code in ERROR_CODES, code
        super().__init__(message)
        self.code = code
        self.message = message


__all__ = ["ERROR_CODES", "SarifError"]
