# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""SARIF normalization for ``security_check`` uploads (upload contract v1).

Pure functions: no database, network, filesystem or logging.
"""

from .catalog import tool_versions_match
from .errors import ERROR_CODES, SarifError
from .fingerprint import FINGERPRINT_VERSION, portal_package_fingerprint
from .normalizer import (
    NORMALIZER_VERSION,
    REASON_PROCESSING_FAILED,
    NormalizerLimits,
    normalize_sarif,
)
from .records import NormalizedDocument, NormalizedResult, RunSummary
from .targets import bound_scan_target_raw, normalize_scan_target, normalize_tool_family
from .uris import normalize_dast_url

__all__ = [
    "ERROR_CODES",
    "FINGERPRINT_VERSION",
    "NORMALIZER_VERSION",
    "REASON_PROCESSING_FAILED",
    "NormalizedDocument",
    "NormalizedResult",
    "NormalizerLimits",
    "RunSummary",
    "SarifError",
    "bound_scan_target_raw",
    "normalize_dast_url",
    "normalize_sarif",
    "normalize_scan_target",
    "normalize_tool_family",
    "tool_versions_match",
    "portal_package_fingerprint",
]
