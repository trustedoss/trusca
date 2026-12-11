# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The SARIF upload API reference (EN and KO) states what the code does."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from core import config
from integrations.sarif.normalizer import NormalizerLimits
from models.security_check_vocab import (
    BASELINE_INELIGIBLE_REASON_VALUES,
    CHECK_TYPE_VALUES,
    PROCESSING_STATUS_VALUES,
    REPORTED_OUTCOME_VALUES,
    TRIGGER_VALUES,
)
from schemas.security_check import SecurityCheckRunRead, SecurityCheckUploadAccepted
from services import security_check_errors as errors
from services import security_check_multipart as multipart
from services.security_check_fields import FILE_PART_NAME, KNOWN_FIELDS

_ROOT = Path(__file__).resolve().parents[4]
_PAGES = (
    "docs-site/docs/reference/sarif-upload-api.md",
    "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/reference/sarif-upload-api.md",
)


def _section(text: str, anchor: str) -> str:
    start = text.index("{#" + anchor + "}")
    end = text.find("\n## ", start)
    return text[start : end if end != -1 else len(text)]


def _rows(section: str) -> list[list[str]]:
    lines = [line for line in section.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


def _code(text: str) -> set[str]:
    # Fenced blocks first: their backticks would pair with the inline ones.
    return set(re.findall(r"`([^`\n]+)`", re.sub(r"```.*?```", "", text, flags=re.DOTALL)))


@pytest.fixture(params=_PAGES, ids=("en", "ko"))
def page(request: pytest.FixtureRequest) -> str:
    return (_ROOT / str(request.param)).read_text(encoding="utf-8")


def test_fields_and_their_values(page: str) -> None:
    section = _section(page, "request")
    rows = {row[0].strip("`"): row for row in _rows(section)}
    assert set(rows) == KNOWN_FIELDS | {FILE_PART_NAME}
    assert _code(rows["check_type"][2]) == set(CHECK_TYPE_VALUES)
    assert _code(rows["trigger"][2]) == set(TRIGGER_VALUES)
    assert _code(rows["reported_outcome"][2]) == set(REPORTED_OUTCOME_VALUES)
    media = {value.decode() for value in multipart.ALLOWED_FILE_MEDIA_TYPES}
    assert {value for value in _code(section) if value.startswith("application/")} == media


def test_limits(page: str) -> None:
    limits = NormalizerLimits()
    mib = 1024 * 1024
    expected = [
        (config.security_check_upload_max_bytes() // mib,),
        (config.security_check_document_max_bytes() // mib,),
        (multipart.MAX_FIELD_PARTS,),
        (multipart.MAX_FIELD_BYTES // 1024,),
        (multipart.MAX_NESTING_DEPTH,),
        (limits.max_sarif_runs,),
        (limits.max_stored_results_per_run, limits.max_stored_results_per_document),
        (int(config.security_check_upload_rate_limit().split("/")[0]),),
        (config.security_check_max_inflight_per_principal(),),
        (config.security_check_max_inflight_per_process(),),
        (config.security_check_max_pending_runs_per_project(),),
        (
            int(config.security_check_upload_deadline_seconds()),
            int(config.security_check_upload_idle_timeout_seconds()),
        ),
    ]
    found = [
        tuple(int(number.replace(",", "")) for number in re.findall(r"\d[\d,]*", row[1]))
        for row in _rows(_section(page, "limits"))
    ]
    assert found == expected


def test_problem_types(page: str) -> None:
    documented = {
        (int(row[1]), row[3].strip("`"))
        for row in _rows(_section(page, "errors"))
        if row[3].strip("`") != errors.ABOUT_BLANK
    }
    implemented = {
        (value.status_code, value.type_uri.removeprefix(errors.PROBLEM_BASE))
        for value in vars(errors).values()
        if isinstance(value, type)
        and issubclass(value, errors.SecurityCheckUploadError)
        and value.type_uri != errors.ABOUT_BLANK
    }
    assert documented == implemented
    assert errors.PROBLEM_BASE in page


def test_response_fields_statuses_and_reason_codes(page: str) -> None:
    responses = _section(page, "responses")
    example = set(re.findall(r'^  "(\w+)":', responses, re.MULTILINE))
    assert example == set(SecurityCheckUploadAccepted.model_fields)
    added = set(SecurityCheckRunRead.model_fields) - set(SecurityCheckUploadAccepted.model_fields)
    assert added <= _code(responses)
    assert set(PROCESSING_STATUS_VALUES) <= _code(responses)
    assert set(BASELINE_INELIGIBLE_REASON_VALUES) <= _code(_section(page, "evidence-runs"))
