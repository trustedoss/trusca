# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The field names the web app uploads match the ones the API reads.

A multipart field name is a vocabulary kept in two places. The restore upload
sent ``file`` while the route required ``archive``, so it always answered 422,
and neither side's own tests could see it.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from main import app

FRONTEND_SRC = Path(__file__).resolve().parents[3] / "frontend" / "src"

#: Frontend file that builds a ``FormData`` -> the route it posts to.
UPLOADS = {
    "features/admin/api/adminBackupsApi.ts": "/v1/admin/backup/restore",
    "features/projects/api/vexApi.ts": "/v1/projects/{project_id}/vex/import",
    "lib/sourceArchiveApi.ts": "/v1/projects/{project_id}/source-archive",
    "lib/projectsApi.ts": "/v1/projects/{project_id}/sbom-ingest",
}


def _form_schema(path: str) -> dict[str, Any]:
    document = app.openapi()
    schema = document["paths"][path]["post"]["requestBody"]["content"]["multipart/form-data"][
        "schema"
    ]
    if "$ref" in schema:
        schema = document["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]
    found: dict[str, Any] = schema
    return found


def test_every_frontend_upload_is_listed() -> None:
    building = {
        str(path.relative_to(FRONTEND_SRC))
        for path in FRONTEND_SRC.rglob("*.ts*")
        if "new FormData(" in path.read_text()
    }
    assert building == set(UPLOADS)


@pytest.mark.parametrize(("source", "route"), sorted(UPLOADS.items()))
def test_the_fields_sent_are_the_fields_read(source: str, route: str) -> None:
    sent = set(re.findall(r"\.append\(\s*\"(\w+)\"", (FRONTEND_SRC / source).read_text()))
    schema = _form_schema(route)
    assert set(schema.get("required", [])) <= sent <= set(schema["properties"])
