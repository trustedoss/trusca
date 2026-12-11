# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Typed refusals of the security_check upload, one per problem type.

Status codes, ``type`` URIs and extension fields are the upload contract
(version 1, section 3.2). CI clients branch on ``status`` and ``type``;
``detail`` is for people and may change. ``detail`` never echoes a value the
caller sent.
"""

from __future__ import annotations

import uuid
from typing import Any

PROBLEM_BASE = "https://trustedoss.dev/problems/"
ABOUT_BLANK = "about:blank"


class SecurityCheckUploadError(Exception):
    """Base class. The router turns it into ``application/problem+json``."""

    status_code: int = 400
    title: str = "Security Check Upload Error"
    type_uri: str = ABOUT_BLANK

    def __init__(
        self,
        detail: str,
        *,
        extensions: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.detail = detail
        self.extensions: dict[str, Any] = dict(extensions or {})
        self.headers: dict[str, str] = dict(headers or {})


class UploadProjectNotFound(SecurityCheckUploadError):
    """Order 3. Unknown project, another team, or a key bound elsewhere.

    The three share one body: the detail is fixed and carries no id.
    """

    status_code = 404
    title = "Project Not Found"

    def __init__(self) -> None:
        super().__init__("project not found")


class RunNotFound(SecurityCheckUploadError):
    """The status query. No such run, no access to its project, or an API key
    asking about a run it did not upload: one body for all three."""

    status_code = 404
    title = "Run Not Found"

    def __init__(self) -> None:
        super().__init__("security check run not found")


class UploadRoleInsufficient(SecurityCheckUploadError):
    """Order 4. The project is visible but the role is below developer."""

    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self, project_id: uuid.UUID) -> None:
        super().__init__("uploading results requires the developer role or higher")
        #: The caller can see the project, so the rejection record names it.
        self.visible_project_id = project_id


class UploadRateLimited(SecurityCheckUploadError):
    status_code = 429
    title = "Too Many Requests"
    type_uri = PROBLEM_BASE + "security-check-rate-limited"

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            "upload rate limit exceeded",
            headers={"Retry-After": str(retry_after_seconds)},
        )


class UploadInFlightLimit(UploadRateLimited):
    """Too many uploads of this principal are in progress.

    A kind of rate limit: same status and type, so a client that already
    honours ``Retry-After`` needs nothing new, and recorded at most once a
    minute like it.
    """

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(retry_after_seconds)
        self.detail = "too many uploads are in progress for this caller"


class UploadTooSlow(SecurityCheckUploadError):
    """The body did not arrive within the deadline or stopped arriving."""

    status_code = 408
    title = "Request Timeout"

    def __init__(self) -> None:
        super().__init__("the request body did not arrive in time")


class _UploadUnavailable(SecurityCheckUploadError):
    """Server-side capacity. 503, retryable, and not counted as a rejection."""

    status_code = 503

    def __init__(self, detail: str, retry_after_seconds: int) -> None:
        super().__init__(detail, headers={"Retry-After": str(retry_after_seconds)})


class UploadServerBusy(_UploadUnavailable):
    title = "Upload Capacity Reached"

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("the server is handling too many uploads", retry_after_seconds)


class UploadDiskFull(_UploadUnavailable):
    title = "Workspace Disk Full"

    def __init__(self) -> None:
        # No path and no percentage: the caller is not an operator.
        super().__init__("the server cannot store new uploads right now", 300)


class UploadBacklogFull(_UploadUnavailable):
    title = "Processing Backlog Full"

    def __init__(self) -> None:
        super().__init__("too many uploads of this project are waiting to be processed", 300)


class UploadPayloadTooLarge(SecurityCheckUploadError):
    status_code = 413
    title = "Payload Too Large"
    type_uri = PROBLEM_BASE + "security-check-payload-too-large"

    def __init__(self, limit_name: str, limit_bytes: int) -> None:
        super().__init__(
            f"the upload exceeds the {limit_name} limit",
            extensions={"limit_name": limit_name, "limit_bytes": limit_bytes},
        )


class UploadUnsupportedMediaType(SecurityCheckUploadError):
    status_code = 415
    title = "Unsupported Media Type"
    type_uri = PROBLEM_BASE + "security-check-unsupported-media-type"


class UploadInvalidField(SecurityCheckUploadError):
    """A field value, the file content encoding, or the multipart framing."""

    status_code = 422
    title = "Invalid Field"
    type_uri = PROBLEM_BASE + "security-check-invalid-field"

    def __init__(self, detail: str, *, field: str | None = None) -> None:
        super().__init__(detail, extensions={"field": field} if field else None)


class UploadMultipartOrder(SecurityCheckUploadError):
    status_code = 422
    title = "Invalid Part Order"
    type_uri = PROBLEM_BASE + "security-check-multipart-order"


class UploadTooManyParts(SecurityCheckUploadError):
    status_code = 422
    title = "Too Many Parts"
    type_uri = PROBLEM_BASE + "security-check-too-many-parts"


class UploadDuplicateField(SecurityCheckUploadError):
    status_code = 422
    title = "Duplicate Field"
    type_uri = PROBLEM_BASE + "security-check-duplicate-field"

    def __init__(self, *, field: str | None = None) -> None:
        super().__init__(
            "a field was sent more than once",
            extensions={"field": field} if field else None,
        )


class UploadNotJsonObject(SecurityCheckUploadError):
    status_code = 422
    title = "Not A JSON Object"
    type_uri = PROBLEM_BASE + "security-check-not-json-object"


class UploadNestingTooDeep(SecurityCheckUploadError):
    status_code = 422
    title = "Nesting Too Deep"
    type_uri = PROBLEM_BASE + "security-check-nesting-too-deep"


class UploadProjectArchived(SecurityCheckUploadError):
    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived and accepts no new results")


class UploadRunKeyConflict(SecurityCheckUploadError):
    status_code = 409
    title = "Run Key Conflict"
    type_uri = PROBLEM_BASE + "security-check-run-key-conflict"

    def __init__(self, run_id: uuid.UUID) -> None:
        super().__init__(
            "this run_key was already used with a different document; "
            "the first document is kept",
            extensions={"run_id": str(run_id)},
        )


class UploadStorageUnavailable(SecurityCheckUploadError):
    """The document could not be written. A server fault, so a retry is right."""

    status_code = 503
    title = "Upload Storage Unavailable"

    def __init__(self) -> None:
        super().__init__("the uploaded document could not be stored; retry later")
