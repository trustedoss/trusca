# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Typed refusals of the project-side security check API: the summary, the run
history, rule counts, the document download and the baseline key designation.

The upload has its own set (:mod:`services.security_check_errors`) because its
order and codes are a CI contract. These follow the same shape: a status, a
``type`` URI under ``https://trustedoss.dev/problems/`` and extension fields in
``snake_case``. ``detail`` never echoes a value the caller sent.

A caller who cannot see the project gets :class:`ProjectNotVisible`, the same
body for a project that does not exist, one in another team and one the caller's
API scope does not reach. That refusal always precedes every state-derived one.
"""

from __future__ import annotations

from typing import Any

from services.security_check_errors import ABOUT_BLANK, PROBLEM_BASE


class SecurityCheckProblem(Exception):
    """Base class. The router turns it into ``application/problem+json``."""

    status_code: int = 400
    title: str = "Security Check Error"
    type_uri: str = ABOUT_BLANK

    def __init__(self, detail: str, *, extensions: dict[str, Any] | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.extensions: dict[str, Any] = dict(extensions or {})


class ProjectNotVisible(SecurityCheckProblem):
    status_code = 404
    title = "Project Not Found"

    def __init__(self) -> None:
        super().__init__("project not found")


class RoleInsufficient(SecurityCheckProblem):
    status_code = 403
    title = "Insufficient Role"
    type_uri = PROBLEM_BASE + "security-check-role-insufficient"

    def __init__(self, required: str) -> None:
        super().__init__(f"this requires the {required} role or higher on the project")


class RunNotInProject(SecurityCheckProblem):
    """No such run in the project. Another project's run id looks the same."""

    status_code = 404
    title = "Run Not Found"

    def __init__(self) -> None:
        super().__init__("security check run not found")


class DocumentUnavailable(SecurityCheckProblem):
    """The run keeps no cleaned copy: a secret detection run, one that has not
    been processed or failed, or a record of the portal's own scan."""

    status_code = 404
    title = "Document Not Available"
    type_uri = PROBLEM_BASE + "security-check-document-unavailable"

    def __init__(self, detail: str = "this run keeps no cleaned document") -> None:
        super().__init__(detail)


class DocumentFailedVerification(SecurityCheckProblem):
    """What is stored is not what was written. Nothing is sent."""

    status_code = 500
    title = "Stored Document Failed Verification"
    type_uri = PROBLEM_BASE + "security-check-document-corrupt"

    def __init__(self) -> None:
        super().__init__("the stored document failed its integrity check and was not sent")


class InvalidCursor(SecurityCheckProblem):
    status_code = 422
    title = "Invalid Cursor"
    type_uri = PROBLEM_BASE + "security-check-invalid-cursor"

    def __init__(self) -> None:
        super().__init__("the cursor is not one this endpoint returned")


class ApiKeyNotFound(SecurityCheckProblem):
    """No such key, or one the caller may not see: one body for both."""

    status_code = 404
    title = "API Key Not Found"

    def __init__(self) -> None:
        super().__init__("api key not found")


class DesignationNotFound(SecurityCheckProblem):
    status_code = 404
    title = "Designation Not Found"

    def __init__(self) -> None:
        super().__init__("baseline key designation not found")


class DeclarationIncomplete(SecurityCheckProblem):
    """Spec 4.1: all three declarations have to be true."""

    status_code = 422
    title = "Declaration Incomplete"
    type_uri = PROBLEM_BASE + "security-check-declaration-incomplete"

    def __init__(self, missing: list[str]) -> None:
        super().__init__(
            "a baseline upload key needs all three declarations to be true",
            extensions={"fields": missing},
        )


class BaselineKeyIneligible(SecurityCheckProblem):
    """Spec 4.1 conditions 1 to 3 do not hold for this key on this project."""

    status_code = 422
    title = "Key Cannot Be A Baseline Key"
    type_uri = PROBLEM_BASE + "security-check-baseline-key-ineligible"

    def __init__(self, reason_code: str) -> None:
        super().__init__(
            "the key does not meet the conditions of a baseline upload key",
            extensions={"reason_code": reason_code},
        )


class BaselineKeyAlreadyDesignated(SecurityCheckProblem):
    status_code = 409
    title = "Key Already Designated"
    type_uri = PROBLEM_BASE + "security-check-baseline-key-already-designated"

    def __init__(self, designation_id: str) -> None:
        super().__init__(
            "the key is already a baseline upload key of this check",
            extensions={"designation_id": designation_id},
        )


class DesignationAlreadyRevoked(SecurityCheckProblem):
    status_code = 409
    title = "Designation Already Revoked"
    type_uri = PROBLEM_BASE + "security-check-designation-already-revoked"

    def __init__(self) -> None:
        super().__init__("the designation was already revoked")


class DesignationProjectArchived(SecurityCheckProblem):
    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived; designate a baseline key after restoring it")


class NotApplicableNotAllowed(SecurityCheckProblem):
    """Secret detection and SCA apply to every project (maturity level 2)."""

    status_code = 422
    title = "Check Always Applies"
    type_uri = PROBLEM_BASE + "security-check-not-applicable-forbidden"

    def __init__(self, check_type: str) -> None:
        super().__init__(
            "this check cannot be declared not applicable",
            extensions={"check_type": check_type},
        )


class DeclarationProjectArchived(SecurityCheckProblem):
    status_code = 409
    title = "Project Archived"
    type_uri = PROBLEM_BASE + "security-check-project-archived"

    def __init__(self) -> None:
        super().__init__("the project is archived; declare after restoring it")


__all__ = [
    "ApiKeyNotFound",
    "BaselineKeyAlreadyDesignated",
    "BaselineKeyIneligible",
    "DeclarationIncomplete",
    "DeclarationProjectArchived",
    "DesignationAlreadyRevoked",
    "DesignationNotFound",
    "DesignationProjectArchived",
    "DocumentFailedVerification",
    "DocumentUnavailable",
    "InvalidCursor",
    "NotApplicableNotAllowed",
    "ProjectNotVisible",
    "RoleInsufficient",
    "RunNotInProject",
    "SecurityCheckProblem",
]
