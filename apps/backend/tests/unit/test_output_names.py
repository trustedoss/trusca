# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The product name in what the product produces (renamed in 0.27.0).

Each test runs the writer that emits the name, rather than reading the
constant it uses, so a writer that kept its own literal would fail here. The
reader tests at the bottom pin the other half: a document written before the
rename, under the ``trusca:`` namespace, still means what it meant.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from core import product_identity
from services.vex_import import _detect_and_parse

# ---------------------------------------------------------------------------
# The identity itself
# ---------------------------------------------------------------------------


def test_the_identity_names_the_new_product() -> None:
    assert product_identity.PRODUCT_NAME == "BomLens Portal"
    assert product_identity.PRODUCT_VENDOR == "BomLens"
    assert product_identity.PRODUCT_ID == "bomlens-portal"
    assert product_identity.property_name("x") == "bomlens-portal:x"
    assert product_identity.spdx_tool_creator("1.2.3") == "Tool: bomlens-portal-1.2.3"


def test_property_names_cover_the_current_and_the_legacy_namespace() -> None:
    assert product_identity.property_names("scope_filter") == {
        "bomlens-portal:scope_filter",
        "trusca:scope_filter",
    }


def test_user_agent_names_the_product_and_the_component() -> None:
    assert product_identity.user_agent("epss-sync") == (
        "BomLens-Portal/epss-sync (+https://github.com/bomlens/bomlens-portal)"
    )


# ---------------------------------------------------------------------------
# Outbound request headers
# ---------------------------------------------------------------------------


def test_the_epss_download_sends_the_product_user_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from integrations import epss_feed

    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("user-agent"))
        return httpx.Response(503)

    real_client = httpx.Client

    def client_factory(**kwargs: Any) -> httpx.Client:
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(httpx, "Client", client_factory)
    with pytest.raises(epss_feed.EpssFeedUnavailable):
        epss_feed.fetch_epss_scores(wanted={"CVE-2024-0001"})
    assert seen == ["BomLens-Portal/epss-sync (+https://github.com/bomlens/bomlens-portal)"]


def test_registry_and_ticket_reads_identify_as_the_product() -> None:
    from integrations.license_fetcher.base import USER_AGENT as fetcher_agent
    from integrations.ticket_status.base import USER_AGENT as ticket_agent

    assert fetcher_agent == product_identity.user_agent("license-fetcher")
    assert ticket_agent == product_identity.user_agent("ticket-status")


def test_pr_comment_requests_identify_as_the_product() -> None:
    from services.sca_comment import _auth_headers, _gitlab_auth_headers

    expected = product_identity.user_agent("sca-comment")
    assert _auth_headers("t")["User-Agent"] == expected
    assert _gitlab_auth_headers("t")["User-Agent"] == expected


# ---------------------------------------------------------------------------
# Outbound payloads
# ---------------------------------------------------------------------------


def test_the_ticket_webhook_payload_names_its_source() -> None:
    from integrations.ticket_webhook import build_payload

    payload = build_payload(event="finding.opened", context={})
    assert payload["source"] == "bomlens-portal"


def test_the_audit_export_body_names_its_source() -> None:
    from services.audit_export_service import Batch, build_body

    body = build_body(Batch(rows=[], last_created_at=None, last_id=None), destination="d")
    assert body["source"] == "bomlens-portal"


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------

_SUBJECTS = {
    "password_reset": "BomLens Portal - Reset your password",
    "new_critical_cve": "BomLens Portal - CRITICAL CVE in shop",
    "scan_completed": "BomLens Portal - Scan succeeded: shop",
    "approval_state_changed": "BomLens Portal - Approval approved: left-pad",
    "user_deactivated": "BomLens Portal - Account deactivated",
    "queue_backlog_alert": "BomLens Portal - Queue backlog: trustedoss.scan",
    "webhook_capacity_retry_exhausted": "BomLens Portal - Webhook capacity retry exhausted",
}


def test_every_notification_subject_names_the_product() -> None:
    from notifications.dispatcher import _BUILDERS

    context = {
        "severity": "CRITICAL",
        "project_name": "shop",
        "status": "succeeded",
        "new_state": "approved",
        "component_label": "left-pad",
        "queue": "trustedoss.scan",
    }
    assert set(_SUBJECTS) == set(_BUILDERS)
    for kind, builder in _BUILDERS.items():
        email, slack, teams = builder(context)
        assert email["subject"] == _SUBJECTS[kind], kind
        assert "TRUSCA" not in str((email, slack, teams)), kind
        assert "TrustedOSS Portal" not in str((email, slack, teams)), kind


def test_the_capacity_alerts_name_the_product_in_their_text() -> None:
    from notifications.dispatcher import _BUILDERS

    _, backlog_slack, _ = _BUILDERS["queue_backlog_alert"]({"queue": "q"})
    assert backlog_slack["text"].startswith("BomLens Portal queue 'q' has ")
    _, retry_slack, _ = _BUILDERS["webhook_capacity_retry_exhausted"]({})
    assert retry_slack["text"].startswith("BomLens Portal gave up retrying ")


def test_the_trivy_refresh_failure_names_the_product(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tasks.notify as notify_module
    from integrations.trivy import TrivyDbDownloadResult
    from tasks.trivy_db_refresh import _dispatch_failure_notification

    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(
        notify_module,
        "send_notification_task",
        SimpleNamespace(delay=lambda *args, **kwargs: calls.append(args)),
    )
    assert (
        _dispatch_failure_notification(
            TrivyDbDownloadResult(status="failed", duration_seconds=1.0, error="boom")
        )
        == 1
    )
    (args,) = calls
    assert args[1]["body"].startswith("BomLens Portal - Trivy DB refresh failed\n")


# ---------------------------------------------------------------------------
# Text written into other systems and files
# ---------------------------------------------------------------------------


def test_remediation_pull_requests_name_the_product() -> None:
    from services.remediation_pr_service import _commit_message, _pr_body, _pr_title

    one = [("left-pad", "1.0.0", "1.0.1")]
    two = one + [("lodash", "4.17.19", "4.17.21")]
    assert (
        _commit_message(one) == "chore(deps): bump left-pad to 1.0.1 (BomLens Portal remediation)"
    )
    assert _commit_message(two) == (
        "chore(deps): bump 2 vulnerable dependencies (BomLens Portal remediation)"
    )
    assert _pr_title(one) == "[BomLens Portal] Bump left-pad to 1.0.1"
    assert _pr_title(two) == "[BomLens Portal] Bump 2 vulnerable npm dependencies"
    body = _pr_body(one, SimpleNamespace(applied=[], skipped=[], warnings=[]))  # type: ignore[arg-type]
    assert body.startswith("This pull request was opened automatically by **BomLens Portal** ")


def test_the_excel_report_records_the_product_as_its_author() -> None:
    from io import BytesIO

    from openpyxl import load_workbook

    from services.report_xlsx_service import build_report_xlsx

    raw = build_report_xlsx(
        project_name="p",
        generated_at=datetime(2026, 7, 3, tzinfo=UTC),
        risk_score=0.0,
        total_components=0,
        severity_distribution={},
        license_distribution={},
        components=[],
        vulnerabilities=[],
        vulnerabilities_total=0,
    )
    props = load_workbook(BytesIO(raw)).properties
    assert props.creator == "BomLens Portal"
    assert props.lastModifiedBy == "BomLens Portal"


def test_the_signature_bundle_readme_names_the_product() -> None:
    from services.sbom_signature import _verification_readme

    project = SimpleNamespace(name="shop", slug="shop", id=uuid.uuid4())
    readme = _verification_readme(
        project=project,  # type: ignore[arg-type]
        has_public_key=True,
        has_attestation=False,
    )
    assert "signed by this BomLens Portal deployment." in readme
    assert "TRUSCA" not in readme


async def test_mfa_enrolment_names_the_product_as_the_issuer() -> None:
    from services.mfa_service import begin_enrolment

    class _Session:
        async def commit(self) -> None:
            return None

    user = SimpleNamespace(
        id=uuid.uuid4(),
        email="alice@example.com",
        mfa_enabled=False,
        mfa_secret_encrypted=None,
        mfa_last_counter=None,
    )
    _secret, uri = await begin_enrolment(_Session(), user=user)  # type: ignore[arg-type]
    assert "issuer=BomLens%20Portal" in uri
    assert uri.startswith("otpauth://totp/BomLens%20Portal%3A")


def test_the_gate_sarif_names_the_new_driver_and_fingerprint_key() -> None:
    from services.gate_sarif import build_sarif

    doc = build_sarif(
        findings=[
            {
                "cve_id": "CVE-2024-0001",
                "severity": "high",
                "component_name": "left-pad",
                "component_version": "1.0.0",
            }
        ],
        project_name="demo",
        tool_version="1",
    )
    driver = doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == "BomLens Portal"
    assert driver["informationUri"] == "https://github.com/bomlens/bomlens-portal"
    (result,) = doc["runs"][0]["results"]
    assert result["partialFingerprints"] == {
        "bomlensPortalFindingId": "CVE-2024-0001:left-pad:1.0.0"
    }


# ---------------------------------------------------------------------------
# SBOM properties written during a scan, restamped over an older document
# ---------------------------------------------------------------------------


def _maven(name: str, scope: str) -> dict[str, Any]:
    purl = f"pkg:maven/com.example/{name}@1.0.0"
    return {
        "type": "library",
        "name": name,
        "version": "1.0.0",
        "purl": purl,
        "bom-ref": purl,
        "scope": scope,
    }


def test_the_scope_filter_replaces_a_legacy_stamp_with_one_new_one() -> None:
    from integrations.sbom_scope_filter import filter_sbom_to_runtime_scope

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"properties": [{"name": "trusca:scope_filter", "value": "maven=9"}]},
        "components": [_maven("keep", "required"), _maven("junit", "optional")],
        "dependencies": [],
    }
    filter_sbom_to_runtime_scope(sbom, npm_lock=None)
    assert sbom["metadata"]["properties"] == [
        {"name": "bomlens-portal:scope_filter", "value": "maven=1"}
    ]


def test_the_cocoapods_merge_replaces_a_legacy_stamp_with_one_new_one() -> None:
    from integrations.cocoapods_lockfile import CocoapodsLockfileData, merge_into_sbom

    sbom: dict[str, Any] = {
        "components": [],
        "dependencies": [],
        "metadata": {"properties": [{"name": "trusca:cocoapods", "value": "podfile_lock:7"}]},
    }
    merge_into_sbom(sbom, CocoapodsLockfileData(pods={"Moya": "15.0.0"}, edges={"Moya": set()}))
    assert sbom["metadata"]["properties"] == [
        {"name": "bomlens-portal:cocoapods", "value": "podfile_lock:1"}
    ]
    (component,) = sbom["components"]
    assert {"name": "bomlens-portal:identifiedBy", "value": "podfile_lock"} in component[
        "properties"
    ]


# ---------------------------------------------------------------------------
# Readers: documents written before and after the rename
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("namespace", ["trusca", "bomlens-portal"])
def test_a_version_marked_unestablished_is_read_under_either_namespace(
    namespace: str,
) -> None:
    from services.cisa_conformance import evaluate_cisa

    doc = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "name": "a",
                "properties": [
                    {"name": f"{namespace}:evidenceGrade", "value": "version-unestablished"}
                ],
            }
        ],
    }
    rows = {r.id: r for r in evaluate_cisa(doc)}
    assert rows["cisa-component-version"].status == "pass"


@pytest.mark.parametrize("namespace", ["trusca", "bomlens-portal"])
def test_the_unknowns_statement_is_read_under_either_namespace(namespace: str) -> None:
    from services.cisa_conformance import evaluate_cisa
    from services.sbom_document_metadata import UNDECLARED_FIELDS_VALUE

    doc = {
        "bomFormat": "CycloneDX",
        "metadata": {
            "properties": [
                {"name": f"{namespace}:undeclared-fields", "value": UNDECLARED_FIELDS_VALUE}
            ]
        },
        "components": [],
    }
    rows = {r.id: r for r in evaluate_cisa(doc)}
    assert rows["cisa-explicit-unknowns"].status == "pass"


@pytest.mark.parametrize("author", ["TRUSCA", "BomLens Portal"])
def test_our_openvex_export_from_either_release_imports(author: str) -> None:
    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://trustedoss.io/vex/p/abc",
        "author": author,
        "timestamp": "2026-01-02T03:04:05.000Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2099-0001"},
                "products": [{"@id": "pkg:npm/left-pad@1.0.0"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
            }
        ],
    }
    fmt, statements, origin = _detect_and_parse(doc)
    assert fmt == "openvex"
    assert [s.vuln for s in statements] == ["CVE-2099-0001"]
    assert origin["author"] == author


@pytest.mark.parametrize(
    ("vendor", "name"), [("TrustedOSS", "TRUSCA"), ("BomLens", "BomLens Portal")]
)
def test_our_cyclonedx_vex_export_from_either_release_imports(vendor: str, name: str) -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
        "version": 1,
        "metadata": {"tools": [{"vendor": vendor, "name": name, "version": "0.0.1"}]},
        "vulnerabilities": [
            {
                "id": "CVE-2099-0002",
                "analysis": {"state": "resolved"},
                "affects": [{"ref": "pkg:npm/left-pad@1.0.0"}],
            }
        ],
    }
    fmt, statements, origin = _detect_and_parse(doc)
    assert fmt == "cyclonedx"
    assert [s.vuln for s in statements] == ["CVE-2099-0002"]
    assert origin["author"] == name
