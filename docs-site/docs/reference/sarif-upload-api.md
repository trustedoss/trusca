---
id: sarif-upload-api
title: SARIF upload API (contract version 1)
description: Request fields, limits, responses and versioning of the security check SARIF upload.
sidebar_label: SARIF upload API
---

# SARIF upload API (contract version 1)

:::note Audience
Authors of CI integrations that call the API directly. To use the ready-made
templates, see [Upload security check results](../ci-integration/sarif-upload.md).
:::

The upload API requires BomLens Portal 0.25.0 or later.

```
POST /v1/projects/{project_id}/security-checks/sarif
Content-Type: multipart/form-data
Authorization: Bearer <API key or access token>
```

An API key must be read-write and its scope must include the project. Its issuer
(or service account) needs the Developer role or higher on the project's team
now, not only when the key was issued. A signed-in user's upload is recorded but
never counts as evidence.

## Request {#request}

Send every field first and the file part `sarif` last. A file part that arrives
before `check_type`, a repeated field or a part after the file is refused.
Unknown field names are ignored and listed in `ignored_fields`. An unknown value
of `check_type`, `trigger` or `reported_outcome` is refused. An empty value
counts as not sent.

| Field | Required | Value |
|---|---|---|
| `sarif` | Yes | SARIF 2.1.0, plain or gzip |
| `check_type` | Yes | `secret_detection`, `sast`, `sca`, `container`, `iac` or `dast` |
| `scan_target` | No | Names the part that was scanned. Up to 255 characters after normalization. No user information (`user@host`). The query and fragment are removed from a URL, and from every `container` value |
| `commit_sha` | No | 40 or 64 hexadecimal characters. For a pull request, the head commit |
| `executed_at` | No | RFC 3339 with a time zone, not before 2000-01-01: when the pipeline was created. A time after receipt is replaced by the receipt time |
| `trigger` | No | `pull_request`, `push`, `schedule`, `manual` or `other` (default) |
| `run_key` | No | Up to 255 characters, no control characters, identifying this job attempt, target and check |
| `ref` | No | Up to 255 characters. `refs/heads/` and `refs/tags/` are removed. A value that is not a usable Git ref is not stored |
| `ci_run_url` | No | `https` URL without user information, up to 2048 characters. The server does not open it |
| `reported_outcome` | No | `passed`, `failed` or `unknown` (default) |

The file is recognised as gzip from its first bytes. The file part may declare no
media type, or `application/sarif+json`, `application/json`, `application/gzip`,
`application/x-gzip` or `application/octet-stream`. The document hash is taken of
the uncompressed bytes, so compressing again does not change it.

The upload checks that the document is a JSON object. The rest is checked during
processing, so these documents are accepted and then end as `failed`: invalid
JSON, a SARIF version other than 2.1.0, no run, a run without
`tool.driver.name`, or runs from more than one tool.

## Limits {#limits}

| Limit | Default | Answer |
|---|---|---|
| Request body (`SECURITY_CHECK_UPLOAD_MAX_BYTES`) | 10 MiB | 413, `limit_name=upload_bytes` |
| Uncompressed document (`SECURITY_CHECK_DOCUMENT_MAX_BYTES`) | 64 MiB | 413, `limit_name=document_bytes` |
| Field parts | 32 | 422 |
| Size of one field | 4 KiB | 413, `limit_name=field_bytes` |
| JSON nesting depth | 64 | 422 |
| Runs per document | 20 | Processing fails |
| Stored results | 25,000 per run, 100,000 per document | The most severe are stored, the run is `truncated` |
| Uploads per key or user, per minute | 60 | 429 with `Retry-After` |
| Uploads in progress per key or user | 6 | 429 |
| Uploads in progress per API process | 24 | 503 |
| Runs of one project waiting to be processed | 200 | 503 |
| Receiving the body | 120 s in total, 30 s between data | 408 |

A quarter of the process slots and of the waiting runs is kept for baseline
upload keys. A reverse proxy has its own body limit; see
[Security check uploads](../admin-guide/security-check-uploads.md).

## Responses {#responses}

202 (the run is queued) and 200 (the same document sent again with the same
`run_key`) have the same body:

```json
{
  "contract_version": 1,
  "run_id": "0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55",
  "replayed": false,
  "processing_status": "queued",
  "baseline_designated": true,
  "baseline_ineligible_reasons": [],
  "ignored_fields": [],
  "status_url": "/v1/security-check-runs/0b9a3c4e-6f7d-4f0e-9a43-6a2d3c1b8e55"
}
```

Processing is asynchronous. `processing_status` is `queued`, `processing`,
`completed` or `failed`. `GET {status_url}` takes the uploading key, or the
access token of a user with the Viewer role or higher, and adds
`processing_error`, `baseline_eligible`, `critical_count`, `high_count`,
`medium_count`, `low_count`, `info_count`, `unknown_count`, `result_count` and
`tool_notification_count`. A run the caller may not see is 404. Ignore fields and
reason codes you do not know.

<!-- docs-uat: id=sarif-upload-api-run-401 kind=api url=/v1/security-check-runs/00000000-0000-0000-0000-000000000000 expect=status:401 tier=nightly -->
- Without a token, the status request answers 401.

## Errors {#errors}

Errors are `application/problem+json`. Rows 1 to 5 are judged in this order
before the body is read. In the body, a declared `Content-Length` over the limit
is judged first, then the request's media type, and then the parts as they
arrive: the first problem found is the answer. The 409 rows come after the whole
body.

| Order | Status | Condition | `type` |
|---|---|---|---|
| 1 | 401 | No, invalid, expired or revoked credential | `about:blank` |
| 2 | 403 | Read-only key | `about:blank` |
| 3 | 404 | Project not visible to the caller | `about:blank` |
| 4 | 403 | Role below Developer | `security-check-role-insufficient` |
| 5 | 429 | Rate or in-progress limit | `security-check-rate-limited` |
| 6 | 413 | Byte limit (`limit_name`, `limit_bytes`) | `security-check-payload-too-large` |
| 7 | 415 | Request or file part media type | `security-check-unsupported-media-type` |
| 8 | 422 | Field value, gzip stream or multipart framing | `security-check-invalid-field` |
| 8 | 422 | Part order | `security-check-multipart-order` |
| 8 | 422 | Too many parts, or a second file | `security-check-too-many-parts` |
| 8 | 422 | Repeated field | `security-check-duplicate-field` |
| 8 | 422 | Document is not a JSON object | `security-check-not-json-object` |
| 8 | 422 | JSON nested too deeply | `security-check-nesting-too-deep` |
| 9 | 409 | Archived project | `security-check-project-archived` |
| 10 | 409 | Same `run_key`, different document (`run_id`) | `security-check-run-key-conflict` |

A `type` other than `about:blank` follows `https://trustedoss.dev/problems/`.

Server capacity answers 503 (`about:blank`): too many uploads in progress or a
full disk before the body is read, a full processing queue of the project or a
storage failure after it. A body that arrives too slowly is 408. Retry 408, 429
and 503 with the same `run_key`, after `Retry-After` when the answer has one.

## Sending again {#sending-again}

`run_key` is compared per project, check and uploader (the key, or the user).
The same document returns the first run with 200. A different document is 409.
If the first run failed for a server-side reason, sending the same document
queues it again with 202. Without a `run_key`, every upload creates a new run.

## Evidence runs {#evidence-runs}

A run counts as evidence when a key designated for that project and check sent
it and still met the conditions on arrival, `trigger` is not `pull_request`,
processing completed, no invocation reports `executionSuccessful=false`, nothing
was truncated and every run has a `results` array. Otherwise
`baseline_ineligible_reasons` lists the reasons.

| Decided | Reason codes |
|---|---|
| On arrival | `jwt_upload`, `not_designated_key`, `designation_invalid`, `pull_request_trigger` |
| During processing (read them from `status_url`) | `processing_failed`, `tool_execution_failed`, `truncated`, `results_missing` |

Records of the portal's own scans carry `self_scan`; an upload never does.

Evidence runs are compared within one project, check, tool and `scan_target`,
ordered by `executed_at`, or by the receipt time without it. An older run is
recorded and does not replace a newer one.

## Versioning {#versioning}

Added optional fields, response fields, reason codes, problem types and looser
limits keep the version. Removing or changing a field, adding a required one,
narrowing accepted values, changing the response order, tightening a limit or
changing what counts as evidence raises it, and the previous version is accepted
for at least one release.

## See also {#see-also}

- [Upload security check results](../ci-integration/sarif-upload.md)
- [Security check uploads](../admin-guide/security-check-uploads.md) (operator view)
- [DevSecOps tab](../user-guide/devsecops.md)
