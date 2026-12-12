---
id: security-check-uploads
title: Security check uploads
description: The worker, storage, limits and backup behaviour behind SARIF uploads.
sidebar_label: Security check uploads
---

# Security check uploads

A CI job can send a SARIF 2.1.0 result to
`POST /v1/projects/{project_id}/security-checks/sarif` and read its processing
status from `GET /v1/security-check-runs/{run_id}`. This page covers what an
operator runs for that.

The request fields, limits and error types are listed in the
[SARIF upload API](../reference/sarif-upload-api.md) reference.

## Worker

`worker-security-check` (Compose service and Helm Deployment) is the only
consumer of the `trustedoss.security_check` queue. It runs one task at a time
with a 3 GiB memory limit, because one large document takes most of it. The
same worker runs backup, restore and the ten-minutely cleanup of upload files,
so a long backup or restore delays the processing of uploads, and a run of
large uploads delays a backup or restore.

Change the limit with `WORKER_SECURITY_CHECK_MEMORY_LIMIT` (Compose) or
`worker.securityCheck.resources` (Helm).

## Storage

Uploaded files live in the `security-checks-data` volume (Compose) or the
`<release>-security-checks` claim (Helm), mounted by the backend and
`worker-security-check`.

| Path in the volume | Content | In backups |
|---|---|---|
| `incoming/` | Uploads waiting to be processed, exactly as received. They can contain secrets. Removed after processing. | No |
| `<project id>/` | Cleaned copies, kept as evidence. | Yes |

A cleanup task removes cleaned copies as their runs age out (see
[Retention](#retention)). The volume and the backups still grow with the number
of projects, tools, scan targets and refs, so watch the free space.

A snapshot of the whole volume includes `incoming/`. Handle such snapshots as
material that can hold secrets.

## Limits

| Limit | Default |
|---|---|
| Request body | 10 MiB (`SECURITY_CHECK_UPLOAD_MAX_BYTES`) |
| Body limit at the reverse proxy | 11 MiB (`SECURITY_CHECK_PROXY_MAX_BODY_BYTES` in Compose, `ingress.uploads.securityCheck.bodySize` in Helm) |
| Uploads in progress | 6 per API key or user, 24 per API process |
| Runs of one project waiting to be processed | 200 |

A quarter of the process slots and of the waiting runs is kept for the
project's baseline upload keys, so other uploads reach 503 at 18 and 150.

In Helm the upload path has its own Ingress on ingress-nginx; see
[Upload size limits](../installation/helm.md#upload-limits).

If you raise the request limit, raise the proxy limit with it. A request above
the proxy limit is refused by the proxy before the API sees it.

## Response order {#response-order}

The API answers with the first of these that applies: authentication (401),
read-only key (403), project visibility (404), role (403), rate limit (429),
then the body: size (413), media type (415), content (422), and then the state
of the project or run (409). Server capacity answers (429, 503) come before
the body is read, and a body that arrives too slowly gets 408. Retry 408, 429
and 503.

<!-- docs-uat: id=security-check-upload-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:401 tier=nightly -->
- Without a token, the answer is 401, whatever the project and body are.

<!-- docs-uat: id=security-check-upload-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:404 tier=nightly -->
- For a project you cannot see, the answer is 404 even when the body is not valid.

<!-- docs-uat: id=security-check-upload-415 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sarif expect=status:415 tier=nightly -->
- For a project you can upload to, a body that is not `multipart/form-data` gets 415.

<!-- docs-uat: id=security-check-run-404 kind=api auth=admin url=/v1/security-check-runs/00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- A run id you cannot see gets 404.

## Reading the results {#reading-results}

These endpoints take a signed-in user's access token. An API key gets 401: the
key a CI job holds cannot read the project's results or designate itself.

| Endpoint, under `/v1/projects/{project_id}/security-checks` | Role | Returns |
|---|---|---|
| (the path itself) | Viewer | State of the six checks and the maturity level |
| `/runs` | Viewer | Run history, newest first (`check_type`, `ref`, `trigger`, `baseline_eligible`, `limit` up to 100, `cursor`) |
| `/runs/{run_id}/rules` | Viewer | Result counts by rule |
| `/runs/{run_id}/document` | Developer | The cleaned SARIF copy, gzip compressed |
| `/upload-keys` | Developer | API keys that could upload, whether each can now, and its refusals |
| `/{check_type}/baseline-keys` | Developer to read, Group Admin to change | Baseline upload keys |

`GET /v1/api-keys/{key_id}/upload-rejections` lists everything refused for one
key in the last 24 hours, for whoever can see the key.

A download is checked against the stored SHA-256 first. A copy that fails the
check is not sent, and the answer is 500.

<!-- docs-uat: id=security-check-summary-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks expect=status:401 tier=nightly -->
- Without a token, the summary answers 401.

<!-- docs-uat: id=security-check-summary-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks expect=status:200 tier=nightly -->
- For a project you can see, the summary answers 200, also before any upload.

<!-- docs-uat: id=security-check-document-404 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/runs/00000000-0000-0000-0000-000000000000/document expect=status:404 tier=nightly -->
- A run that is not of the project gets 404.

## Check states and maturity {#check-states}

| State | Meaning |
|---|---|
| `covered` | The newest success is within its window |
| `stale` | The newest success is older than its window |
| `failed` | The newest attempt failed and nothing succeeded after it |
| `never` | No success on record |
| `not_applicable` | Declared not applicable to the project, with a reason |

The window is `DEVSECOPS_APPLIED_WINDOW_DAYS` (30). For the portal's own scans
of a project with a scan schedule it is twice the schedule's period plus 15
minutes. A job that reports findings is not a failure.

Level 2 asks for `secret_detection` and `sca`. Level 3 adds `sast`, `container`
and `iac`. `covered` and `stale` count, unless the newest success is older than
`DEVSECOPS_MATURITY_MAX_AGE_DAYS` (365). A check that is not applicable is not
asked for. `dast` is shown but not required, and level 4 has no rule yet.

Runs are read back as far as the longer of the two settings. A check with
nothing in that span is read from its older runs, so an old success is still
`stale` and only a check with no run at all is `never`. When a check has
something newer, an older failure cannot change its state and is not read, so
`last_failure_at` then shows only a failure within that span.

## Company-wide view and ISO/IEC 18974 evidence {#company-wide}

These endpoints also take a signed-in user's access token only. The two under
`/v1/dashboard` count every project the caller can see that is not archived,
the same set the other dashboard endpoints use.

| Endpoint | Role | Returns |
|---|---|---|
| `GET /v1/dashboard/devsecops` | Viewer | The six check states of each project grouped by team, the maturity distribution, recent failures and the ISO/IEC 18974 summary |
| `GET /v1/dashboard/evidence/iso-18974` | Viewer | For each item, how many projects have the records and how many were counted |
| `GET /v1/projects/{project_id}/evidence/iso-18974` | Viewer | The state of each item for one project, with links to the records |

The maturity distribution splits level 3 into projects that run every required
check and projects that reached it with a check declared not applicable.
Recent failures are the runs of the last `days` days (1 to 30, default 7) that
failed processing, whose tool reported that it did not finish, or that CI
reported as failed. The list holds the newest 20 and `recent_failure_count`
counts them all.

The matrix shows at most 50 teams and 500 projects, lowest maturity first.
`truncated`, `team_count`, `shown_team_count`, `project_count` and
`shown_project_count` report what it left out. The totals, the distribution,
the failure count and the evidence summary always cover every project.

An evidence item is in one of four states: `recorded`, `partial`, `none` or
`out_of_scope`. The portal can only point at records it keeps, and reads
them from each project's current scans (succeeded and not superseded):

| Item | Records |
|---|---|
| 4.1.5.1 | The SCA or container check is `covered`. At most `partial`, as the procedure itself is a document |
| 4.3.1.1 | A scan schedule fires, and succeeded scans carry two or more release labels |
| 4.3.1.2 | A succeeded scan with a release label (`partial`: a current succeeded scan without one) |
| 4.3.2.1 | The SCA or container check succeeded, and a scan was matched again against newer vulnerability data |
| 4.3.2.2 | A finding was given a status (`partial`: a current succeeded scan to export as VEX) |
| 4.1.4.2 | `none` until program metrics exist |
| 4.1.1, 4.1.2, 4.1.3, 4.2.1, 4.2.2 | `out_of_scope`: prepared as organization documents, named in `organization_documents` |

Across projects an item is `recorded` when every project has it, `none` when
none has any part of it, and `partial` otherwise. SAST, IaC and DAST runs
count toward no item, and secret detection has no linked item in the Trusted
OSS mapping. `other_checks` lists them apart. Every response carries a notice,
in English and Korean, that this is not a certification.

<!-- docs-uat: id=devsecops-dashboard-401 kind=api url=/v1/dashboard/devsecops expect=status:401 tier=nightly -->
- Without a token, the dashboard answers 401.

<!-- docs-uat: id=devsecops-dashboard-200 kind=api auth=admin url=/v1/dashboard/devsecops expect=status:200 tier=nightly -->
- With a token, the dashboard answers 200, also before any upload.

<!-- docs-uat: id=devsecops-dashboard-days-422 kind=api auth=admin url=/v1/dashboard/devsecops?days=31 expect=status:422 tier=nightly -->
- A `days` outside 1 to 30 gets 422.

<!-- docs-uat: id=iso18974-evidence-org-200 kind=api auth=admin url=/v1/dashboard/evidence/iso-18974 expect=status:200 tier=nightly -->
- The company-wide evidence answers 200.

<!-- docs-uat: id=iso18974-evidence-project-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/evidence/iso-18974 expect=status:200 tier=nightly -->
- A project you can see answers 200.

<!-- docs-uat: id=iso18974-evidence-project-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/evidence/iso-18974 expect=status:404 tier=nightly -->
- A project that does not exist, or that you cannot see, answers 404.

## Baseline upload keys {#baseline-keys}

A Group Admin designates, per check, the API keys whose uploads count as
evidence. The key must be read-write, reach the project, and be issued by a
Group Admin of the project or by a service account that holds that role. The
request also states that the jobs using the key run on the default branch, scan
everything and do not filter the SARIF.

`POST` with `replaces` revokes the old designation in the same request. To
revoke one, `POST` to `.../baseline-keys/{designation_id}/revoke` with a
`reason` in the JSON body. Designations are kept after they are revoked. Narrowing a key to read-only
revokes its designations. A key that later expires or loses its issuer's role
stays listed with `valid: false`.

An archived project refuses a new designation with 409. Designating the same key
twice for a check, or revoking a designation twice, is also 409.

<!-- docs-uat: id=security-check-baseline-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys expect=status:422 tier=nightly -->
- A designation request without a body is refused with 422.

<!-- docs-uat: id=security-check-baseline-revoke-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys/00000000-0000-0000-0000-000000000000/revoke expect=status:422 tier=nightly -->
- A revoke request without a reason is refused with 422.

## Records of the portal's own scans {#self-scan-records}

A succeeded scan also leaves a security check run: source and SBOM scans for
the `sca` check, container scans for `container`. The run has the source value
`self_scan` and the open vulnerability counts at the time the scan finished. It
is not a baseline run, and failed or cancelled scans leave none.

For scans made before an upgrade, `scripts/upgrade.sh` records the latest
succeeded scan of each project once. Older history is not filled in. If you
upgrade another way (Helm, or `docker-compose up` with new images), run the step
yourself after the migrations. It is safe to repeat.

<!-- docs-uat: id=security-check-self-scan-backfill kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.backfill_self_scan_runs
# Helm
kubectl exec deploy/<release>-backend -- python -m scripts.backfill_self_scan_runs
```

## Retention {#retention}

A cleanup task runs every six hours on `worker-security-check`.

| What | How long it is kept |
|---|---|
| Results and the cleaned copy of an upload | While the run is among the newest `SECURITY_CHECK_RESULT_KEEP_RUNS` (5) completed runs of its tool, scan target and ref, or younger than `SECURITY_CHECK_RESULT_RETENTION_DAYS` (90) |
| Run records and their results | `SECURITY_CHECK_RUN_RETENTION_DAYS` (400) days. This also ends the results of the newest runs above. For each project and check, the newest successful upload, the newest successful scan record and the newest finished run are kept |
| A finding no baseline run has seen | `SECURITY_CHECK_RESULT_RETENTION_DAYS` after it was last seen. Secret findings are kept |
| A finding a baseline run has seen | `SECURITY_CHECK_RUN_RETENTION_DAYS` after it was last seen |
| Upload refusal counts | 48 hours |

A finding stays as long as a stored result points at it. The run a baseline
judgement rests on is never removed while its scan target is active, which
means the target has had a baseline run within
`SECURITY_CHECK_TARGET_RETIRE_DAYS` (90). After a run loses its results, its
record and severity counts remain, but the rule breakdown is empty and there is
no copy to download.

If the run retention is shorter than the result retention, records and results
both go at the run retention. A setting of 0, or below its minimum, does not
mean "keep for ever": the default is used and a warning is logged.

## Warnings to Group Admins {#warnings}

A daily task sends in-app notifications to the Group Admins of a project:

- a baseline upload key expires within 14 days, or no longer meets the
  conditions of a baseline key (once per designation)
- the service account of a baseline key has no steward, so the key cannot be
  replaced (once per designation)
- a check has more than `SECURITY_CHECK_TARGETS_WARN` (20) active scan targets,
  or three or more new ones in 7 days (again every 7 days while it lasts)

The CI integration view of the project shows the scan target warning too. It
usually means `scan_target` contains a value that changes from run to run.

## Monitoring

With `QUEUE_BACKLOG_METRICS_ENABLED`, `/metrics` reports the queue as
`bomlens_portal_broker_queue_backlog{queue="trustedoss.security_check"}`, and the
backlog alert uses `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD`.
New uploads are refused with 503 when a guarded disk, including this volume,
is past `DISK_HARD_LIMIT_PCT`.

## After a restore

Uploads that were still waiting when the backup was taken have no original in
it. Those runs end as failed, and their CI jobs have to upload again. See
[Backup & restore](./backup-and-restore.md).
