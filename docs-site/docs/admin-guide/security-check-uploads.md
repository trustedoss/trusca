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

Cleaned copies have no retention period: nothing deletes them by age, so the
volume and the backups keep growing. Watch the free space and size the volume
for that.

A snapshot of the whole volume includes `incoming/`. Handle such snapshots as
material that can hold secrets.

## Limits

| Limit | Default |
|---|---|
| Request body | 10 MiB (`SECURITY_CHECK_UPLOAD_MAX_BYTES`) |
| Body limit at the reverse proxy | 11 MiB (`SECURITY_CHECK_PROXY_MAX_BODY_BYTES` in Compose, the `proxy-body-size` Ingress annotation in Helm) |
| Uploads in progress | 6 per API key or user, 24 per API process |
| Runs of one project waiting to be processed | 200 |

A quarter of the process slots and of the waiting runs is kept for the
project's baseline upload keys, so other uploads reach 503 at 18 and 150.

In Helm the `proxy-body-size` annotation applies to the whole Ingress, so every
path of that Ingress accepts bodies of that size, not only the upload path.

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

## Monitoring

With `QUEUE_BACKLOG_METRICS_ENABLED`, `/metrics` reports the queue as
`trusca_broker_queue_backlog{queue="trustedoss.security_check"}`, and the
backlog alert uses `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD`.
New uploads are refused with 503 when a guarded disk, including this volume,
is past `DISK_HARD_LIMIT_PCT`.

## After a restore

Uploads that were still waiting when the backup was taken have no original in
it. Those runs end as failed, and their CI jobs have to upload again. See
[Backup & restore](./backup-and-restore.md).
