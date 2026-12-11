---
id: backup-and-restore
title: Backup & restore
description: Schedule automated backups, take a manual snapshot, and restore from a known-good backup directory.
sidebar_label: Backup & restore
sidebar_position: 5
---

# Backup & restore

The portal ships two scripts: `scripts/backup.sh` and `scripts/restore.sh`. They cover the two artifacts that contain state — the PostgreSQL database and the workspace volume — plus a manifest that records the Alembic head at backup time.

:::note Audience
`super_admin` with `sudo` on the host. Familiarity with `pg_dump`, `tar`, and `cron`.
:::

## What is in a backup

Two directory naming formats coexist in this release:

- **CLI legacy** — `backups/YYYY-MM-DD-HHMMSS/` (used by `scripts/backup.sh` and the examples below).
- **UI / Celery** — `backups/(auto|manual)-YYYYMMDDTHHMMSSZ/` (used by `apps/backend/tasks/backup.py` and the `/admin/backup` page; the prefix marks whether the backup came from the daily Celery Beat job or an operator click). The `auto-` retention sweep that the [Trigger a backup](#trigger-a-backup) section refers to keys off this prefix.

Both formats hold the same files (`postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`) and are interchangeable on the restore side; the restore script (and the UI restore endpoint) accept either.

```
backups/2026-05-09-030000/
├── postgres.sql.gz     # pg_dump --clean --if-exists | gzip
├── workspace.tar.gz    # tar -czf of $WORKSPACE_HOST_PATH
├── security-checks.tar.gz  # cleaned copies of uploaded security checks
└── manifest.json       # timestamp, alembic head, db size, workspace path
```

- **`postgres.sql.gz`** — full logical dump with `--clean --if-exists`. Re-applying it drops + recreates objects, then re-inserts data.
- **`workspace.tar.gz`** — the host directory mounted into the worker as `/workspace`. Contains the per-scan source clones (`<scan_id>/source/`), the scancode license-detection output (`<scan_id>/scancode/scancode.json`), and the cdxgen SBOM cache (`<scan_id>/cdxgen/`).
- **`security-checks.tar.gz`**: the cleaned copies of [security check uploads](./security-check-uploads.md). The `incoming/` directory (uploads not processed yet, which can contain secrets) is never included. Backups started from the UI or the daily job run on `worker-security-check`.
- **`manifest.json`** — `timestamp`, `alembic_head`, `db_size`, `workspace_path`. The restore script validates `alembic_head` against the live state.

The portal does **not** back up `.env` (it contains secrets — store it via your existing secret-management tooling) and does **not** back up Traefik's ACME state (Let's Encrypt re-issues certificates within minutes).

## Recovery objectives (RPO/RTO) {#recovery-objectives}

**RPO (Recovery Point Objective).** This release ships periodic logical backup only, with no WAL archiving and no point-in-time recovery (PITR), so RPO is bounded by backup cadence, not continuous replication:

- Out of the box, the only backup that runs without extra configuration is the Celery Beat daily job (00:00 UTC). Worst case, that puts RPO at just under 24 hours: the moment right before the next scheduled backup.
- Add the [cron recipe](#schedule-automated-backups) at whatever interval your write volume and `pg_dump` duration tolerate, and RPO tightens to that interval (e.g. hourly cron → RPO ≤ 1 hour).

**Why not PITR.** Continuous WAL archiving would push RPO toward zero, but it is new infrastructure (an archive target, its own retention policy, a different restore procedure) beyond what a logical-dump backup needs, and CLAUDE.md's core rule 1 requires an explicit, documented case before adding a new datastore surface. Nothing on record calls for that yet: a `cron`-driven `backup.sh` at whatever interval an operator chooses already gets arbitrarily close to zero RPO for light write volumes, and no requirement tighter than that has come up. Treat this as the current, deliberate trade-off rather than a gap, to revisit if an actual deployment needs an RPO tighter than "however often `backup.sh` can run without eating too much of its window."

**RTO (Recovery Time Objective).** Measured end to end on a docker-compose dev stack (12-core / 18 GB host), seeded with `python -m scripts.seed_demo` (10 projects, ~12 MB database):

| Step | Measured |
|---|---|
| `scripts/backup.sh` (DB-only; this run had no workspace to tar) | 2s (36 KB compressed dump) |
| `scripts/restore.sh --confirm` (stop app containers → restore DB → `up -d` full stack → health check) | 33s |
| Backend healthy and serving again | +3s |

Restoring this demo-scale database and bringing the full stack back up took **~38 seconds** end to end. That is a measured lower bound for the restore *procedure* itself: at this data size, container stop/start overhead dominates. `pg_dump`/`pg_restore` time grows with actual database size, so a production install with a multi-GB `postgres.sql.gz` will take proportionally longer to restore than this number suggests.

The [disaster-recovery runbook](#disaster-recovery-runbook) below adds host provisioning, DNS, and off-host download time on top of this restore step. Those depend on the operator's own infrastructure, and are not something this repository can measure generically; size them against your own provisioning and network-transfer times rather than treating any single figure as a guarantee.

## Take a manual backup

<!-- docs-uat: id=backup-manual kind=shell ctx=host tier=nightly waiver=backup-restore-roundtrip-executed-by-install-uat -->
```bash
bash scripts/backup.sh
```

Output:

```text
Backup → backups/2026-05-09-030000

✓ wrote backups/2026-05-09-030000/postgres.sql.gz (12M)
✓ wrote backups/2026-05-09-030000/workspace.tar.gz (840M)
✓ wrote backups/2026-05-09-030000/manifest.json (alembic head = 9f1c8d2a3b4e)

Backup complete
  backups/2026-05-09-030000
```

The script prunes backups older than `BACKUP_RETENTION_DAYS` (default 7) at the end. Pass `--no-prune` to skip pruning.

## Manual backup with the admin UI

For operators who prefer the browser, `/admin/backup` exposes the same backup and restore flows without dropping to a shell.

![Admin backup page on a fresh install: the page header carries the actions, and an empty state stands in for the list until the first backup arrives](/img/screenshots/admin-backup-list.png)

The page header carries the actions: **Refresh**, **Upload and restore…**, and the primary **Run manual backup now** at the right. The list renders six columns: `NAME`, `KIND`, `CREATED`, `SIZE`, `DB REVISION`, `ACTIONS`. On a fresh install an empty state (*"No backups yet"*) takes the place of the table; run a manual backup or wait for the nightly auto job.

### Trigger a backup

1. Open `/admin/backup` (Admin sidebar → **Backup**).
2. Click **Run manual backup now**. The button is `super_admin`-only.
3. The portal queues a Celery task; the row appears in the table immediately with status `running` and a live-updating progress bar.
4. When the task completes, the row flips to `succeeded` and a **Download** link becomes available next to the timestamp.

![Admin backup — toast confirmation right after manual trigger](/img/screenshots/admin-backup-trigger-toast.png)

The list table shows: timestamp, size, an `auto` badge (set on backups created by Celery Beat), `Download`, and `Delete`. Auto-tagged backups display a lock icon, since they are subject to the **7-day automatic retention** policy and are pruned in chronological order. Manual backups have no automatic retention and are deleted only when you click `Delete`.

### Schedule via Celery Beat

Daily backups at **00:00 UTC** are scheduled by default in `apps/backend/tasks/backup.py` and require no additional configuration. The schedule is always-on in this release — there is no env toggle to disable it (a `BACKUP_DAILY_ENABLED` switch is on the roadmap). If you prefer a host-side scheduler instead of Celery Beat, treat the auto-backups as a safety net and add the cron / systemd recipes below; the workflows are independent.

### Upload + restore from the UI

**Upload and restore…** accepts a previously downloaded `.tar.gz` archive (the bundle that `scripts/backup.sh` produces).

1. Click **Upload and restore…** in the page header and select the archive (max **10 GB**; larger backups must use the CLI restore path). A confirmation dialog opens.
2. Read the warning in the dialog carefully. The restore overwrites the live database and workspace. The dialog also names the file you picked.
3. Type the word **`restore`** (lower case, exact match) into the confirmation field. The red **Restore** button stays disabled until the typing-gate matches.
4. Click **Restore**. **Cancel**, the close button or Escape closes the dialog without uploading anything.

![Restore confirmation dialog with the warning and a disabled Restore button (typing-gated to enable)](/img/screenshots/admin-backup-restore-modal.png)

Once the typing-gate matches, the destructive **Restore** button enables. The screenshot below captures the moment the gate unlocks — the typed `restore` token, the visible warning panel, and the now-actionable button:

![Admin backup — typing-gate satisfied, Restore button enabled](/img/screenshots/admin-backup-restore-typing-gate-enabled.png)

The frontend submits the form with an explicit `X-Confirm-Restore: yes` header alongside the typed confirmation; the backend validates **both** the header and the `super_admin` role before queuing the restore task. Missing or mismatched headers return **HTTP 412 (Precondition Failed)** with a problem document carrying `type=urn:trustedoss:problem:restore_confirmation_required` and `title="Restore confirmation header missing"`. The 412 status matches RFC 9110 §15.5.13 — the request shape is well-formed; what is missing is the destructive-restore precondition. The double-gate is deliberate — restore is destructive and irreversible.

Progress streams the same way as a manual backup. A completed restore flips the row to `succeeded` and the live application reflects the restored state immediately (existing JWTs are revoked because the user table itself is replaced).

## Schedule automated backups

`cron` is the simplest path:

<!-- docs-uat: id=backup-cron-schedule kind=shell ctx=host tier=nightly waiver=host-cron-scheduler-config -->
```bash
sudo crontab -e
# Minute Hour DoM Month DoW Command
0 3 * * *  cd /opt/trustedoss-portal && bash scripts/backup.sh >> /var/log/trustedoss-backup.log 2>&1
```

This runs at 03:00 host-local time daily. Adjust the hour to a quiet window for your stack.

For a managed scheduler (systemd timer), see the [systemd recipe](#systemd-timer-recipe) below.

## Backups on a Helm install {#helm}

The scripts in this guide drive `docker-compose` and do not apply to a
Kubernetes install. On Helm, the daily Celery Beat backup and the
`/admin/backup` page are the backup path, and the chart provides the storage
they write to.

**Where backups land.** The chart provisions a PVC named
`<release>-trustedoss-backups` and mounts it at `/opt/trustedoss/backups`
(`backups.mountPath`), with `BACKUPS_ROOT` pointing there. It is mounted on:

- the backend, which lists, downloads and deletes backups and stages an
  uploaded archive for restore;
- the security check worker (`worker-security-check`), which runs the backup
  and restore tasks.

All of these pods must see the same files, so on a multi-node cluster the PVC
must be `ReadWriteMany`, as for the scan workspace. Unless you set them,
`backups.persistence.accessMode` and `backups.persistence.storageClassName`
are taken from `workspace.persistence`, so the backup store lands on the class
your workspace already uses. The install notes warn when the effective class
is the cluster default with `ReadWriteMany`.

**Restoring by upload.** On ingress-nginx the restore path has its own limit
(10 GiB, see [Upload size limits](../installation/helm.md#upload-limits)) and
the upload is streamed to the backend. The backend writes it to its temporary
directory before copying it to the backup volume, so the node needs free space
for the archive. Uploads that take longer than your load balancer's own timeout
are cut off there.

**Upgrading from a chart without the backup volume.** The upgrade adds a new
PVC, and the backend and worker pods wait until it binds. Because it inherits
the workspace's access mode and class, an install whose workspace binds gets a
backup PVC on the same class. Before upgrading, set
`backups.persistence.storageClassName` explicitly if your workspace uses
`existingClaim` (the chart cannot see that claim's class), check that the
class can provision another `backups.persistence.size` volume, or point
`backups.persistence.existingClaim` at storage you created.

**Sizing.** A backup holds a compressed database dump and a tar of the scan
workspace, so it grows with the workspace rather than the database. Seven
daily `auto-` backups are kept, plus every manual backup until you delete it.
Budget roughly (dump + workspace) x 8 and set `backups.persistence.size`
(default `50Gi`).

```yaml
backups:
  persistence:
    storageClassName: nfs-rwx   # an RWX class on your cluster
    size: 200Gi
    # or bring your own claim:
    # existingClaim: trustedoss-backups
```

**Copy backups off the cluster.** Download a backup from `/admin/backup`, or
copy the directory out of a worker pod:

<!-- docs-uat: id=backup-helm-copy-off-cluster kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
POD=$(kubectl -n trustedoss get pod -l app.kubernetes.io/component=worker-security-check \
  -o jsonpath='{.items[0].metadata.name}')
kubectl -n trustedoss exec "$POD" -- ls -l /opt/trustedoss/backups
kubectl -n trustedoss cp "$POD:/opt/trustedoss/backups/auto-20260509T000000Z" \
  ./auto-20260509T000000Z
```

**Restore.** Use **Upload and restore** on `/admin/backup` (archives up to
10 GB). The uploaded archive is staged on the same PVC before the worker
restores it.

**Uninstall.** The chart annotates its PVC with
`helm.sh/resource-policy: keep`, so `helm uninstall` leaves the backups in
place. Delete the PVC yourself once you no longer need them, or set
`backups.persistence.keepOnUninstall: false`.

## Off-host storage

Local backups protect against database corruption but not against host loss. Move backups off-host as part of your retention policy:

<!-- docs-uat: id=backup-offhost-s3 kind=shell ctx=host tier=nightly waiver=external-s3-credentials -->
```bash
# Example: AWS S3 nightly sync (run after backup.sh)
aws s3 sync /opt/trustedoss-portal/backups/ \
  s3://acme-trustedoss-backups/ \
  --exclude "*" --include "*.sql.gz" --include "*.tar.gz" --include "manifest.json" \
  --storage-class STANDARD_IA
```

Other targets work the same way: `rclone copy` (Backblaze B2, Wasabi, GCS), `rsync` (NFS / SSH), or your existing backup agent.

## Restore from a backup

<!-- docs-uat: id=restore-cli kind=shell ctx=host tier=nightly waiver=interactive-hardcoded-dir-roundtrip-covered-by-install-uat -->
```bash
bash scripts/restore.sh backups/2026-05-09-030000
```

You will be prompted to confirm:

```text
About to restore from backups/2026-05-09-030000
! This will:
!   - REPLACE the current database content
!   - REPLACE /opt/trustedoss/workspace (if workspace.tar.gz present)
Continue? [y/N]
```

Type **`y`** to proceed.

The script:

1. Stops `backend`, `frontend`, `worker-scan`, `worker-default`, `worker-security-check`, `beat` (and `worker-engine`). Postgres + Redis stay up.
2. Restores `postgres.sql.gz` into the live database (`pg_dump --clean` drops objects first).
3. Restores `workspace.tar.gz` into `WORKSPACE_HOST_PATH` (existing files are removed first), and `security-checks.tar.gz` into the security check volume. Uploads that were still waiting when the backup was taken have no original, so those runs end as failed and their CI jobs have to upload again. A backup without this file leaves the volume as it is.
4. Restarts the application containers.
5. Verifies the live Alembic head matches `manifest.json` and warns if not.

A successful restore prints:

```text
✓ database restored
✓ workspace restored
✓ application restarted
✓ alembic head matches manifest (9f1c8d2a3b4e)

Restore complete
```

## Disaster-recovery runbook

If the host is lost entirely:

1. **Provision a replacement host** with the same OS / kernel / Docker version.
2. **Install the portal** with `bash scripts/install.sh`. Use the same public URL where possible (your DNS will repoint).
3. **Stop the stack** so you can swap state cleanly:

   ```bash
   docker-compose -f docker-compose.yml stop backend frontend worker-scan worker-default worker-security-check beat
   ```

4. **Copy a backup** from off-host storage:

   ```bash
   aws s3 cp s3://acme-trustedoss-backups/backups/2026-05-09-030000 \
     /opt/trustedoss-portal/backups/2026-05-09-030000 --recursive
   ```

5. **Restore:**

   ```bash
   bash scripts/restore.sh backups/2026-05-09-030000
   ```

6. **Sign in** as the original super-admin. Verify projects, scans, and audit log.

Step 5 (the restore itself) is the only step measured directly; see [Recovery objectives (RPO/RTO)](#recovery-objectives) above (~35 seconds at demo scale, growing with database size). Steps 1-2 (provisioning a replacement host, installing the portal) and the download in step 4 depend on your own infrastructure and network, and this repository has no basis for putting a number on them: budget those against your actual provisioning and transfer times rather than a fixed total.

## Forward-only migrations and restore

The portal does not support `alembic downgrade`. If you upgrade to a release whose migration leaves the schema in a state your **older** backup cannot consume directly, the restore script's manifest check will warn:

```text
! alembic head mismatch. expected=9f1c8d2a3b4e current=ab12cd34ef56
! Run: docker-compose -f docker-compose.yml exec backend alembic upgrade head
```

Resolution: the restored database is at the **older** head. The current container code is at the **newer** head. Two options:

1. **Roll the code back** — `IMAGE_TAG` in `.env` to the version that produced the backup, then `docker-compose -f docker-compose.yml up -d`. The schema and code now match.
2. **Re-apply forward migrations** — `alembic upgrade head` on the restored database. Forward-only data migrations should re-run cleanly because they are idempotent. **Test this in a staging environment first.**

We recommend option (1) for incident recovery and option (2) only as a deliberate planned step.

## Encrypted backups

The dump is plaintext SQL. To encrypt at rest:

<!-- docs-uat: id=backup-encrypt-gpg kind=shell ctx=host tier=nightly waiver=encrypt-at-rest-variant-needs-gpg-and-shred -->
```bash
bash scripts/backup.sh
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/postgres.sql.gz
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/workspace.tar.gz
shred -u backups/2026-05-09-030000/{postgres.sql.gz,workspace.tar.gz}
```

Restoring requires `gpg --decrypt` first, then the standard restore flow. Test the decrypt path quarterly.

## systemd timer recipe

If you prefer systemd timers over cron:

```ini
# /etc/systemd/system/trustedoss-backup.service
[Unit]
Description=BomLens Portal nightly backup

[Service]
Type=oneshot
WorkingDirectory=/opt/trustedoss-portal
ExecStart=/usr/bin/env bash scripts/backup.sh
StandardOutput=journal
StandardError=journal

# /etc/systemd/system/trustedoss-backup.timer
[Unit]
Description=BomLens Portal nightly backup timer

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable:

<!-- docs-uat: id=backup-systemd-enable kind=shell ctx=host tier=nightly waiver=host-systemd-timer -->
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trustedoss-backup.timer
```

## Verify it worked

After running a backup:

<!-- docs-uat: id=backup-verify-dir kind=manual tier=manual -->
1. The new directory under `backups/` exists with the three expected files.
<!-- docs-uat: id=backup-verify-manifest kind=manual tier=manual -->
2. `manifest.json` decodes as JSON and has a non-empty `alembic_head`.
<!-- docs-uat: id=backup-verify-gzip kind=manual tier=manual -->
3. `gunzip -t backups/.../postgres.sql.gz` succeeds (gzip integrity check).

After running a restore:

<!-- docs-uat: id=restore-verify-signin kind=manual tier=manual -->
1. The portal signs in cleanly with the credentials from the backup era.
<!-- docs-uat: id=restore-verify-counts kind=manual tier=manual -->
2. Project counts, scan counts, and audit-log row counts match expectations.
<!-- docs-uat: id=restore-verify-health kind=manual tier=manual -->
3. **/admin/health** is all green.

## Troubleshooting

:::info Logs to check first
- `docker-compose logs --tail=500 beat | grep daily-auto-backup` — beat scheduler fired the task on schedule?
- `docker-compose logs --tail=2000 worker-security-check | grep "backup\."`: task outcome (completed / failed / pruned / restored).
- `/admin/backup/list` API — most recent attempt + status.
:::

### `pg_dump` errors with permission denied

The script runs `pg_dump` inside the postgres container — there should be no host permission issue. Confirm `.env`'s `POSTGRES_USER` matches the live user:

<!-- docs-uat: id=backup-troubleshoot-roles kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml exec postgres \
  psql -U postgres -c '\du'
```

### Restore aborts at workspace step

The script runs `rm -rf "$WORKSPACE_HOST_PATH"` before extracting the tar. If the directory is on a read-only mount or is in use by another process, the rm fails. Free the mount and re-run.

### "alembic head mismatch" warning

See [forward-only migrations and restore](#forward-only-migrations-and-restore).

### Backup script silently succeeds with empty workspace tarball

`tar` skips files that change during the archive. Stop the worker before backup if your workspace churns aggressively:

<!-- docs-uat: id=backup-troubleshoot-stop-worker kind=shell ctx=host tier=nightly waiver=production-compose-worker-pause -->
```bash
docker-compose -f docker-compose.yml stop worker-security-check
bash scripts/backup.sh
docker-compose -f docker-compose.yml start worker-security-check
```

This trades a 30-second scan-pause window for a guaranteed-consistent workspace tar.

## Roadmap

The following affordances are referenced in early docs but are **not** shipped in this release:

- `BACKUP_DAILY_ENABLED=false` env toggle to opt out of the Celery Beat daily schedule (today the schedule is always-on; use the host scheduler in addition, not as a replacement).

## See also

- [Install](../installation/docker-compose.md)
- [Upgrade](../installation/upgrade.md)
- [Disk & system health](./disk-and-health.md)
- [Hardening](./hardening.md) - encrypting backups is one line item on a longer production checklist.
- [Postgres sizing and connection tuning](./postgres-tuning.md)
