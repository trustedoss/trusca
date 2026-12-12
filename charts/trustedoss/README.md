# BomLens Portal Helm chart

Production-complete Kubernetes deployment of [BomLens Portal](https://github.com/bomlens/bomlens-portal),
open-source SCA and security posture: dependencies, pipeline results, and
evidence in one place.

- **Chart version:** see `Chart.yaml` `version`
- **App version:** `appVersion` (the published container image tag)
- **License:** Apache-2.0

## What this chart deploys

| Workload | Kind | Notes |
|---|---|---|
| backend | Deployment | FastAPI API. `AUTO_MIGRATE=false` — migrations are run by the Job. |
| worker-scan | Deployment (+ optional HPA/KEDA) | Celery worker, scan pipeline only (cdxgen / scancode / Trivy). |
| worker-engine | Deployment, Role, ServiceAccount, NetworkPolicies | The BomLens engine worker, **on by default** (`worker.engine.enabled`). Consumes only the engine queue and creates one Job per engine container. Needs `networkPolicy` and shared storage; see Quick start. |
| worker-default | Deployment (+ optional HPA) | Celery worker, everything else (notifications, audit export, catalog refreshes). |
| worker-security-check | Deployment | Processes uploaded SARIF documents and runs backup and restore, one task at a time (`worker.securityCheck`). |
| beat | Deployment (replicas: 1) | Celery scheduler — singleton. |
| frontend | Deployment | React SPA on nginx (`:8080`). |
| postgres | StatefulSet | **Optional bundle** (`postgres.bundled`). |
| redis | Deployment | **Optional bundle** (`redis.bundled`). |
| migrate | Job (pre-install/pre-upgrade hook) | `alembic upgrade head` as the owner role. |
| ingress | Ingress | cert-manager TLS; API + SPA routing. |

The chart runs the BomLens engine by default (`env.scan.engine` and
`env.scan.containerEngine` are `bomlens`, `worker.engine.enabled` is `true`) and
refuses to render until it can run safely. The refusal lists everything missing at
once. To run the in-process engine instead, set `env.scan.engine=inprocess`,
`env.scan.containerEngine=inprocess` and `worker.engine.enabled=false`.

Vulnerability matching runs from the worker via `trivy sbom` against the
locally-cached Trivy DB — no external engine. Air-gapped sites override the
upstream OCI registry with `env.trivy.dbRepository`. See
[Vulnerability data (Trivy DB)](https://bomlens.github.io/bomlens-portal/docs/admin-guide/vulnerability-data).

## Quick start (bundled datastores, evaluation)

The chart is not published to a registry yet, so install it from a checkout.
Its `appVersion` also trails the current portal release — set `image.tag`
explicitly for anything but a look around. Both are tracked in
[issue #81](https://github.com/bomlens/bomlens-portal/issues/81).

Give the chart the address of the Kubernetes API server first
(`kubectl get endpoints kubernetes` shows the address and port), in a values
file such as `values.engine.yaml`:

```yaml
networkPolicy:
  enabled: true
  workerEngine:
    apiServerEgress:
      - to:
          - ipBlock:
              cidr: 10.0.0.1/32      # address from kubectl get endpoints kubernetes
        ports:
          - port: 6443
            protocol: TCP
```

```bash
git clone https://github.com/bomlens/bomlens-portal.git && cd bomlens-portal
helm install trustedoss ./charts/trustedoss \
  --namespace trustedoss --create-namespace \
  -f ../values.engine.yaml \
  --set env.secret.secretKey="$(openssl rand -hex 32)" \
  --set env.secret.apiKeyHmacSecret="$(openssl rand -hex 32)" \
  --set env.secret.githubAppEncryptionKey="$(openssl rand -base64 32 | tr '+/' '-_')" \
  --set postgres.auth.password="$(openssl rand -hex 24)" \
  --set ingress.host=trustedoss.example.com \
  --set env.corsAllowedOrigins=https://trustedoss.example.com
```

Prerequisites for the defaults: cert-manager installed with a `ClusterIssuer`
named `letsencrypt-prod` (override via `ingress.annotations`), an ingress
controller (default class `nginx`), and a `ReadWriteMany` StorageClass for the
shared scan workspace and the Trivy cache (`workspace.persistence.storageClassName`,
`trivyCache.persistence.storageClassName`); the engine needs both volumes persistent.
Also required by the default engine:

- A CNI that enforces NetworkPolicy (Calico, Cilium and others). The chart cannot
  check this. On a CNI that does not enforce it (a default flannel install, for
  example) the policies do nothing and the engine's no-network Jobs are not
  isolated; test that such a Job cannot reach outside the cluster.
- A namespace at Pod Security `baseline` or looser: stage 1 runs as root with
  `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID`.
- With external PostgreSQL or Redis, both
  `networkPolicy.workerScan.externalDatastoreEgress` and
  `networkPolicy.workerEngine.externalDatastoreEgress`.
- `networkPolicy.enabled` also turns on the worker-scan NetworkPolicy, which blocks
  private destinations such as an SMTP relay, webhook hosts, internal Git and an
  internal mirror until you list them in `networkPolicy.workerScan.extraEgress`.
- Air-gapped installs keep the in-process engine (engine images come from ghcr.io):
  set the three fallback values above.

The engine worker's Role cannot be narrowed by resource name and cannot limit a
created Pod's ServiceAccount or volumes, so a compromised worker could read the
release's Secrets through a Pod log. Restrict engine Job Pods with a
ValidatingAdmissionPolicy; see the administrator guide section `engine-helm`.

**Upgrading an existing release.** `helm upgrade` (also with `--reuse-values`)
fails until the values above or the three fallback values are supplied. To go back
to the in-process engine, change the engine values and upgrade; do not use
`helm rollback`, which removes the engine worker and leaves queued engine scans with
no consumer.

## Production (external managed datastores — recommended)

Prefer Cloud SQL / RDS + Memorystore / ElastiCache over the in-cluster bundles:

```yaml
postgres:
  bundled: false
redis:
  bundled: false
env:
  database:
    url: postgresql+asyncpg://app:***@cloudsql-proxy:5432/trustedoss
    ownerUrl: postgresql+asyncpg://owner:***@cloudsql-proxy:5432/trustedoss  # if role-separated
  redis:
    url: redis://memorystore:6379/0
  secret:
    existingSecret: trustedoss-prod-secrets   # carries DATABASE_URL_APP, DATABASE_URL_OWNER, REDIS_URL, SECRET_KEY, API_KEY_HMAC_SECRET, GITHUB_APP_ENCRYPTION_KEY
  corsAllowedOrigins: https://trustedoss.example.com
ingress:
  host: trustedoss.example.com
```

When `env.secret.existingSecret` is set, the chart renders **no** Secret; the
referenced Secret **must** carry all six keys: `DATABASE_URL_APP`,
`DATABASE_URL_OWNER`, `REDIS_URL`, `SECRET_KEY`, `API_KEY_HMAC_SECRET`,
`GITHUB_APP_ENCRYPTION_KEY`.

When it is unset (the chart renders its own Secret), `env.secret.secretKey`,
`env.secret.apiKeyHmacSecret` and `env.secret.githubAppEncryptionKey` are all
required: the release fails to render rather than silently deriving either of
the last two from `secretKey`. Generate the first two independently with
`openssl rand -hex 32` and `githubAppEncryptionKey` (URL-safe base64 of 32
bytes) with `openssl rand -base64 32 | tr '+/' '-_'`; never reuse `secretKey` for
another key, and never commit real values to a values file.

**Upgrade note (A5 follow-up).** Chart versions before this fix accepted a
blank `env.secret.apiKeyHmacSecret` and derived a value from `secretKey`
instead. If you installed or upgraded an earlier version with that field left
blank, set it explicitly to a freshly generated value before upgrading, or
the release fails with `env.secret.apiKeyHmacSecret is required ...`. A fresh
value rotates `API_KEY_HMAC_SECRET` and invalidates any HMAC-format API keys
issued since the A5 rollout (they must be reissued); bcrypt-format keys
issued before A5 are unaffected, since this key never verified them.

## Migrations (B3 design)

A Helm `pre-install` + `pre-upgrade` hook Job runs `alembic upgrade head` **once**
as the **owner** DB role (`DATABASE_URL_OWNER`). The application pods run with
`AUTO_MIGRATE=false`, so the Job is the sole migrator; the Postgres advisory lock
in `alembic/env.py` is only a safety net. Migrations are forward-only — the Job
never downgrades. Backend pods stay `NotReady` (`/health/ready` → 503) until the
schema is at HEAD, so traffic only reaches a migrated schema.

Hook ordering (bundled): Secrets (`-20`) → Postgres Service/StatefulSet (`-10`) →
migration Job (`-5`). The Job's init container waits for Postgres to accept
connections before alembic runs.

## Values reference

### Images

| Key | Default | Description |
|---|---|---|
| `image.backendRepository` | `ghcr.io/bomlens/bomlens-portal-backend` | API image. |
| `image.workerRepository` | `ghcr.io/bomlens/bomlens-portal-backend-worker` | Worker/beat/migrate image (ships alembic). |
| `image.frontendRepository` | `ghcr.io/bomlens/bomlens-portal-frontend` | SPA image. |
| `image.tag` | `0.11.0` | Tag for all three (lock-step with `appVersion`). Never `:latest`. |
| `image.backendDigest` / `image.workerDigest` / `image.frontendDigest` | `""` | Optional `sha256:` digest per image. When set the image renders as `repository@digest` and the tag is not used for it; empty keeps `repository:tag`. The worker digest also covers beat and the migration Job. A malformed digest fails the render. |
| `postgres.image.digest` / `redis.image.digest` | `""` | Same, for the bundled datastores. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | Private-registry pull secrets. |

### Application env

| Key | Default | Description |
|---|---|---|
| `env.appEnv` | `prod` | `APP_ENV`. |
| `env.logLevel` | `INFO` | `LOG_LEVEL`. |
| `env.corsAllowedOrigins` | `""` | `CORS_ALLOWED_ORIGINS` — **must** enumerate origins in prod (no wildcard). |
| `env.accessTokenExpireMinutes` | `30` | JWT access TTL. |
| `env.refreshTokenExpireDays` | `7` | JWT refresh TTL. |
| `env.database.url` | `""` | External runtime (app) DSN. Used when `postgres.bundled=false`. |
| `env.database.ownerUrl` | `""` | External owner/DDL DSN (migration Job). Falls back to `url`. |
| `env.redis.url` | `""` | External `REDIS_URL`. Used when `redis.bundled=false`. |
| `env.secret.githubAppEncryptionKey` | `""` | `GITHUB_APP_ENCRYPTION_KEY`, URL-safe base64 of 32 bytes. Required unless `existingSecret`; never the same value as `secretKey`. |
| `env.secret.existingSecret` | `""` | Pre-created Secret with all six keys; disables the chart Secret. |
| `env.secret.secretKey` | `""` | `SECRET_KEY` (>=32 chars). Required unless `existingSecret`. |
| `env.secret.apiKeyHmacSecret` | `""` | `API_KEY_HMAC_SECRET` (A5, >=32 chars), a dedicated key for hashing stored API-key secrets. Required unless `existingSecret` (the render fails rather than deriving one from `secretKey`; see the upgrade note above). Never the same value as `secretKey`. |
| `env.trivy.dbRepository` | `ghcr.io/aquasecurity/trivy-db` | `TRIVY_DB_REPOSITORY` — OCI registry the worker pulls the cached DB from. Override for an air-gapped mirror. |
| `env.trivy.dbRefreshHours` | `168` | `TRIVY_DB_REFRESH_HOURS` — beat cadence for the DB refresh task. |
| `env.trivy.dbCacheDir` | `/var/lib/trivy` | `TRIVY_DB_CACHE_DIR` — in-container path the cached DB lands at. |
| `env.trivy.timeoutSeconds` | `300` | `TRIVY_TIMEOUT_SECONDS` — per-invocation wall clock for `trivy sbom`. |
| `env.dbPool.*` | see `values.yaml` | Async + sync connection-pool sizing (B1). |
| `env.scan.*` | see `values.yaml` | Scan rate limit / concurrency cap / time limits (B1+A1). |
| `env.scancode.*` | see `values.yaml` | scancode license-detection guards (A2). |
| `env.extraEnv` | `{}` | Map of any other runtime variable, injected into backend / worker-scan / worker-default / beat. Non-secret values only. |
| `env.extraEnvFrom` | `[]` | Raw `envFrom` list, for Secrets you created yourself: OAuth, SMTP / Slack / Teams, the vendored-code service, Jira. |
| `env.extraVolumes` | `[]` | Raw `volumes` list, appended to backend / worker-scan / worker-default / beat. For a private certificate authority: mount the Secret holding your CA bundle. |
| `env.extraVolumeMounts` | `[]` | Raw `volumeMounts` list for the same four. Use `subPath` to land a Secret key as a file rather than a directory. |

### Workspace (shared scan volume)

| Key | Default | Description |
|---|---|---|
| `workspace.mountPath` | `/workspace` | `WORKSPACE_HOST_PATH`; mounted by backend + worker-scan + worker-default. |
| `workspace.persistence.enabled` | `true` | Provision a PVC. `false` → per-pod `emptyDir` (single-node only). |
| `workspace.persistence.accessMode` | `ReadWriteMany` | RWX is required on multi-node clusters. |
| `workspace.persistence.size` | `20Gi` | |
| `workspace.persistence.storageClassName` | `""` | Set an RWX class (nfs/efs/filestore/longhorn). |
| `workspace.persistence.existingClaim` | `""` | Use a pre-created PVC. |

### Backup store (`backups.*`)

The nightly backup (`trustedoss.backup.run`, 00:00 UTC) and the restore task
run on the security check worker; the backend's `/admin/backup` API reads and
writes the same directory. The chart mounts one volume at `backups.mountPath`
on those two pods and sets `BACKUPS_ROOT` there.

UPGRADE NOTE: upgrading from a chart without this volume adds a new PVC, and
the backend and worker pods do not start until it binds. Its access mode and
storage class default to whatever `workspace.persistence` uses, so an install
whose workspace already binds gets a backup PVC on the same class. Check
before upgrading if the workspace uses `existingClaim` (set
`backups.persistence.storageClassName` explicitly), if the class cannot
provision another volume of `backups.persistence.size`, or if you would rather
point `backups.persistence.existingClaim` at storage you created.

| Key | Default | Description |
|---|---|---|
| `backups.mountPath` | `/opt/trustedoss/backups` | `BACKUPS_ROOT`. |
| `backups.persistence.enabled` | `true` | Provision a PVC. `false` → per-pod `emptyDir`: backups vanish with the pod and the backend cannot see what a worker wrote. |
| `backups.persistence.accessMode` | `""` (inherits `workspace.persistence.accessMode`, `ReadWriteMany`) | RWX is required on multi-node clusters. |
| `backups.persistence.size` | `50Gi` | One backup is a pg_dump plus a tar of the workspace. Budget roughly (dump + workspace) x 8 for seven daily backups plus manual ones. |
| `backups.persistence.storageClassName` | `""` (inherits `workspace.persistence.storageClassName`) | Set an RWX class to override. With `workspace.persistence.existingClaim` the chart cannot see that claim's class, so set this explicitly. |
| `backups.persistence.existingClaim` | `""` | Use a pre-created PVC. |
| `backups.persistence.keepOnUninstall` | `true` | Annotate the chart's PVC with `helm.sh/resource-policy: keep` so `helm uninstall` leaves the backups. |

### Security check files (`securityChecks.*`)

Uploaded SARIF documents, mounted at `securityChecks.mountPath` on the backend
and the security check worker. Upgrading adds this PVC; its access mode and
storage class default to `workspace.persistence`, and the pods do not start
until it binds.

| Key | Default | Description |
|---|---|---|
| `securityChecks.persistence.enabled` | `true` | Provision a PVC. `false` is for evaluation only: the two pods do not share the files. |
| `securityChecks.persistence.size` | `10Gi` | Cleaned copies are kept as evidence, so the volume grows with the number of uploads. |
| `securityChecks.persistence.accessMode` / `storageClassName` | `""` | Inherit `workspace.persistence`. |
| `securityChecks.persistence.existingClaim` | `""` | Use a pre-created PVC. |

### Bundled PostgreSQL (`postgres.*`)

| Key | Default | Description |
|---|---|---|
| `postgres.bundled` | `true` | Run Postgres in-cluster. `false` → use `env.database.*`. |
| `postgres.image.tag` | `17.2-alpine` | Pinned (CLAUDE.md #9). |
| `postgres.auth.username` / `password` / `database` | `trustedoss` / `""` / `trustedoss` | Owner role. `password` required when bundled. |
| `postgres.auth.roleSeparation` | `false` | L1 split: DML-only app role + owner role for DDL. |
| `postgres.auth.appUsername` / `appPassword` | `trustedoss_app` / `""` | Runtime role (required when role-separated). |
| `postgres.service.port` | `5432` | |
| `postgres.persistence.*` | enabled, `10Gi`, RWO | StatefulSet PVC. |
| `postgres.resources` | see `values.yaml` | |

### Bundled Redis (`redis.*`)

| Key | Default | Description |
|---|---|---|
| `redis.bundled` | `true` | Run Redis in-cluster. `false` → use `env.redis.url`. |
| `redis.image.tag` | `7.4-alpine` | Pinned (CLAUDE.md #9). |
| `redis.service.port` | `6379` | |
| `redis.persistence.enabled` | `false` | Broker queue is transient; enable for at-least-once across restarts. |
| `redis.resources` | see `values.yaml` | |

### Migration Job (`migrationJob.*`)

| Key | Default | Description |
|---|---|---|
| `migrationJob.enabled` | `true` | Run the pre-install/pre-upgrade alembic Job. |
| `migrationJob.backoffLimit` | `3` | Retries (alembic upgrade head is idempotent). |
| `migrationJob.activeDeadlineSeconds` | `1800` | Ceiling so a wedged migration cannot block a release. |
| `migrationJob.ttlSecondsAfterFinished` | `600` | Job GC TTL. |
| `migrationJob.resources` | see `values.yaml` | |

### Workloads

| Key | Default | Description |
|---|---|---|
| `backend.replicaCount` | `2` | |
| `backend.uvicornWorkers` | `4` | W1: real knob, injected as `UVICORN_WORKERS` (`deployment-backend.yaml`) which `apps/backend/Dockerfile.prod`'s CMD reads at container start. Also what the connection-budget formula (see NOTES.txt) multiplies `env.dbPool.size`/`maxOverflow` by. |
| `backend.port` | `8000` | |
| `backend.healthPath` / `readyPath` | `/health` / `/health/ready` | Liveness / readiness (schema-gated). |
| `backend.podDisruptionBudget.maxUnavailable` | `1` | W8: renders `pdb-backend.yaml` unconditionally (no toggle; this closes an existing availability gap). `1` never blocks eviction, including at `replicaCount: 1`. |
| `backend.topologySpreadConstraints` | hostname + zone, `ScheduleAnyway` | W8: spreads backend pods across nodes/zones (`deployment-backend.yaml`) so draining one node cannot take every replica down at once. Soft (`ScheduleAnyway`) so a single-node cluster still schedules; set `[]` to disable. |
| `worker.queues.scan` / `worker.queues.default` | `trustedoss.scan` / `trustedoss.default` | S3: the two Celery queue names. `default` is unchanged from the pre-split single queue (`task_default_queue`). Cross-checked against `tests/contracts/queue-names.json`, which `apps/backend/tasks/celery_app.py`'s `task_routes` also reads. |
| `worker.subscriptions.scan` | `["trustedoss.scan","trustedoss.default"]` | Queues worker-scan consumes. Keeps the default queue so it can drain a pre-split scan message left there; narrow after confirming that queue has drained (see "Queue split transition"). |
| `worker.subscriptions.default` | `["trustedoss.default"]` | Queues worker-default consumes. Deliberately excludes the scan queue: a worker-default that took it could pick up an hour-long scan and the short tasks it exists to serve would queue behind it. |
| `worker.scan.replicaCount` | `2` | Prefer scaling pods over `concurrency`. |
| `worker.scan.concurrency` | `2` | Prefork slots per pod. |
| `worker.scan.autoscaling.enabled` | `false` | Optional autoscaler (off by default). |
| `worker.scan.autoscaling.mode` | `cpu` | `cpu` (HorizontalPodAutoscaler) or `queue` (KEDA ScaledObject on the scan queue's depth). See "Queue-depth autoscaling (KEDA)" below. Scan-worker-only - the default worker has no `mode` key. |
| `worker.scan.terminationGracePeriodSeconds` | `4200` (70 min) | S4: must clear the backend's scan hard time limit (`scan_hard_time_limit_seconds()`, default 3900s) with margin, so a scaled-down or evicted pod finishes an in-flight scan instead of losing it to a redelivery-from-zero. |
| `worker.scan.extraEnv` / `extraVolumes` / `extraVolumeMounts` | `{}` / `[]` / `[]` | Issue #400: private package-registry auth for source-scan dependency resolution (Maven/npm/pip). Scoped to worker-scan alone, unlike the chart-wide `env.extraEnv`/`extraVolumes` above. See the worked example in `values.yaml`. |
| `worker.default.replicaCount` | `1` | Notifications / audit export / catalog refreshes / the scan-schedule poll. |
| `worker.default.concurrency` | `4` | Higher than the scan worker's default - none of these tasks fork a full pipeline. |
| `worker.default.autoscaling.enabled` | `false` | CPU-based only (no `mode` key - see S3's judgment call in `values.yaml`). |
| `worker.default.terminationGracePeriodSeconds` | `3900` (65 min) | S3: sized off `BACKUP_SUBPROCESS_TIMEOUT`'s default (3600s, `apps/backend/tasks/backup.py`) + the same 300s margin S4 uses, not the scan worker's 4200s - this worker never runs a scan task. |
| `beat.resources` | see `values.yaml` | Singleton scheduler. |
| `frontend.replicaCount` | `2` | |
| `frontend.port` / `healthPath` | `8080` / `/healthz` | |
| `*.resources` | see `values.yaml` | `requests` + `limits` set on every container. |

### Queue split transition (S3)

Chart versions before this unit rendered ONE worker Deployment consuming ONE
queue (`trustedoss.default`) for everything - the scan pipeline and every
other task (notifications, backups, audit export, catalog refreshes) shared
it, so a hour-long scan could sit an alert behind it. This unit splits that
into `worker-scan` (`deployment-worker-scan.yaml`, subscribes to
`worker.queues.scan`) and `worker-default`
(`deployment-worker-default.yaml`, subscribes to `worker.queues.default` -
the same string the old single queue used).

For one release after the split, **both** worker kinds subscribed to **both**
queues, which is what made the split safe to roll out: the old single-queue
worker was being drained and replaced, and anything it had not yet picked up
was sitting in `worker.queues.default`, possibly including scan-pipeline
messages dispatched before the upgrade.

That window is closed. `worker.subscriptions.default` is now
`["trustedoss.default"]`, because a worker-default that also took the scan
queue can pick up an hour-long scan and the short, frequent tasks it exists
to serve then queue behind it, which is the isolation the split was for.

`worker.subscriptions.scan` still lists both. worker-scan is the kind that
can actually run a scan task, so it stays able to drain a pre-split scan
message still sitting in `worker.queues.default` in a cluster upgrading late.

**Narrowing worker-scan too (once you have confirmed it is safe):**

1. Confirm the pre-split single-queue worker has been fully replaced -
   `kubectl get deploy -l app.kubernetes.io/name=trustedoss` should show
   `-worker-scan` and `-worker-default`, no bare `-worker` Deployment left
   over from a pre-S3 release.
2. Confirm `worker.queues.default`'s backlog from before the upgrade has
   drained. `LLEN trustedoss.default` on the broker (or, if
   `QUEUE_BACKLOG_METRICS_ENABLED=true`, the `bomlens_portal_broker_queue_backlog`
   metric with `queue="trustedoss.default"`, M2) should be back to its
   steady-state depth, not still working through a pre-upgrade spike.
3. `helm upgrade <release> . --set worker.subscriptions.scan={trustedoss.scan}`.
   No template changes needed - this is a values-only edit. After it lands,
   `worker-scan` only drains `worker.queues.scan`; a scan message that lands
   on the default queue will sit unconsumed, so step 2 matters.

If you are not sure whether it is safe yet, leave the default. The only cost
of worker-scan also listening to the default queue is that it services some
short-task traffic alongside worker-default, which is not incorrect, just not
fully narrowed.

### Queue-depth autoscaling (KEDA)

`worker.scan.autoscaling.mode: queue` scales the scan-worker Deployment on
the scan queue's length (`LLEN` on the Redis list named by
`worker.scan.autoscaling.queue.queueName`, which defaults to
`worker.queues.scan`) instead of CPU utilization. This matters for this
workload specifically: cdxgen and Trivy pipelines spend most of their time
waiting on the network or disk, not burning CPU, so a CPU-based HPA can read
"idle" while the scan queue backs up - see
`concurrency-scaling-plan-2026-08-22.md` §1.1 for the diagnosis this unit
(S5) responds to. This mode is scoped to the scan worker only - the default
worker (`worker.default.autoscaling`) is CPU-based only, since its tasks are
short and their CPU draw tracks their actual load reasonably well (S3
judgment call, see `values.yaml`'s `worker.scan.autoscaling.mode` comment).

This mode is **opt-in and requires [KEDA](https://keda.sh)** (a CNCF
project, Apache-2.0, not a vendor product) **already installed in the
cluster**, with its CRDs (`ScaledObject`, `TriggerAuthentication`, both
`keda.sh/v1alpha1`) present. This chart does not install KEDA and cannot
detect whether it is installed: `helm template` and `helm lint` never
contact a cluster, so they cannot see whether a CRD exists. Concretely:

- `worker.scan.autoscaling.mode` stays at its default (`cpu`) → nothing
  changes. `hpa-worker-scan.yaml` renders exactly as `hpa-worker.yaml`
  always did; the KEDA template (`scaledobject-worker-scan.yaml`) renders
  nothing at all, whether or not KEDA is installed. **A default install is
  never affected by this feature.**
- `worker.scan.autoscaling.mode: queue` on a cluster **without** KEDA
  installed: `helm template`/`helm lint` still succeed (they only check the
  chart's own YAML), but `helm install`/`helm upgrade` fails at apply time
  with `no matches for kind "ScaledObject" in version "keda.sh/v1alpha1"`.
  Install KEDA first (`helm install keda kedacore/keda -n keda
  --create-namespace`, see KEDA's own docs), then retry.
- `worker.scan.autoscaling.mode: queue` on a cluster **with** KEDA
  installed: `scaledobject-worker-scan.yaml` renders a `ScaledObject`
  targeting the scan-worker Deployment; `hpa-worker-scan.yaml` renders
  nothing. KEDA creates and manages its own `HorizontalPodAutoscaler` from
  the `ScaledObject` - this chart deliberately never renders both at once,
  since two HPAs on one `scaleTargetRef` would fight each other over the
  replica count.

Connection details for the Redis read (`worker.scan.autoscaling.queue.redis.*`)
default to the chart's own bundled Redis (`redis.bundled: true`, no
password). KEDA's `redis` scaler wants `host:port`, not a connection-string
DSN, so this chart does not attempt to parse `env.redis.url` - and when
`env.secret.existingSecret` is set, `REDIS_URL`'s actual value is never
visible to Helm at render time at all, so there would be nothing to parse in
that case regardless. Point `worker.scan.autoscaling.queue.redis.address`
(and, if it requires auth, `passwordSecretName`/`passwordSecretKey`) at your
own Redis / Memorystore when `redis.bundled: false`.

`worker.scan.autoscaling.minReplicas`/`maxReplicas` and
`worker.scan.terminationGracePeriodSeconds` apply the same way under either
mode - S4's termination grace period is what makes a KEDA-triggered
scale-down safe for a scan already in flight;
`worker.scan.autoscaling.queue.cooldownPeriod` (default matches the grace
period, 4200s) is what keeps KEDA from being eager to scale down in the
first place.

### Ingress

| Key | Default | Description |
|---|---|---|
| `ingress.enabled` | `true` | |
| `ingress.className` | `nginx` | |
| `ingress.host` | `""` | **Required** when enabled. |
| `ingress.annotations` | cert-manager + nginx timeouts | `cert-manager.io/cluster-issuer` drives TLS issuance. |
| `ingress.uploads.enabled` | `true` | One more Ingress per large upload path, ingress-nginx only. |
| `ingress.uploads.<name>.bodySize` | `11m` / `33m` / `101m` / `10241m` | `securityCheck`, `sbom`, `sourceArchive`, `backupRestore`. |
| `ingress.tls.enabled` | `true` | |
| `ingress.tls.secretName` | `""` | Defaults to `<fullname>-tls`. |

### Metrics and ServiceMonitor (`metrics.*`)

| Key | Default | Description |
|---|---|---|
| `metrics.enabled` | `false` | Sets `METRICS_ENABLED=true`, which turns on `/metrics` on the backend. Replaces setting it through `env.extraEnv`. |
| `metrics.token.existingSecret` | `""` | Secret you created holding the scrape token. The backend reads it as `METRICS_TOKEN`; the ServiceMonitor presents it as a bearer token. |
| `metrics.token.key` | `METRICS_TOKEN` | Key inside that Secret. |
| `metrics.serviceMonitor.enabled` | `false` | Render a `monitoring.coreos.com/v1` ServiceMonitor for the backend Service. Requires `metrics.enabled` (the render fails otherwise) and the Prometheus Operator CRDs. |
| `metrics.serviceMonitor.interval` / `scrapeTimeout` | `60s` / `10s` | |
| `metrics.serviceMonitor.labels` | `{}` | Extra labels, for a Prometheus whose `serviceMonitorSelector` matches on them. |
| `metrics.serviceMonitor.namespace` | `""` | Namespace for the ServiceMonitor; empty means the release namespace. A token Secret must exist in that namespace. |

The Ingress routes `/metrics` to the backend, so once metrics are on the
endpoint is reachable wherever the Ingress is. Set a token unless that is
what you want.

### NetworkPolicy (`networkPolicy.*`)

Off by default. `networkPolicy.enabled: true` renders one NetworkPolicy for
worker-scan, the pod that runs scanned projects' build tooling. It denies all
ingress and allows egress only to cluster DNS, the bundled Postgres and Redis
pods, the public internet on ports 443, 80, 22 and 9418 (minus private,
carrier-grade NAT, link-local and loopback ranges, which is where pod, Service
and node addresses and the cloud metadata endpoint usually are), and the rules
you add. A public address, such as a managed cluster's public API endpoint on
443, stays reachable; the chart's ServiceAccounts mount no token. Other
workloads are not covered. It needs a CNI that enforces NetworkPolicy.

The policy applies to every task worker-scan runs. While
`worker.subscriptions.scan` keeps the default queue (the default), that
includes email notifications (SMTP, often to a relay on a private address) and
ticket / webhook posts (often to internal hosts), which then fail only when
worker-scan takes them. Narrow worker-scan to the scan queue first, or add
those hosts to `extraEgress`; NOTES.txt warns while both are on. On a cluster
with NodeLocal DNSCache (169.254.20.10, hostNetwork), add a rule for that
address on port 53 to `extraEgress`.

| Key | Default | Description |
|---|---|---|
| `networkPolicy.enabled` | `false` | Render the policy. |
| `networkPolicy.workerScan.dns` | kube-dns in `kube-system`, UDP/TCP 53 | `namespaceSelector`, `podSelector` and `ports` for the DNS rule. `null` drops the rule. |
| `networkPolicy.workerScan.externalDatastoreEgress` | `[]` | Raw egress rules for an external Postgres / Redis. Required when either is not bundled; the render fails without them. |
| `networkPolicy.workerScan.internet.enabled` | `true` | `false` on an air-gapped cluster; list mirrors in `extraEgress`. |
| `networkPolicy.workerScan.internet.ports` | 443, 80, 22, 9418 (TCP) | |
| `networkPolicy.workerScan.internet.ipBlocks` | `0.0.0.0/0` and `::/0` with private ranges excepted | Add to `except` if your cluster uses public address space internally. |
| `networkPolicy.workerScan.extraEgress` | `[]` | Raw egress rules appended as-is: an internal package mirror, a source-code host, a proxy. |

### Scheduling

`nodeSelector`, `tolerations`, `affinity`, `podAnnotations`, `serviceAccount.create`,
`serviceAccount.annotations` apply to the workloads.

## Verify locally

```bash
helm lint charts/trustedoss \
  --set env.secret.secretKey=x..32.. --set env.secret.apiKeyHmacSecret=y..32.. \
  --set postgres.auth.password=pw --set ingress.host=h.example.com
helm template trustedoss charts/trustedoss \
  --set env.secret.secretKey=x..32.. --set env.secret.apiKeyHmacSecret=y..32.. \
  --set postgres.auth.password=pw --set ingress.host=h.example.com
```
