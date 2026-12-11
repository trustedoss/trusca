---
id: dynamic-scan-executor
title: Dynamic scan executor
description: How the opt-in local_docker executor launches per-environment build sidecars over the host Docker socket, the security defaults that contain an untrusted build, and how to configure it safely on-prem.
sidebar_label: Dynamic scan executor
sidebar_position: 9
---

# Dynamic scan executor

Some projects cannot be analysed by reading their manifests alone — an Android app, for instance, needs its Gradle build to run before cdxgen can see the resolved dependency graph. The **dynamic scan executor** runs the SBOM-generation stage (build-prep + cdxgen) inside a *per-environment* container that already carries the right toolchain. A build is arbitrary code execution, so this page is mostly about containment.

:::note Audience
`super_admin` operating an **on-prem, single-tenant** portal, comfortable editing `.env` and running `docker-compose`. The default executor needs no setup — read this only if you are turning on `SCAN_EXECUTOR=local_docker`. For the per-scan lifecycle, see [Scans](../user-guide/scans.md).
:::

:::danger `local_docker` no longer runs scans
A worker that can reach the Docker API now refuses every task but the BomLens engine's, so `SCAN_EXECUTOR=local_docker` cannot be used on a scan worker. See [step 1](#give-the-worker-docker-access) below; the rest of this page describes the executor for reference.
:::

## Two executors

| Executor | What runs the build | When to use |
|---|---|---|
| `inprocess` (default) | The Celery worker runs cdxgen as a worker-local subprocess, exactly as before. | Everything that builds inside the worker image (npm, Maven, pip on the worker's toolchain). |
| `local_docker` | The worker launches a per-environment **sidecar** container (currently the Android SDK image, `sbom-scanner-android-sdk<API>`) over the host Docker socket, runs build-prep + cdxgen there, and collects the resulting CycloneDX SBOM. | On-prem when a project needs a toolchain the worker image does not carry. |

`local_docker` falls back to `inprocess` for any environment that has no routed image and for a worker without the Docker CLI — so turning it on never breaks the scans that already worked.

### Which environments are routed

By default `SCAN_LOCAL_DOCKER_ENVS=android` — **only Android** routes to a sidecar. This is deliberate. We measured the same projects through the all-in-one worker and through the dedicated cdxgen language images: for `node`, `go`, `rust`, `ruby`, `java`, `python`, `php`, and `dotnet` the component counts are **identical** (the worker already carries those toolchains, and cdxgen resolves the transitive graph the same way). Android is the one real gap — the worker has no Android SDK, so the Gradle plugin cannot resolve the dependency graph and yields **0** components, while the SDK sidecar yields the full graph.

So routing those other languages buys you no detection improvement on-prem. If you want each language build to run **isolated** from the worker anyway, widen the set:

<!-- docs-uat: id=dynamic-scan-executor-routed-envs kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
SCAN_LOCAL_DOCKER_ENVS=android,node,go,rust,ruby,java,python,php,dotnet
```

Or route every environment with the `all` sentinel, rather than enumerating each one:

<!-- docs-uat: id=dynamic-scan-executor-routed-envs-all kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
SCAN_LOCAL_DOCKER_ENVS=all
```

This is the setting to use when the source being scanned is not trusted (for example, a large cohort of public repositories pulled in for validation rather than a customer's own code): a hand-written list is one missed language away from an unsandboxed build running arbitrary code on the worker, and `all` also covers `cpp`, `mixed`, and `unknown`, which fall back to the all-in-one image and are easy to leave off a manual list.

Each routed language pulls its cdxgen image on first use (multi-GB each). The language images are pinned by the `CDXGEN_IMAGE_TAG` (`v12`) tag, so they are accepted without the unpinned-image override; only Android's `:latest` needs `SCAN_ANDROID_IMAGE_TAG` pinned.

:::warning On-prem, single-tenant only
`local_docker` gives the worker access to the host Docker socket, which is **root-equivalent control of the host**. The repositories it scans are untrusted input — a malicious `build.gradle` or Gradle plugin runs as part of the build. Never enable this on a multi-tenant or internet-exposed deployment. The multi-tenant SaaS path is a separate, sandboxed model (see [Limitations](#limitations)).
:::

## What contains the build

These defaults are applied by the executor in code — you do not have to set them to get them. They exist because the sidecar runs untrusted build code.

- **Volume scope.** The strategy is `named` by default: the sidecar mounts **only** `SCAN_WORKSPACE_VOLUME` (the scan tree) and nothing else. The alternative, `volumes_from`, re-mounts *every* worker volume — including the cosign SBOM-signing key — into the untrusted build. It is refused unless you set both `SCAN_VOLUMES_FROM_ACK=1` and `SCAN_WORKER_CONTAINER`. Leave it on `named`.
- **Capabilities.** The sidecar runs with `--cap-drop=ALL` and only the minimal set added back (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`), plus `--security-opt no-new-privileges` so the build cannot escalate.
- **Resource bounds.** `--memory 4g`, `--cpus 2`, and `--pids-limit 4096` are on by default. An untrusted build cannot OOM the host or fork-bomb it.
- **Environment.** The sidecar receives only `HOME`, `FETCH_LICENSE`, and `CDXGEN_DEBUG_MODE`. Worker secrets are never passed through.
- **Image pinning.** A `:latest` tag is refused (core rule #9). Pin `SCAN_ANDROID_IMAGE_TAG` to a semver (`v1.0.0`) or a `sha256:<digest>`. For local development only, `SCAN_ALLOW_UNPINNED_IMAGE=1` lifts the refusal.
- **Secret masking.** PEM private-key blocks that appear on the sidecar's stderr are masked before the line reaches the scan log.

## Turn it on (opt-in)

The worker image already ships with the Docker CLI, so the only decisions are how the worker reaches Docker and how the sidecar's network is isolated.

### 1. Give the worker Docker access {#give-the-worker-docker-access}

This step can no longer be taken on a worker that runs scans. The worker that runs `local_docker` sidecars needs the Docker API, and that same worker also runs the scanned project's build whenever an environment is not routed, plus every other scan and default-queue task. Code from a scanned repository on a worker with the Docker API can start a privileged container and take the host, so BomLens Portal now refuses it:

- A worker where `DOCKER_HOST` is set, a Docker socket is mounted at `/var/run/docker.sock` or `/run/docker.sock`, or the name `docker-socket-proxy` resolves runs the BomLens engine's tasks only. Every other task, the source scan task included, fails with that reason.
- Build preparation, cdxgen and govulncheck refuse to start on such a worker.

A deployment that mounted the socket or set `DOCKER_HOST` on its scan worker for `local_docker` therefore stops scanning until that access is removed; `docker-compose.dev.yml` no longer mounts the socket. For builds isolated in their own containers, use the BomLens engine, which keeps the Docker API on a worker of its own ([Scan engine](#scan-engine)). `local_docker` is not recommended for any deployment and will be removed.

### 2. Isolate sidecar egress

A Gradle build needs to reach package registries (Google's Maven, Maven Central), so the sidecar keeps internet egress — but it must not be able to reach `postgres`, `redis`, or the backend. Put the sidecar on a **separate** network from the app services by setting `SCAN_SIDECAR_NETWORK` to the dedicated `scan-egress` network (defined in compose):

<!-- docs-uat: id=dynamic-scan-executor-network kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env — <project> is the compose project prefix
SCAN_SIDECAR_NETWORK=<project>_scan-egress
```

If you leave `SCAN_SIDECAR_NETWORK` unset, the sidecar lands on the default bridge — where it can reach internal services — and the worker logs a startup **warning**. In production, constrain egress further to only the registries you need (Google, Maven) with a firewall or egress proxy.

### 3. Pin the workspace volume and the image

Set `SCAN_WORKSPACE_VOLUME` to the compose-prefixed volume name, and pin the sidecar image to a fixed version:

<!-- docs-uat: id=dynamic-scan-executor-pins kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env
SCAN_EXECUTOR=local_docker
SCAN_WORKSPACE_VOLUME=trustedoss-portal_scan-workspace   # compose-prefixed name
SCAN_ANDROID_IMAGE_TAG=v1.0.0                            # semver or sha256:<digest>
```

Recreate the workers after editing `.env` (`docker-compose -f docker-compose.yml up -d worker-scan worker-default`). The executor keys are read at runtime via `os.getenv`.

## Verify it worked

<!-- docs-uat: id=dynamic-scan-executor-verify-routing kind=manual tier=manual -->
1. Trigger a source scan against an Android project. The worker log shows the executor routing to the sidecar (the resolved image tag and `local_docker` strategy are logged at the start of the SBOM stage), not an in-process cdxgen subprocess.
<!-- docs-uat: id=dynamic-scan-executor-verify-sidecar kind=manual tier=manual -->
2. While the scan runs, `docker ps --filter label=bomlens_portal.role=scan-sidecar` lists exactly one sidecar. Inspect it: `docker inspect <id>` shows `CapDrop: [ALL]`, the named workspace volume as its only mount, and the `scan-egress` network.
<!-- docs-uat: id=dynamic-scan-executor-verify-sbom kind=manual tier=manual -->
3. The scan reaches `succeeded` with a non-empty component count, and the sidecar is gone from `docker ps` after completion.

## Limitations

:::warning Orphan sidecar after a hard kill
On a graceful scan finish the executor removes its sidecar. On a hard `SIGKILL` of the worker, a sidecar can be orphaned. Identify orphans by the label `bomlens_portal.role=scan-sidecar` (`trusca.role=scan-sidecar` for a sidecar started before 0.27.0) and remove them by hand; an automatic reaper is a follow-up increment.
:::

- **Multi-tenant SaaS is out of scope.** This model trusts the host boundary, which a single tenant controls. The SaaS path uses a Kubernetes Job per scan with a gVisor sandbox instead — a separate follow-up increment, not this executor.
- **Only the Android environment is routed today.** Every other environment still runs `inprocess`; `local_docker` adds environments incrementally.

## Scan engine {#scan-engine}

:::info The BomLens engine is the default under compose and Helm
Under `docker-compose.yml` and in the Helm chart the BomLens engine runs source and container image scans, and `inprocess` is the way back. On compose, set `SCAN_ENGINE=inprocess` and `SCAN_CONTAINER_ENGINE=inprocess` (see [Turn the engine off](#engine-turn-off)). On Helm, set three values (see [The engine on Helm](#engine-helm)). An air-gapped install keeps the in-process engine, because the engine pulls its images from ghcr.io when a scan needs them.
:::

`SCAN_EXECUTOR` above decides where cdxgen runs. `SCAN_ENGINE` decides which engine produces the scan result at all: `inprocess` (the default in the code and the demo; `docker-compose.yml` and the Helm chart set `bomlens`) is the worker's own pipeline of build preparation, cdxgen, scancode and Trivy; `bomlens` hands SBOM generation, licence detection and vulnerability matching to the BomLens image, and BomLens Portal keeps everything it does with the result (persistence, signing, licence policy, approvals, the build gate, notifications). `SCAN_EXECUTOR` has no effect on a BomLens scan.

`SCAN_ENGINE` covers source scans. Container image scans have their own setting, `SCAN_CONTAINER_ENGINE`, with the same two values, so you can move one scan kind to the engine, compare the results, and move the other later. See [Container image scans on the engine](#engine-container-scans).

### How a BomLens scan runs {#engine-how-it-runs}

After the worker fetches the source, it runs up to four containers, one after another, and waits for each to exit:

1. **Plan.** The BomLens image in `MODE=PLAN` reads the source (read-only) and writes an execution plan: which cdxgen language image resolves the dependencies, pinned by digest, and with which arguments. The progress view shows this as preparation.
2. **Stage 1.** The language image the plan names resolves the dependencies and writes the first SBOM. This is the only container that runs the scanned project's build tooling, and the only one with network access.
3. **Restore, when stage 1 was killed.** A stage 1 that ran out of memory or past its time limit cannot put the source tree back the way it found it, so the worker runs the same stage 1 again in restore-only mode, without network.
4. **Stage 2.** The BomLens image post-processes the SBOM, detects licences and runs Trivy. It runs whatever stage 1's exit code: when stage 1 left no SBOM, BomLens reads the manifests directly (direct dependencies only) and records SBOM generation as degraded, so the scan succeeds with a warning on the project Overview instead of failing.

When the plan says the project is not supported (an Android project, whose SDK image BomLens does not publish), stages 1 and 3 are skipped and stage 2 runs on its own, with the same degraded result.

The worker then checks the result manifest against the BomLens engine contract (major version 1 only; any other major is refused with the version in the scan error), checks each output file against the size and SHA-256 the manifest recorded, and persists the SBOM and the Trivy report through the same code as an in-process scan. The licenses scancode detected in the project's own files (the `bomlens-deep-license` image) are saved as detected licenses, as the in-process scancode stage saves them. One difference: when that scancode result does not match its recorded SHA-256 or is not valid JSON, the whole scan fails, because the engine's output is checked for integrity first; in process, a scancode problem only marks the step as degraded. A result over `SCANCODE_MAX_RESULT_BYTES` is not read and marks the step as degraded on both paths. Registry license lookups the engine did not make within its time budget appear in the same Overview notice as in-process lookups, and the folders BomLens left out as not shipped (tests, examples, benchmarks) are recorded in the scan metadata under `scope_filter`, with the patterns and the manifest files it skipped. A BomLens step that degraded is listed on the project Overview like any other step. The Overview shows the step and its reason; the engine's own explanation (for SBOM generation that found manifests but no components, the manifests and the resolver steps that failed, such as `gradle-dependencies`) is kept in the scan metadata under `stage_outcomes.<stage>.engine_detail`, up to 300 characters with credentials and control characters removed, and in the worker's `bomlens_stage_degraded` warning. A vulnerability scan that did not produce a result fails the scan rather than reading as zero findings.

### Container image scans on the engine {#engine-container-scans}

With `SCAN_CONTAINER_ENGINE=bomlens`, a container scan goes to the engine worker instead of `trivy image` in the scan worker. The worker first applies the same checks as the default engine: the scan must still be queued (a scan cancelled while it waited is not started), and the image's registry must be in `CONTAINER_SCAN_ALLOWED_REGISTRIES` when that list is set. It then runs one container, the BomLens image in `MODE=IMAGE`:

- **No Docker socket.** syft reads the image straight from its registry; the Docker daemon is never asked to pull it. Trivy reads the licences of Debian packages from the same registry and matches the SBOM against the worker's Trivy database, mounted read-only, as stage 2 of a source scan does. The same [database age rule](#engine-trivy-db-age) applies.
- **A registry image reference only.** The reference must follow Docker's form, `[registry/]name[:tag][@sha256:digest]`, and is handed to the engine as `registry:<reference>`, so the engine reads a registry and nothing else: an archive path (`docker-archive:`, `oci-archive:`), a folder (`oci-dir:`, `dir:`) or a scheme such as `https://` fails the scan before any container starts. BomLens Portal container scans take an image reference only, so there is no uploaded image archive to pass on.
- **The worker's own non-root user**, with every capability dropped, a read-only root filesystem, a scratch `/tmp` from the workspace, and the `SCAN_SIDECAR_PIDS_LIMIT`, `SCAN_SIDECAR_MEMORY` and `SCAN_SIDECAR_CPUS` limits. A worker that runs as root is refused rather than running the container as root. Its mounts are the scan's output and scratch folders and the Trivy database, nothing else. On the workspace volume (`SCAN_DOCKER_VOLUME_STRATEGY=named`, the compose default) they are mounted with `volume-nocopy`, so the folders stay the worker's: without it Docker gives an empty folder the owner of the mount point in the image, root, and the container cannot write its result.
- **`SCAN_BOMLENS_NETWORK`** for the registry, under the same checks as stage 1, and the same proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), passed by name only. `SCAN_BOMLENS_IMAGE_TIMEOUT_SECONDS` limits the run; the container carries the scan and deadline labels, so the reaper removes it when the scan is cancelled or the deadline passes.

The result goes through the same reader as a BomLens source scan: the image's packages with their declared licences and dependency links, its vulnerabilities, the base OS and its end-of-life flag, and the engine's step records. A vulnerability scan that did not end `ok` fails the scan. The scan record keeps `scan_engine` (with `input_kind` `image`) and `scan_engine_run` (with `mode` `image`, the reference the engine received and its exit code). The progress view shows the same steps as the default engine.

When the container ends without writing its result manifest, the scan fails with how it ended and the last lines it wrote, for example `scan engine: BomLens MODE=IMAGE exited 1 without writing a result manifest; last output: ... Permission denied`. The scan's error carries up to 3 lines of 100 characters each, and the worker log's `bomlens_engine_no_result` error up to 20 lines of 300 characters, both with credentials and control characters removed. Stage 2 of a source scan is reported the same way (`BomLens stage 2 exited ...`). `scan_engine` then holds only the engine's name, image and digest, with an empty `run_status`, so a failed run is never read as an earlier run of the same scan.

Two differences from the default engine to know before you switch:

- **Private registries are refused.** The default engine hands Trivy a stored registry credential as a file outside the scan workspace and keeps it out of the scanner's environment (see [Private registries](../user-guide/scans.md#private-registries)). The engine container can be given neither: its mounts come only from the scan workspace, which backups archive, and an environment variable would put the credential in the environment of the tools that parse the image. So when the image's registry has a stored credential in the scan's organization, the scan fails before any container starts with `registry '<host>' has a stored registry credential, and the BomLens engine does not pass registry credentials to its container; scan this image with SCAN_CONTAINER_ENGINE=inprocess`. The credential is not read. A registry with no stored credential is read anonymously, as the default engine reads it.
- **Addresses are refused unless you list them.** With `CONTAINER_SCAN_ALLOWED_REGISTRIES` empty, an image whose registry is an IP address (any address, in any spelling) or the local machine (`localhost`, `*.localhost`) fails before any container starts with `registry '<host>' is an IP address or the local machine, and CONTAINER_SCAN_ALLOWED_REGISTRIES is empty; the BomLens engine reads such a registry only when the list names it`. Name it in the list to allow it. A registry name that resolves to a private address is not caught by this check; block that on the egress network (below).
- **The tag is resolved by the engine.** A reference with a tag is read as the registry serves it when the container starts; pass a digest (`name@sha256:...`) to fix the exact image. The engine records the reference it received, not a digest it resolved.

### Trivy database age {#engine-trivy-db-age}

The two engines treat an old Trivy database differently. Stage 2 is told how old the worker's database may be: twice the refresh interval `TRIVY_DB_REFRESH_HOURS` in whole days, rounded up, plus two days, and never more than 30 days (16 days with the default weekly refresh), counted from when the database was built. When the database is older, BomLens marks the vulnerability scan as degraded and the scan fails with `the vulnerability scan degraded (unavailable)`. An in-process scan keeps going with an old database and reports the vulnerabilities it knows. With the weekly refresh, one failed refresh leaves a database about 14 days old and BomLens scans go on; a second failure in a row makes them fail until a refresh succeeds. The **Trivy DB** card under `/admin/health` marks the database stale at 7 days and very stale at 14, before scans fail. If BomLens scans start failing this way, refresh the database as described in [Vulnerability data](./vulnerability-data.md#how-the-lifecycle-works).

### What each engine container gets {#engine-containers}

The plan is output of a container that read the scanned source, so the worker treats it as untrusted input and decides how every container runs:

- **Images pinned by digest.** The BomLens images are pinned in the BomLens Portal release. A stage 1 image must come from a repository in `SCAN_BOMLENS_STAGE1_REPOSITORIES`, or from under `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` when that is set, and carry a digest; `:latest` is refused everywhere. Stage 2 takes only its image and its two mount paths from the plan; its user, entrypoint, arguments, working directory and network are fixed by BomLens Portal.
- **Mounts from the scan's workspace only.** A plan names a mount by role (source, output, helper file, restore state), never by host path. The worker maps each role to a folder under the scan's own workspace and refuses a path that leaves it or passes through a symbolic link. A mount over a system path, the Docker socket, or the paths BomLens Portal mounts itself (`/tmp`, `/trivy-db`) is refused. The one exception is the plan's Trivy database role for stage 2, accepted only read-only at exactly `/trivy-db`; the worker connects its own Trivy database there. Each container is created first and started only when the mounts and settings the daemon recorded (user, capabilities, memory, network, no privileged mode, no devices) are exactly the ones asked for.
- **Read-only root filesystem**, with a scratch `/tmp` from the workspace. Stage 1 can be given a writable root with `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT=false` (see the table below).
- **The sidecar hardening above**: `--cap-drop ALL` with the minimal set added back, `no-new-privileges`, and the `SCAN_SIDECAR_PIDS_LIMIT`, `SCAN_SIDECAR_MEMORY` and `SCAN_SIDECAR_CPUS` limits, with no swap.
- **No network**, except stage 1, which joins `SCAN_BOMLENS_NETWORK`. The worker refuses `host`, `none`, `bridge` and `default` (on the default bridge, containers reach each other), the compose networks `trustedoss` and `trustedoss-docker-api`, an ID in place of a name, any network the worker itself is on (by name or ID), and refuses to run stage 1 at all when it cannot read its own networks. Create a network of your own for `SCAN_BOMLENS_NETWORK`, as described below; a value of `bridge` that worked on an earlier release is now refused. Stage 2 reads the worker's Trivy database read-only instead of downloading one, so the vulnerability data matches what the rest of BomLens Portal uses.
- **Only allow-listed environment variables**, never the worker's environment. Pass-through names such as `GOPROXY`, `GOSUMDB` and, for stage 1 only, `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` (either case) are copied from the engine worker's environment when set. A proxy on the worker's own loopback address (`127.0.0.1`, `localhost`, `::1`) is not passed on, because inside the container that address is the container itself. A proxy URL with credentials in it reaches the build that runs the scanned project's code, so give the build credentials that are scoped to reading packages. The worker hands the values to the Docker CLI in a file only its own user can read, removed as soon as the container is created, so the values appear neither on a command line nor in a process listing. They do stay in the engine container's environment, where `docker inspect` on that container shows them until the container is removed.
- **A deadline.** Every engine container carries labels with its scan and the time it must be gone. The engine worker removes it (through the same runner package that started it) when its scan is no longer running or the deadline has passed: every five minutes, and right away when a scan is cancelled. A container left behind by a worker that was killed is therefore removed within minutes.

### Which worker runs what {#engine-workers}

The Docker API can start a privileged container, so only one worker can reach it, and that worker never runs code from a scanned repository:

| Worker | Queues | Docker API | Runs |
|---|---|---|---|
| `worker-engine` (started with the stack under compose, and by the Helm chart by default) | `trustedoss.engine` only | through `docker-socket-proxy` | the BomLens source and container scan tasks and the engine-container reaper |
| `worker-scan` | `trustedoss.scan`, `trustedoss.default` | none | in-process scans (build preparation, cdxgen, scancode, Trivy), in-process container scans, SBOM scans, reachability (govulncheck) |
| `worker-default` | `trustedoss.default` | none | notifications, retention, catalog refreshes |

The engine worker does not run the in-process pipeline: a source scan goes to it only when `SCAN_ENGINE=bomlens` was set when the scan was queued (a container scan, `SCAN_CONTAINER_ENGINE=bomlens`), and the task it receives can only run the engine. Both directions are also checked on the worker itself. A worker that can reach the Docker API (`DOCKER_HOST` set, a Docker socket at `/var/run/docker.sock` or `/run/docker.sock`, or the name `docker-socket-proxy` resolving) runs the engine's tasks only and refuses any other, and build preparation, cdxgen and govulncheck refuse to start on such a worker; the task fails with that reason instead of running. `worker-engine` also takes no Celery remote control (`CELERY_WORKER_REMOTE_CONTROL=false`), so a broadcast on the broker cannot drive it: a cancelled engine scan stops at its next stage, and the reaper removes its containers.

### The engine under compose {#engine-turn-on}

`scripts/install.sh` and `scripts/upgrade.sh` prepare the host for the engine: they write `SCAN_WORKSPACE_VOLUME` and `SCAN_TRIVY_CACHE_VOLUME` (`<project>_workspace` and `<project>_trivy-cache`) into `.env` when those are empty, and create the egress network `trustedoss-scan-egress` when it does not exist. An air-gapped install (`--offline`, or an older one with `TRIVY_DB_BOOTSTRAP_ON_START=false`) gets `SCAN_ENGINE=inprocess` and `SCAN_CONTAINER_ENGINE=inprocess` instead. Values you set are never overwritten. If you run `docker-compose` without those scripts, do the same by hand, as below.

`worker-engine` reaches Docker through the filtered proxy in `docker-compose.yml`, never through the raw socket. The proxy answers container and image calls only and refuses `exec`, volumes, networks, swarm, system and build calls. It does not inspect the body of a container-create request; the limits in the previous sections are applied by the worker. The engine mounts parts of the workspace volume with `volume-subpath` and refuses to run on a Docker API older than 1.45 (Docker Engine 26).

Because the proxy lets a container-create request through as it is, whoever takes control of the engine worker process can start a container with any setting, including one that has access to the host. Code from a scanned repository does not run on that worker, but treat it as having the same reach as the Docker daemon. On a host that is shared with other services or teams, either run the portal on a dedicated host or a Docker daemon in rootless mode, or [keep the in-process engine](#engine-turn-off). The installer does not set up rootless mode, and the engine is not tested on it.

<!-- docs-uat: id=dynamic-scan-executor-engine-proxy kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# Once: the network stage 1 reaches the package registries on, with
# containers on it unable to reach each other
docker network create --opt com.docker.network.bridge.enable_icc=false \
  trustedoss-scan-egress

# In the portal's .env (<project> is the compose project name). Set either
# or both: SCAN_ENGINE for source scans, SCAN_CONTAINER_ENGINE for container
# image scans
SCAN_ENGINE=bomlens
SCAN_CONTAINER_ENGINE=bomlens
SCAN_WORKSPACE_VOLUME=<project>_workspace
SCAN_TRIVY_CACHE_VOLUME=<project>_trivy-cache

# Start the stack: the engine worker and its Docker API proxy start with it, and
# the API, beat and workers read the new values
docker-compose up -d
```

`SCAN_BOMLENS_NETWORK` defaults to `trustedoss-scan-egress` in compose. To limit stage 1 and the image scans to the registries you use, add an egress firewall to that network.

The image reference, and with it the host an image scan connects to, is chosen by whoever starts the scan. Even with the address check above, a registry name can resolve to an address inside your network, so block private, loopback and link-local destinations for containers on the egress network. On a Linux Docker host, the `DOCKER-USER` chain filters container traffic before Docker's own rules:

<!-- docs-uat: id=dynamic-scan-executor-engine-egress-firewall kind=shell ctx=host tier=manual waiver=host-firewall-change -->
```bash
# The egress network's bridge interface
BR=br-$(docker network inspect -f '{{.Id}}' trustedoss-scan-egress | cut -c1-12)

# Refuse private, loopback, link-local (cloud metadata) and shared-address
# destinations from it
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 \
           169.254.0.0/16 100.64.0.0/10; do
  sudo iptables -I DOCKER-USER -i "$BR" -d "$net" -j REJECT
done
```

Rules added with `iptables` are lost on reboot unless you save them (for example with `iptables-save` and your distribution's persistence service). If a registry or proxy you need is in one of these ranges, add an `ACCEPT` rule for it above the `REJECT` rules and name it in `CONTAINER_SCAN_ALLOWED_REGISTRIES`.

:::warning Set `SCAN_ENGINE=bomlens` only with the engine worker running
Source scans queued with `SCAN_ENGINE=bomlens`, and container scans queued with `SCAN_CONTAINER_ENGINE=bomlens`, go to `trustedoss.engine`, which only `worker-engine` consumes. Without it they stay queued, and a project with a queued scan does not start another, so the project's scans stop until the engine worker runs or the queued scans are cancelled. Under compose the engine worker starts with the stack. Start it before setting either to `bomlens` on a stack that has it stopped, and set both to `inprocess` before stopping it.
:::

When several BomLens Portal installations share one Docker daemon, give each its own `BOMLENS_PORTAL_INSTANCE_ID`. Engine containers carry it as the `bomlens_portal.instance` label, and each installation's reaper removes only its own. Before 0.27.0 the variable was `TRUSCA_INSTANCE_ID` and the label `trusca.instance`: the old variable is still read, with a deprecation warning, while the new one is unset, and for one release the reaper also removes this installation's containers that carry the old label.

When `SCANCODE_ENABLED` is on, stage 2 uses the published BomLens variant with scancode (`bomlens-deep-license`), so first-party licence detection still runs.

The scope filter settings carry over: with `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED=false` (or `SCAN_SCOPE_FILTER_ENABLED=false`) BomLens keeps the test, example and benchmark trees it otherwise leaves out of the SBOM.

:::tip Run the Docker daemon with user namespaces
The engine's containers run as root inside the container. With the daemon's `userns-remap` setting, or a rootless Docker daemon, that root is an unprivileged user on the host, which limits what a container escape could reach. Both are daemon settings outside BomLens Portal; turn one on where the host allows it.
:::

### The engine on Helm (default) {#engine-helm}

The chart runs the same engine on Kubernetes, and it is on by default: `env.scan.engine` and `env.scan.containerEngine` are `bomlens` and `worker.engine.enabled` is `true`. Instead of the Docker API, the engine worker creates one Job of one Pod for each engine container in its own namespace, through the Kubernetes API with its own ServiceAccount token.

Because the engine needs isolation the chart cannot create by itself, the chart refuses to render until the values below are in place. The refusal is one message that lists everything missing at once, ends with the way back to the in-process engine, and points to this section.

- **Shared storage.** The workspace and the Trivy database must be on persistent claims (`workspace.persistence.enabled` and `trivyCache.persistence.enabled`, both on by default) that several pods can mount at once (`ReadWriteMany`, the chart's default access mode). The Jobs run on any node and mount the same claims the worker does, each by the sub-path it needs. An `emptyDir` cannot be shared. On NFS-backed storage that squashes root, stage 1's ownership changes can fail; check a scan on your storage before you rely on it.
- **A NetworkPolicy and a CNI that enforces it** (Calico, Cilium and others): `networkPolicy.enabled: true`. The Jobs that must have no network (the execution plan, stage 2, the source restore) are selected by the label the runner puts on them and get no ingress and no egress. On a cluster whose CNI does not enforce NetworkPolicy the policies are accepted and do nothing, so those Jobs are not isolated. The chart cannot tell, so this is yours to check.
- **A route to the Kubernetes API.** The chart cannot know where the API server is, so `networkPolicy.workerEngine.apiServerEgress` is required. `kubectl get endpoints kubernetes` shows the address and port.
- **Pod Security `baseline` or looser for the namespace.** Stage 1 runs as root with `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID` and `SETUID` after every other capability is dropped, which `restricted` refuses. The Jobs are created in the engine worker's namespace, which is the namespace of the release. Give each BomLens Portal installation its own namespace.
- **External PostgreSQL or Redis.** The chart cannot tell where an external datastore lives, so with `postgres.bundled: false` or `redis.bundled: false` it needs two lists of rules: `networkPolicy.workerScan.externalDatastoreEgress` (for `worker-scan`) and `networkPolicy.workerEngine.externalDatastoreEgress` (for the engine worker). Both are required.

A minimal values block:

```yaml
networkPolicy:
  enabled: true
  workerEngine:
    apiServerEgress:
      - to:
          - ipBlock:
              cidr: 10.0.0.1/32      # from `kubectl get endpoints kubernetes`
        ports:
          - port: 6443
            protocol: TCP
```

With an external PostgreSQL and Redis, add the datastore rules to both workers:

```yaml
networkPolicy:
  workerScan:
    externalDatastoreEgress: &datastores
      - to:
          - ipBlock:
              cidr: 10.20.0.5/32      # PostgreSQL
        ports:
          - port: 5432
            protocol: TCP
      - to:
          - ipBlock:
              cidr: 10.20.0.6/32      # Redis
        ports:
          - port: 6379
            protocol: TCP
  workerEngine:
    externalDatastoreEgress: *datastores
```

Anything missing is reported in one render, for example `networkPolicy.workerEngine.apiServerEgress is required with worker.engine.enabled`, followed by `Or keep the in-process engine: set env.scan.engine=inprocess, env.scan.containerEngine=inprocess and worker.engine.enabled=false`.

:::caution Turning on networkPolicy also restricts worker-scan
`networkPolicy.enabled: true` switches on two sets of policies: the engine's, and the one for `worker-scan` (see [Network policy for the scan worker](../installation/helm.md#network-policy)). `worker-scan` may then reach only DNS, the datastores and the public internet on a few ports, and every private range is excluded. SMTP relays, webhook and ticket hosts, internal Git servers and internal package mirrors on private addresses are blocked until you add them to `networkPolicy.workerScan.extraEgress`. Review the egress your install depends on before you upgrade.
:::

#### Limits of the engine worker's permissions

The engine worker's Role allows `create`, `get`, `list` and `delete` on Jobs, `get`, `list` and `delete` on Pods, and `get` on Pod logs (`templates/rbac-worker-engine.yaml`). Kubernetes RBAC cannot narrow that to particular Jobs by name, and it cannot limit which ServiceAccount or volumes a Pod it creates may use. A process that controls the engine worker can therefore create a Pod in the same namespace that mounts any Secret there, including the release's own (`SECRET_KEY`, the database password), and read it back through the Pod log. This needs no `secrets` permission.

The engine worker does not run code from the scanned repository, which is why that code cannot reach this path by itself; the exposure is a compromise of the worker process. Two measures reduce it:

- Restrict what an engine Job's Pod may contain with a `ValidatingAdmissionPolicy` (or your admission controller), for example by allowing only the ServiceAccount, the volumes and the images the engine uses. The chart does not install one.
- Give BomLens Portal its own namespace, so a Pod created through this path cannot mount Secrets that belong to other workloads. This does not protect the release's own Secrets, which live in the same namespace; the admission policy does.

:::warning NetworkPolicy has no effect on a CNI that does not enforce it
`networkPolicy.enabled: true` only creates the policy objects. On a CNI that does not enforce NetworkPolicy (for example a default flannel install) the Jobs that must have no network, the execution plan and stage 2, are not isolated, and the chart cannot detect this. Before you rely on the engine, confirm that your CNI enforces NetworkPolicy, and test it: start a scan, and from one of the no-network Jobs try to open a connection to somewhere outside the cluster. It must fail. The `engine-kind` workflow in the repository runs such a network check on a throwaway cluster.
:::

#### Keep the in-process engine

To run the in-process engine on Helm, set these three values together. Setting an engine to `bomlens` while `worker.engine.enabled` is `false` is refused, because those scans would wait for a worker that does not exist:

```yaml
env:
  scan:
    engine: inprocess
    containerEngine: inprocess
worker:
  engine:
    enabled: false
```

With them, none of the engine requirements above apply, and the `worker-engine` Deployment, its Role, ServiceAccount and NetworkPolicies are not rendered. An air-gapped install must use them, because the engine images come from ghcr.io (see [Offline install](./offline-install.md#bomlens-engine-images)).

#### Upgrade and rollback

`helm upgrade` on an existing release fails until you supply the values above or the three fallback values. `--reuse-values` does not avoid this: the new defaults are not in the old values, so the same checks apply. Supply the values on the upgrade, and upgrade while no scan is running, because scans queued before the upgrade finish on the engine they were queued for.

To go back, change the engine values first and upgrade again: set `env.scan.engine` and `env.scan.containerEngine` to `inprocess`, let queued engine scans finish or cancel them, then set `worker.engine.enabled: false`. Do not use `helm rollback` for this. It removes the engine worker and leaves queued engine scans with no consumer, and a project with a queued scan does not start another.

What the chart creates for it:

- A `worker-engine` Deployment that consumes only the engine queue (`trustedoss.engine`), with Celery remote control off, as in compose.
- A namespaced Role that allows `create`, `get`, `list` and `delete` on Jobs, `get`, `list` and `delete` on Pods and `get` on Pod logs, bound to the engine worker's ServiceAccount and no other. The engine worker is the only workload that is given a token; every other ServiceAccount, and the Jobs' own, has none. Nothing is granted outside the namespace.
- A ServiceAccount for the Jobs with no Role and no token, so a build that runs inside a Job cannot reach the API.
- NetworkPolicies for the engine worker (DNS, the datastores and the API server; no ingress and no internet), for the Jobs without a network (nothing at all) and for the Jobs with one (DNS and the registries on ports 443 and 80, never the private ranges). `networkPolicy.engineJobs` and `networkPolicy.workerEngine` hold their extras, for an internal mirror or a proxy.

The engine has no network name to set here: `SCAN_BOMLENS_NETWORK` is a Docker setting and the chart does not use it. The cluster's policies take its place.

**Proxy credentials.** A proxy address with a login can only be handed to a Job as a reference into a Secret. Give `worker.engine.credentials.existingSecret`, or `worker.engine.credentials.data` for the chart to create one, with a key named after each variable (`HTTPS_PROXY`). With neither, a worker whose environment holds a proxy address with a login refuses to run a scan rather than start Pods that point at a Secret that does not exist. A proxy address without a login needs nothing.

The Jobs' own settings are under `worker.engine.jobs` (pull secrets, node selector, priority class, `fsGroup`) and become the `SCAN_ENGINE_K8S_*` variables in the environment reference. To turn the engine off, see [Upgrade and rollback](#engine-helm) above.

<!-- docs-uat: id=dynamic-scan-executor-engine-helm-verify kind=manual tier=manual -->
To check it on a cluster: `kubectl -n <namespace> get deployment <release>-trustedoss-worker-engine`, run a scan, and watch `kubectl -n <namespace> get jobs -l app.kubernetes.io/part-of=bomlens-engine`: each engine container appears as a Job and is gone within about ten minutes of ending. The `engine-kind` workflow in the repository does this on a throwaway cluster, with a source scan, an image scan, and checks of the network and the token.

### Licences of the engine images {#engine-image-licences}

The engine images are not part of BomLens Portal's images, Helm chart or offline bundle. The engine worker pulls them when a scan needs them and runs each as a separate container. Each image carries its own licence terms, which are summarised in section 4 of `THIRD_PARTY_NOTICES.md`.

| Image | Source | Licence | Notices and source inside the image |
|---|---|---|---|
| `ghcr.io/sktelecom/bomlens` | https://github.com/sktelecom/bomlens | Apache-2.0 | `LICENSE`, `NOTICE` and `THIRD_PARTY_LICENSES.md` in `/usr/local/lib/sbom/notices/` |
| `ghcr.io/sktelecom/bomlens-deep-license` | https://github.com/sktelecom/bomlens | Apache-2.0; adds scancode-toolkit (Apache-2.0 AND CC-BY-4.0) and LGPL components (7-Zip on linux/amd64, intbitset, chardet) | The same notices, and the source for 7-Zip and intbitset in `/usr/share/bomlens/sources/` |
| `ghcr.io/cdxgen/*` (stage 1, chosen by the plan) | https://github.com/CycloneDX/cdxgen | Apache-2.0 for cdxgen; the base image's terms for the rest | Differs by base image. `cdxgen-python312`, for example, is built on SUSE BCI and carries the SUSE BCI licence |

The tag and digest of the two BomLens images are `BOMLENS_IMAGE_DEFAULT` and `BOMLENS_DEEP_LICENSE_IMAGE_DEFAULT` in `apps/backend/core/config.py`. The cdxgen images a BomLens release can choose, with their digests, are listed in `/usr/local/lib/sbom/cdxgen-images.json` inside the BomLens image. BomLens Portal does not run the BomLens firmware image.

To read an image's licence labels before you mirror it:

<!-- docs-uat: id=dynamic-scan-executor-engine-image-labels kind=shell ctx=host tier=manual waiver=needs-registry-access -->
```bash
skopeo inspect --override-os linux --override-arch amd64 \
  docker://ghcr.io/cdxgen/cdxgen-python312@sha256:<digest> | grep -i -E 'licenses|eula'
```

If you mirror these images into your own registry and make that registry available to others, you take on the licence obligations of each image, including passing on its notices and offering the corresponding source where its licence requires that.

### Turn the engine off {#engine-turn-off}

Both services have `restart: unless-stopped` and start with every `docker-compose up -d`, so stopping them is not enough to keep them off; the proxy keeps the Docker API open while it runs. With both engines set back to `inprocess` they only idle. To remove them, stop and remove them explicitly, and start the stack with `--scale worker-engine=0 --scale docker-socket-proxy=0` from then on:

<!-- docs-uat: id=dynamic-scan-executor-engine-off kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env
SCAN_ENGINE=inprocess
SCAN_CONTAINER_ENGINE=inprocess

docker-compose up -d    # the API, beat and workers read both settings again

# Once the engine worker is idle: remove engine containers still left (a scan
# in flight when the worker stops leaves its container behind). <instance> is
# BOMLENS_PORTAL_INSTANCE_ID, "default" unless you set it. Run it a second time
# with trusca.instance for containers started before 0.27.0.
docker ps -aq --filter label=app.kubernetes.io/part-of=bomlens-engine \
  --filter label=bomlens_portal.instance=<instance> | xargs -r docker rm -f

docker-compose stop worker-engine docker-socket-proxy
docker-compose rm -f worker-engine docker-socket-proxy
```

Scans already queued for the engine stay queued until the engine worker runs again; cancel them, or start the two services once more to let them finish.

### Check that it ran {#engine-verify}

<!-- docs-uat: id=dynamic-scan-executor-engine-verify-log kind=manual tier=manual -->
- The `worker-engine` log shows `bomlens_engine_start`, then a `bomlens_container_start` and a `bomlens_container_exit` for each container, the exit with its exit code.

<!-- docs-uat: id=dynamic-scan-executor-engine-verify-metadata kind=manual tier=manual -->
- The scan's metadata carries `scan_engine` (the BomLens version, image digest and each step's status) and `scan_engine_run` (the plan status, stage 1's exit code, whether it was killed and whether the source was restored). For a container scan, `scan_engine.input_kind` is `image` and `scan_engine_run` holds `mode` `image`, the reference the engine received and its exit code.

### Not in this preview {#engine-not-yet}

- Reusing the SBOM of an earlier scan with an unchanged dependency set: a BomLens scan always runs the engine.
- Private package-registry credentials for stage 1 (the `/etc/bomlens-portal/registry` files the in-process pipeline reads), and the SCANOSS step.
- Private container registries for image scans: an image whose registry has a stored credential is refused (see [Container image scans on the engine](#engine-container-scans)).
- A proxy that inspects container-create requests, and running the engine's containers under a separate runtime.

## Environment variable reference

These mirror the **Dynamic scan executor** section of `.env.example`. All are read at runtime via `os.getenv`. Edit `.env` and recreate the workers with `docker-compose up -d`. See [Environment variables → Scan pipeline](../reference/env-variables.md#scan-pipeline) for the canonical reference.

| Key | Default | Description |
|---|---|---|
| `SCAN_EXECUTOR` | `inprocess` | `inprocess` runs cdxgen as a worker subprocess; `local_docker` launches a per-environment sidecar over the Docker socket (on-prem only). |
| `SCAN_ENGINE` | `inprocess` | `bomlens` runs source scans on the BomLens engine (see [Scan engine](#scan-engine)). `docker-compose.yml` and the Helm chart set `bomlens`; the code and the demo default to `inprocess`. |
| `SCAN_CONTAINER_ENGINE` | `inprocess` | `bomlens` runs container image scans on the BomLens engine (see [Container image scans on the engine](#engine-container-scans)). Any other value reads as `inprocess`. `docker-compose.yml` and the Helm chart set `bomlens`. |
| `SCAN_BOMLENS_IMAGE_TIMEOUT_SECONDS` | `1800` | Time limit of one BomLens image scan. A scan past it is stopped and fails. |
| `SCAN_BOMLENS_IMAGE` | pinned in the release | BomLens image for the plan and stage 2. An override must be `repo:tag@sha256:...` with a tag other than `latest`. |
| `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` | pinned in the release | BomLens variant with scancode, used for stage 2 when `SCANCODE_ENABLED` is on. Same pinning rule. |
| `SCAN_BOMLENS_NETWORK` | empty (compose: `trustedoss-scan-egress`) | Network for stage 1, which resolves dependencies from the package registries, and for the image scans, which read images from their registries. Empty refuses both, as do `host`, the compose networks `trustedoss` and `trustedoss-docker-api`, and any network the worker itself is on. |
| `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` | empty | Where stage 1's cdxgen language images are pulled from: everything before the image name, for example `registry.example/mirror/cdxgen/`. Empty pulls them from `ghcr.io/cdxgen/`. Passed to the execution plan as BomLens's `CDXGEN_IMAGE_PREFIX`; the digests stay the published ones, so the mirror must hold every platform under the same digest. It needs a path after the registry host, and should name a path that holds only the cdxgen images (for a pull-through cache, down to `/<proxy-project>/cdxgen/`). See [Offline install → Stage 1 images](./offline-install.md#bomlens-stage1-images). |
| `SCAN_BOMLENS_STAGE1_REPOSITORIES` | empty (`ghcr.io/cdxgen/`) | Comma-separated repository prefixes, each ending in `/`, that a plan's stage 1 image must start with. Empty allows `ghcr.io/cdxgen/`, or only `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` when that is set; the image prefix is always allowed. |
| `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT` | `true` | `false` gives stage 1 a writable root filesystem, which Python's `pip install` build preparation needs; the build then runs with a writable image. |
| `SCAN_BOMLENS_STAGE1_TIMEOUT_SECONDS` | `1800` | Time limit of stage 1 before it is killed and the source is restored. |
| `SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS` | `1800` | Time limit of stage 2. A stage 2 that is killed fails the scan. |
| `SCAN_TRIVY_CACHE_VOLUME` | empty | Named volume of the worker's Trivy database, mounted read-only into stage 2 (compose: `<project>_trivy-cache`). |
| `SCAN_LOCAL_DOCKER_ENVS` | `android` | Comma-separated environments routed to a sidecar, or `all` to route every one. Only `android` is a detection gap; widen for per-build isolation (see below). |
| `SCAN_DOCKER_VOLUME_STRATEGY` | `named` | `named` mounts only the workspace volume into the sidecar; `volumes_from` re-mounts every worker volume (refused without the ack below, and always refused by the BomLens engine); `bind` is for the BomLens engine on a worker that runs on the Docker host itself. |
| `SCAN_WORKSPACE_VOLUME` | — | Required for `named`: the compose-prefixed workspace volume name (e.g. `trustedoss-portal_scan-workspace`). Unset falls back to in-process. |
| `SCAN_WORKSPACE_MOUNT` | `/tmp/trustedoss` | Mount point of the workspace volume inside the sidecar (production: `/workspace`). |
| `SCAN_WORKER_CONTAINER` | — | Required for `volumes_from`: explicit reference to the worker container. |
| `SCAN_VOLUMES_FROM_ACK` | — | Set `1` to accept the `volumes_from` over-share. Not recommended — it exposes the cosign signing key to the build. |
| `SCAN_SIDECAR_PIDS_LIMIT` | `4096` | Process limit on the sidecar (fork-bomb guard). |
| `SCAN_SIDECAR_MEMORY` | `4g` | Memory ceiling on the sidecar (host OOM guard). |
| `SCAN_SIDECAR_CPUS` | `2` | CPU limit on the sidecar. |
| `SCAN_SIDECAR_CAP_DROP` | `ALL` | Linux capabilities dropped before the minimal set is added back. |
| `SCAN_SIDECAR_CAP_ADD` | `CHOWN,DAC_OVERRIDE,FOWNER,SETGID,SETUID` | The minimal capabilities added back for build-prep. |
| `SCAN_SIDECAR_NETWORK` | — | Isolated egress network for the sidecar (recommended: `<project>_scan-egress`). Unset uses the default bridge with a startup warning. |
| `CDXGEN_IMAGE_TAG` | `v12` | cdxgen language-image tag. |
| `CDXGEN_ALLINONE_IMAGE` | `ghcr.io/cyclonedx/cdxgen:v12.5.0` | All-in-one image for mixed / unknown environments. |
| `SCAN_ANDROID_IMAGE_PREFIX` | `ghcr.io/sktelecom/sbom-scanner-android-sdk` | Image prefix for the Android sidecar; the API level is appended. |
| `SCAN_ANDROID_IMAGE_TAG` | `v1.0.0` | Pinned semver or `sha256:<digest>` for the Android image. `:latest` is refused. |
| `SCAN_ALLOW_UNPINNED_IMAGE` | — | Set `1` to allow a `:latest` tag. Development only. |
| `SCAN_ANDROID_API_DEFAULT` | `34` | Fallback Android `compileSdk` when a project does not declare one. |
| `CDXGEN_SPEC_VERSION` | `1.5` | CycloneDX spec version cdxgen emits (set `1.6` for CycloneDX 1.6). Applies to both executors. |
| `CDXGEN_FETCH_LICENSE` | `false` | `true` lets cdxgen resolve component licenses (slower). Applies to both executors. |

## See also

- [Scans](../user-guide/scans.md) — the per-scan lifecycle and progress view
- [Scan retention](./scan-retention.md) — how the SBOMs these scans produce are kept and reclaimed
- [Environment variables → Scan pipeline](../reference/env-variables.md#scan-pipeline)
