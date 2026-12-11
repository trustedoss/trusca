---
id: rename
title: Moving to the BomLens Portal name
description: What changes for an existing install now that the product is BomLens Portal - addresses, images, renamed settings, and names that stay.
sidebar_label: Name change
sidebar_position: 2
---

# Moving to the BomLens Portal name

BomLens Portal was named TRUSCA up to release 0.26.0. Release 0.27.0 is the first under the new name. The product, its data and its upgrade path are the same; what changes is where you get it and some of the names it uses.

:::note Audience
Operators who run an install from 0.26.0 or earlier, and anyone who maintains a CI pipeline or monitoring rule that names the portal.
:::

## New addresses

| What | Up to 0.26.0 | From 0.27.0 |
|---|---|---|
| Repository | `github.com/trustedoss/trusca` | [`github.com/bomlens/bomlens-portal`](https://github.com/bomlens/bomlens-portal) |
| Documentation | `trustedoss.github.io/trusca/` | [`bomlens.github.io/bomlens-portal/`](https://bomlens.github.io/bomlens-portal/) |
| Images | `ghcr.io/trustedoss/trusca-{backend,backend-worker,frontend}` | `ghcr.io/bomlens/bomlens-portal-{backend,backend-worker,frontend}` |
| GitHub Action | `uses: trustedoss/trusca/actions/scan@<tag>` | `uses: bomlens/bomlens-portal/actions/scan@<tag>` |

The old documentation address and the old image path stay available until at least June 2027. The old image path holds releases up to 0.26.0 only; new releases are published under the new path.

## Upgrade an install

Run `scripts/upgrade.sh` as for any release; see [Upgrade](./upgrade.md). Before it takes the backup, the script looks at `IMAGE_REGISTRY` in `.env`:

- If the value is the old default `ghcr.io/trustedoss`, the script replaces it with `ghcr.io/bomlens` and prints that it did.
- If the value is anything else, such as a private mirror, the script leaves it and checks that the three `bomlens-portal-*` images exist there under the target tag. If they do not, it stops before the backup and the pull. Copy the images into the mirror under their new names, then run the script again.

On Kubernetes, the chart defaults already use the new path. If you override `image.backendRepository`, `image.workerRepository` or `image.frontendRepository`, point them at the new names. The chart is still named `trustedoss`; see [Kubernetes (Helm)](./helm.md).

## Settings and names that changed

These changed in 0.27.0. Where an old name is still read, it is read for this release only and logs a warning.

- **Prometheus.** Series are named `bomlens_portal_*` instead of `trusca_*`. Rules and dashboards that use the old series stop matching without an error. Replace the rules file with `bomlens-portal-alerts.rules.yml`; see [Alerting](../admin-guide/alerting.md).
- **Instance ID.** `BOMLENS_PORTAL_INSTANCE_ID` replaces `TRUSCA_INSTANCE_ID`, which is still read when the new variable is unset. See [Environment variables](../reference/env-variables.md).
- **Container labels.** Engine and scan sidecar containers are labelled `bomlens_portal.*`. See [Dynamic scan executor](../admin-guide/dynamic-scan-executor.md).
- **Private registry directory.** The directory is mounted at `/etc/bomlens-portal/registry`. See [Private registries](../admin-guide/private-registries.md).
- **SBOM provenance.** The default `builder.id` and `buildType` name the new repository. A verifier policy that pins the old values should accept both; see [SBOM signature verification](../ci-integration/sbom-signature-verification.md).
- **Image provenance.** Images up to 0.26.0 are verified against the old repository; see [Release verification](../ci-integration/release-verification.md#releases-before-the-move).

What the portal writes into SBOMs, SARIF, reports and notifications also carries the new name. The [changelog](https://github.com/bomlens/bomlens-portal/blob/main/CHANGELOG.md) lists each value, so check it if a script or filter compares them.

## Names that stay

- **Trusted OSS** remains the name of the methodology and its samples.
- The Helm chart `trustedoss`, the `TRUSTEDOSS_*` variables of the CI templates, the API key prefix `tos_`, and the Celery queue names.
- The CI environments `trusca-upload` and `trusca-baseline` in the SARIF and GitLab templates. Your pipelines and their protection rules already use them, so they are not renamed.

## Verify it worked

1. `grep IMAGE_REGISTRY .env` prints `ghcr.io/bomlens` or your own mirror.
2. `docker-compose -f docker-compose.yml images` lists `bomlens-portal-*` images at the new tag.
3. The About screen of the portal shows the version you upgraded to.

## Troubleshooting

- **The upgrade stops with "the new image names are not in ..."** The registry in `.env` is a mirror that does not have the renamed images. Mirror `bomlens-portal-backend`, `bomlens-portal-backend-worker` and `bomlens-portal-frontend` under the target tag and run the upgrade again.
- **Alerts went quiet after the upgrade.** The rules still name `trusca_*` series. Load `bomlens-portal-alerts.rules.yml` instead.
- **A workflow cannot find the action.** Change its `uses:` line to `bomlens/bomlens-portal/actions/scan@<tag>`.

If something else breaks, open an issue with the [bug report form](https://github.com/bomlens/bomlens-portal/issues/new/choose).

## See also

- [Upgrade](./upgrade.md)
- [Release notes](https://github.com/bomlens/bomlens-portal/releases)
