---
id: releasing
title: Releasing
description: "How a BomLens Portal release is cut: images publish first, the GitHub Release stays a draft until a smoke test proves the published images boot, then it is revealed."
sidebar_label: Releasing
sidebar_position: 5
---

# Releasing

A BomLens Portal release is driven entirely by pushing a `vX.Y.Z` git tag. The
[`.github/workflows/release.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/release.yml)
workflow does the rest. The design goal is that **no release is ever announced
before it has been proven installable from the exact images users will pull.**

## The gate at a glance

The workflow runs four stages in order, each depending on the previous one:

1. **`build`**: builds each image (`bomlens-portal-backend`, `bomlens-portal-backend-worker`,
   `bomlens-portal-frontend`) on native amd64 + arm64 runners and pushes them to GitHub
   Container Registry **by digest**.
2. **`merge`** — assembles a multi-arch manifest list per image and applies the
   version tags (`X.Y.Z` immutable, `X.Y` movable — never `:latest`).
3. **`release`** — creates the GitHub Release as a **draft**. Notes come from
   `docs-site/docs/release-notes/X.Y.Z.md` when present, otherwise from GitHub's
   auto-generated notes. The job also generates a CycloneDX SBOM of the
   release's own source tree (syft) and attaches it as a Release asset
   (`bomlens-portal-X.Y.Z.cdx.json`, `trusca-X.Y.Z.cdx.json` up to 0.26.0).
   An SCA product ships its own SBOM.
4. **`release-gate`** — pulls the freshly published `X.Y.Z` images, boots the
   **production** `docker-compose.yml` (with the small
   [`docker-compose.smoke.yml`](https://github.com/bomlens/bomlens-portal/blob/main/docker-compose.smoke.yml)
   overlay that publishes the backend + frontend ports so the smoke can run
   without Traefik/DNS/TLS), and runs the documented Quickstart first-scan smoke:
   health poll → `create_super_admin` → login → projects API. On success it runs
   `gh release edit <tag> --draft=false --latest` to reveal the Release. After
   the reveal, the `static-demo` job builds the public demo for the tag (see
   [The static demo](#the-static-demo)).

```
build ──▶ merge ──▶ release (draft) ──▶ release-gate ──▶ reveal (draft=false)
 push       tag        GitHub Release      pull + boot        public + latest
 by         version    stays hidden        published images   only if smoke
 digest     tags                           + first-scan smoke passed
```

:::note The `latest` tag left in the registry
Releases up to 0.21.0 pushed a `latest` image tag as well: `docker/metadata-action`
adds one unless you opt out (`flavor: latest=auto`), and the workflow did not.
It does now, so no new one appears. The tags already in GHCR cannot simply be
removed — GHCR deletes package *versions*, not tags, and `latest` shares its
version with `0.21.0` and `0.21`. Untag it before the next release: push a
throwaway manifest to `latest`, then delete that version. Left alone, `latest`
keeps pointing at 0.21.0 forever while claiming to be current.
:::

## Why images publish before the Release is revealed

The container images are published in `build` + `merge`, **before** the Release
exists. This is deliberate: the gate can only prove a release is installable by
pulling and running the *actual* published images the way an operator would. The
Release is the human-facing announcement, so it is held back — as a draft —
until that proof succeeds.

## Failure semantics

If any `release-gate` step fails, the reveal step is skipped (it has no
`if: always()` guard, so it only runs on the success path). The result is:

- **The image tags stay published and pullable.** `X.Y.Z` and `X.Y` were pushed
  in the `merge` stage and are not rolled back. An operator can still pull them,
  and a re-run of the workflow reuses them.
- **The GitHub Release stays a draft.** It is not visible on the Releases page,
  is not marked `latest`, and does not notify watchers. Nothing announces a
  release whose images failed to boot.

To recover, fix the underlying problem and re-run the workflow for the same tag
(or dispatch it manually with the `tag` input). The `release` job is idempotent:
it leaves an existing draft untouched, and `release-gate` re-pulls the same
published images and re-runs the smoke. Only when the smoke passes does the
draft flip to public.

:::note Manual reveal
If you have independently verified a release whose gate is failing for an
unrelated (e.g. infrastructure) reason, a maintainer can reveal it by hand with
`gh release edit vX.Y.Z --draft=false --latest`. Prefer fixing the gate.
:::

## The static demo

The public demo is a build of the web app that answers from captured API
responses instead of a server, published under the documentation site at
`/bomlens-portal/demo/`. It is built for a release, not from `main`, so it never shows
screens that have not been released.

1. After the reveal, the `static-demo` job calls
   [`demo-bundle.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/demo-bundle.yml).
   It seeds a fresh database, adds the real scan data, captures the responses
   in read-only demo mode, compares the browser's list handling with the
   server's, builds the app and walks every route and project tab as both
   demo roles. Any console error, error boundary or accessibility violation
   fails the walk. This is the same workflow every pull request runs as
   `static-demo-capture`, so a green pull request has already passed it.
2. The walked build is attached to the release as
   `bomlens-portal-static-demo-X.Y.Z.tar.gz` with a `.sha256` beside it, and its build
   provenance is signed as an artifact attestation. Only a `vX.Y.Z` tag whose
   release is published gets an attachment, and only from a run on that tag;
   any other run keeps the bundle as a workflow artifact. Before packing, the
   build checks that it is at the commit the tag points at, so a branch with
   the same name is never published instead.
3. The job then starts `docs.yml`, which takes the published release with the
   highest version that has a bundle and unpacks it into the site. A bundle is
   unpacked only after `gh attestation verify` confirms that `demo-bundle.yml`
   in this repository signed it from `refs/tags/vX.Y.Z`; one that does not
   verify is skipped for the release before it. The data sits under
   `demo/data/X.Y.Z/`, so a page cached from the previous release never reads
   the new release's data.

The demo cannot hold a release back: by the time it runs, the release is
public. If the job fails, the release run shows it red and the site keeps the
previous release's demo, because `docs.yml` falls back to the newest release
that has a bundle. Fix the cause and build it again for the same tag. Run it
on the tag (`--ref`): a run on a branch builds the bundle but does not attach
it.

```bash
gh workflow run demo-bundle.yml --ref vX.Y.Z -f ref=vX.Y.Z
```

Every documentation deploy writes to its job summary which release's demo it
included. A deploy that included an older release's demo, or none at all,
also leaves a warning annotation.

To roll the demo back, set the repository variable `DEMO_BUNDLE_TAG` to an
earlier release tag and re-run `docs.yml`; set it to `none` to publish the site
without the demo. Clear the variable to return to the newest release. A
`DEMO_BUNDLE_TAG` that names a release without a bundle fails the deploy
rather than quietly serving a different one, and the site in place stays as
it was.

## Cutting a release

1. Refresh the vendored endoflife.date snapshot so the release ships current
   lifecycle data (EOL verdicts are stamped offline from this file):
   `python3 scripts/refresh_eol_snapshot.py` from `apps/backend`, and commit
   the updated snapshot with the release-prep changes.
2. **Documentation sweep** — the release ships its docs, so before tagging:
   - Write the release notes at `docs-site/docs/release-notes/X.Y.Z.md`
     (EN + KO mirror, wired into `sidebars.ts`), sourced from the
     `[Unreleased]` section of `CHANGELOG.md` — then move those entries under
     a new `[X.Y.Z]` heading.
   - Walk the `[Unreleased]` entries once more and confirm every
     **user-facing** feature also landed in the relevant guide page
     (user-guide / admin-guide / ci-integration), not only in the release
     notes. A feature without a guide section is a release blocker — this
     is the "docs accompany features" rule enforced at the moment it is
     cheapest to fix.
   - If a new UI surface shipped, capture its screenshot via
     `make screenshots-capture` and reference it from the guide section.
3. Run `node tools/release-refs/lint.mjs --fix` and commit the result with
   the `CHANGELOG.md` change. It reads the new `[X.Y.Z]` heading and rewrites
   every install default to match: `IMAGE_TAG` in `.env.example`, the
   `${IMAGE_TAG:-...}` fallback in `docker-compose.yml` and
   `scripts/bundle-offline.sh`, the chart's `version`, `appVersion` and
   `image.tag`, and the versions the install guides quote. The list lives in
   `tools/release-refs/pins.json`.
4. Confirm the release check passes locally:
   `node tools/release-refs/lint.mjs --release vX.Y.Z`. It fails when the
   newest `CHANGELOG.md` entry is not `X.Y.Z` or when an entry is still
   parked in the `pending` list of `pins.json`. The `release-refs` job in
   `release.yml` runs the same check on the pushed tag and blocks the image
   builds when it fails. v0.23.0 shipped with a fresh install pulling 0.22.0
   because `.env.example` and the compose fallback had been left in
   `pending`, where nothing checked them.

   A pre-release tag such as `v0.24.0-rc.1` is not compared to the
   changelog, and its `[0.24.0-rc.1]` heading never becomes the install
   default: `--fix` keeps every default on the newest stable release.

   A `workflow_dispatch` republish checks out the requested tag and runs that
   tag's own copy of the check against that tag's `CHANGELOG.md`. Tags cut
   before the check existed (v0.23.0 and earlier, including v0.22.7, which has
   no `CHANGELOG.md` entry of its own) do not carry it, so the job prints a
   notice and lets the republish through. A future tag without its own
   changelog entry is blocked.
5. Tag and push: `git tag -s vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`.
   `-s` signs it and implies `-a`. A plain `git tag` makes a *lightweight*
   tag, which is a ref pointing straight at a commit with no tag object, so it
   cannot carry a signature at all. See [Signing release tags](#signing-release-tags).
6. Watch the `release-gate` job. When it goes green the Release is public and
   marked `latest` automatically — no manual step is needed.

## Signing release tags

Release tags are signed with SSH by the release manager. The `tag-signature`
job checks every release and is the first thing that runs, so once it is
enforced an unsigned tag stops the release before anything is published.

:::note Not enforced yet
`REQUIRE_SIGNED_TAGS` is `"false"` in `release.yml`, so today the job reports
an unsigned tag and lets the release continue. That is deliberate: until the
signing key is registered every tag is unsigned, and a hard failure would
block releasing rather than improve it. Flip it to `"true"` once the setup
below is done and `.github/allowed_signers` lists the key. That flip is the
only remaining step.
:::

### One-time setup, release manager

1. Create a signing key, separate from any key used for server access:

   ```bash
   ssh-keygen -t ed25519 -C "release@bomlens-portal" -f ~/.ssh/bomlens_portal_release
   ```

2. Tell git to sign tags with it:

   ```bash
   git config --global gpg.format ssh
   git config --global user.signingkey ~/.ssh/bomlens_portal_release.pub
   ```

3. Add the **public** key to GitHub twice, under Settings → SSH and GPG keys.
   Once as an *Authentication* key if you want it to work for git, and once as
   a **Signing key**, which is what makes GitHub show tags as `Verified`. They
   are separate entries for the same key and it is easy to add only the first.

4. Add it to `.github/allowed_signers`, which is what tells a verifier *which*
   key counts, and open a PR for that file:

   ```
   release@bomlens-portal ssh-ed25519 AAAA... release@bomlens-portal
   ```

5. Flip `REQUIRE_SIGNED_TAGS` to `"true"` in `release.yml`.

The private key never leaves the release manager's machine. CI does not sign
and needs no secret; it only verifies.

### Why the allowed-signers file matters

A signature that verifies cryptographically only says the tag was signed by
somebody. `git verify-tag` reports `Good "git" signature` for *any* valid key,
including one an attacker generated. What makes it mean anything is
`.github/allowed_signers`: without a matching entry git adds `No principal
matched` and the check fails. Verifying without that file is theatre.

## See also

- [Getting started](./getting-started.md) — dev stack, first PR.
- [Install with Docker Compose](../installation/docker-compose.md) — the operator
  path the gate exercises.
- [Quickstart](../quickstart.md) — the first-scan scenario the gate smoke mirrors.
