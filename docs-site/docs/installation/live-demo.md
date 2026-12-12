---
id: live-demo
title: Read-only demo
description: Try BomLens Portal in the static demo in your browser, or run your own read-only demo instance with a nightly dataset reset.
sidebar_label: Demo
sidebar_position: 4
---

# Read-only demo

There are two ways to look at BomLens Portal without installing it for real use: the
**static demo** in your browser, and a **read-only instance** you run yourself.

## Try the static demo

The static demo is at
**[bomlens.github.io/bomlens-portal/demo/](https://bomlens.github.io/bomlens-portal/demo/)**.
It is a build of the web app that answers from API responses captured when a
release is built, so it runs entirely in your browser and sends nothing to a
server.

- **Pick a role** on the sign-in screen: **Continue as administrator** sees
  every project and the administration screens, **Continue as developer** sees
  the projects of one team. No account or password is needed, and the banner
  at the top switches between the two.
- **Browse** projects, components, vulnerabilities, licenses, obligations,
  SBOMs, scans and approvals. The data is a seeded demo dataset plus the scan
  results of three open source projects. Filtering, sorting and paging work.
  SBOM, NOTICE and Excel report downloads and the logs of finished scans are
  included.
- **DevSecOps**: each project's DevSecOps tab, the company-wide **DevSecOps**
  screen and its ISO/IEC 18974 evidence view show security check runs made
  from real tool output (secret detection, SAST, SCA, container, IaC and DAST
  scanners). The seeded projects are set up so the check matrix shows every
  state: checks that ran recently, a stale check, a failed run, checks that
  never ran and checks declared not applicable with a reason, at maturity
  levels 1 to 3.
- **What it cannot do**: anything that changes data. Creating, editing,
  deleting, approving, starting a scan and uploading an SBOM are disabled or
  show the read-only demo notice. Text search, the PDF report, CSV exports and
  live scan progress are not available, and neither are the administration
  screens that a read-only instance hides (such as backups and the
  anonymisation queue).
- **How current it is**: each release publishes its own demo, so the screens
  are those of the latest release. The times of events inside the system
  (scans, audit entries, notifications) are moved forward by the time since
  the capture, so they read as recent. External dates such as CVE publication
  dates are left as captured.

To scan your own code, [install BomLens Portal](docker-compose.md) or follow the
[Quickstart](../quickstart.md).

## Run your own read-only demo

The rest of this page explains how to run a read-only instance that others can
sign in to: anyone can browse real projects, scans, vulnerabilities,
licenses, SBOMs and reports, but **all writes are disabled**, and the dataset
is reset to a clean state every night.

An instance seeded with the demo dataset has the seeded demo accounts:
`explore@demo.trustedoss.dev` (a super admin), `dev@demo.trustedoss.dev` (a
developer) and the per-team `*-admin@demo.trustedoss.dev` accounts, all with
the password from `DEMO_SUPER_ADMIN_PASSWORD` (see **Pin a stable demo
password** below). The login page shows a **Fill demo credentials** button for
`explore@demo.trustedoss.dev`; it fills the published default password, so
once you pin your own, give visitors that one instead. There is no self-service sign-up: creating an account is a write.

This is built from two independent pieces:

1. **`DEMO_READ_ONLY` read-only mode** (any deploy).
2. **A daily reset** (a systemd timer on the demo host that runs the reset
   script inside the backend container).

## 1. Read-only mode (`DEMO_READ_ONLY`)

Set the backend environment variable:

```bash
DEMO_READ_ONLY=true
```

(Accepted truthy values: `1`, `true`, `yes`, `on` — case-insensitive. Read at
request time, so flipping it only needs a process restart, not a rebuild.)

When enabled, a single middleware enforces the policy for the **whole API**, so
no individual endpoint can escape it:

- **Reads always pass** — `GET`, `HEAD`, and `OPTIONS` (the last so CORS
  preflight keeps working).
- **Writes are blocked by default** — every `POST` / `PUT` / `PATCH` / `DELETE`
  (and any other verb) is rejected unless it is on a tiny **allow-list**.
- The allow-list is exactly the auth flows a demo still needs:
  `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`. Everything else
  — including self-registration, password reset/change, project creation, scan
  triggers, approvals, settings, webhooks, and file uploads — is blocked.

A blocked request gets an **RFC 7807** `403` with
`Content-Type: application/problem+json`:

```json
{
  "type": "urn:trustedoss:problem:demo-read-only",
  "title": "Read-only demo",
  "status": 403,
  "detail": "This is a read-only live demo. Creating, updating, or deleting data is disabled. …",
  "instance": "/v1/projects",
  "demo_read_only": true
}
```

### Administration screens

The demo's published accounts include super admins, so visitors can open the
administration screens. Reads there are narrowed as well:

- Every request under `/v1/admin` and `/v1/user-anonymisation` is refused unless
  it is a `GET` on a screen that is safe to show: system health and the feed
  panels (Trivy DB, KEV, end-of-life, malicious packages), disk usage, the scan
  queue, teams, organizations, users, and the audit log.
- Everything else there is refused with the same `403` problem type plus
  `"demo_admin_hidden": true`, among them backups, the user and audit CSV
  exports, registry and ticket credentials, API key hash migration, and the
  anonymisation queue. A new admin endpoint is refused until it is added to the
  list.
- The users and audit log screens only list the `demo-org` organization: users
  with a membership in one of its teams, and audit entries whose actor is such a
  user or whose team belongs to it. Accounts outside the demo, such as the
  host's own administrator, do not appear; an audit entry about a demo team
  made by such an account shows no actor.
- Teams, organizations, the scan queue, the group directory, projects and the
  dashboard are limited to the `demo-org` organization as well. A team or
  project outside it is refused.
- Report and SBOM downloads do not add a row to the report download history,
  and the personal data export (`GET /v1/users/me/export`) is refused: the
  demo accounts are shared, so it would list other visitors' sign-ins.

### Bypass hardening

The guard is an **allow-list, not a block-list** — a new mutating endpoint added
later is blocked automatically, with no change required. The path is normalized
(back-slashes folded, `.`/`..` segments resolved, trailing slash stripped) before
the allow-list check, so traversal tricks like `/v1/projects/../auth/login`
cannot smuggle a write path onto the list. The HTTP method is matched
case-insensitively and the allow-list is keyed on `(method, path)` pairs, so an
exotic verb cannot ride an allow-listed path.

### Frontend behaviour

The SPA reads the flag from the public `GET /health` response
(`{"status":"ok","demo_read_only":true}`) and:

- shows a slim **"Read-only demo"** banner at the top of the app, and
- disables write actions (e.g. the "Scan" and "Register project" buttons) with a
  tooltip explaining why.

The middleware is the real boundary; the UI gating only avoids dead-end clicks.

## 2. Daily reset (systemd timer)

On a demo host, run the reset on a **systemd timer**. The unit files ship in
`deploy/systemd/`:

- `trustedoss-demo-reset.service` — a `oneshot` unit that runs the reset script
  inside the running backend container:

  ```
  ExecStart=/usr/local/bin/docker-compose -f docker-compose.yml \
    exec -T -e APP_ENV=demo backend python -m scripts.reset_demo
  ```

  Running it inside the container bypasses the HTTP `DEMO_READ_ONLY` guard
  (the script talks to Postgres directly); the script's own `APP_ENV` allow-list
  is the safety boundary.
- `trustedoss-demo-reset.timer` — fires the service daily at **03:17 UTC**
  (`OnCalendar=*-*-* 03:17:00 UTC`, `Persistent=true` so a reset missed while the
  host was down runs once on next boot).

The reset (`apps/backend/scripts/reset_demo.py`):

- **drops only the demo dataset** — the `demo-org` organization (FK cascade
  removes its teams → projects → scans → findings) and the demo users (scoped
  by **demo-org membership** — only users who belong exclusively to the demo
  org are removed; cascade removes their memberships / notifications). No global
  truncate; a co-tenant who also belongs to another org is never touched.
- **reseeds** via the idempotent `seed_demo._seed`, so the dataset shape is
  single-sourced with the normal seed. The seed also gives the demo projects
  their security check runs, dated back from the time of the reset, which
  needs a writable `SECURITY_CHECK_STORAGE_PATH` (the Compose files mount
  one). Without it the seed skips the runs and says so in its output.
- **refuses to run** unless `APP_ENV` is `dev` or `demo` (it can never run
  against a production database).

Install and enable the timer on the host:

```bash
sudo cp deploy/systemd/trustedoss-demo-reset.service /etc/systemd/system/
sudo cp deploy/systemd/trustedoss-demo-reset.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now trustedoss-demo-reset.timer
```

:::note Pin a stable demo password
Set `DEMO_SUPER_ADMIN_PASSWORD` in the host `.env`. Leaving it unset does
**not** produce a random password: the seed falls back to a fixed value that is
published in this repository and its documentation, so every account on your
instance would have a password anyone can look up. Pin your own, and treat a demo as reachable by whoever can reach the network it is
on.
:::

:::note Manual reset
Trigger a reset on demand without waiting for the timer:

```bash
sudo systemctl start trustedoss-demo-reset.service
# or run the underlying command directly:
docker-compose -f docker-compose.yml exec -T -e APP_ENV=demo backend python -m scripts.reset_demo
```
:::

## Local read-only demo (Docker Compose)

The read-only mode works on any deploy — for a local read-only instance, add
`DEMO_READ_ONLY=true` to your `.env` and recreate the backend (`docker-compose up -d backend`). The systemd timer
is for the demo host; locally, re-run the reset inside the backend container
whenever you want a clean dataset:

```bash
docker-compose -f docker-compose.dev.yml exec -e APP_ENV=demo backend \
  python -m scripts.reset_demo
```
