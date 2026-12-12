<p align="center">
  <img src="docs-site/static/img/logo.png" width="72" height="72" alt="BomLens Portal" />
</p>

<h1 align="center">BomLens Portal</h1>

<p align="center"><em>Open-source SCA and security posture: dependencies, pipeline results, and evidence in one place</em></p>

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-v0.27.1-0f766e.svg)](CHANGELOG.md)
[![Docs](https://img.shields.io/badge/docs-bomlens.github.io-0f172a.svg)](https://bomlens.github.io/bomlens-portal/)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13060/badge)](https://www.bestpractices.dev/projects/13060)

> BomLens Portal, the self-hosted SCA and DevSecOps posture portal of the BomLens project.

**BomLens Portal** is an Apache-2.0 licensed, self-hosted alternative to commercial Software Composition Analysis (SCA) products. It unifies vulnerability tracking (CVE), license compliance, and Software Bill of Materials (SBOM) management for engineering and legal teams. It also tracks DevSecOps posture: CI pipelines upload their security tool results as SARIF, and the portal rolls them up into a maturity level per project and evidence for ISO/IEC 18974.

BomLens Portal was formerly named TRUSCA.

> **🔭 Demo:** **[bomlens.github.io/bomlens-portal/demo](https://bomlens.github.io/bomlens-portal/demo/)** is a read-only tour of the web app that runs in your browser, with no account or password: continue as an administrator or a developer and browse projects, scans, CVEs, licenses, and SBOMs from a seeded instance and three open source projects. Nothing reaches a server, so creating, editing, and scanning are not available. See [Read-only demo](https://bomlens.github.io/bomlens-portal/docs/installation/live-demo).

---

## Why BomLens Portal

- **Self-hosted, no vendor lock-in.** Apache-2.0, deployable via `docker-compose` or Helm. No per-seat licensing.
- **Unified risk view.** CVEs, licenses, and SBOM in one project page — no context switching.
- **CI/CD native.** REST API + GitHub/GitLab webhooks + build-blocking gate (Critical CVE / forbidden license → exit 1).
- **Enterprise-grade workflows.** Component approval, license obligations + auto-NOTICE generation, append-only audit log, RBAC.
- **Internationalized from day one.** English and Korean UI — and this documentation — shipped together.

## Scan engine

BomLens Portal has its own scan pipeline (build-prep, cdxgen, scancode, Trivy). Under Docker Compose it runs [BomLens](https://github.com/sktelecom/bomlens) as the scan engine by default (`SCAN_ENGINE` for source scans and `SCAN_CONTAINER_ENGINE` for container scans; set both to `inprocess` for the in-process pipeline), and so does the Helm chart. BomLens is an open source SBOM generator and open-source risk assessor from SK Telecom's open source program office. It runs on a single machine and produces CycloneDX SBOMs, notices and security reports; BomLens Portal adds what a whole organization needs on top of them: a project inventory, vulnerability triage, and license policy gates. See the administrator guide, "Dynamic scan executor", for how to turn it on.

![Project list](docs-site/static/img/screenshots/user-projects-list.png)
*Project list — risk roll-up across every scanned project.*

![Vulnerabilities](docs-site/static/img/screenshots/user-vulns-list.png)
*Vulnerability list — CVEs from Trivy's unified DB (NVD + OSV + GHSA + EPSS + KEV) with a 7-state VEX triage workflow.*

![SBOM export](docs-site/static/img/screenshots/user-sbom-tab.png)
*SBOM tab — CycloneDX and SPDX export in JSON, XML, and Tag-Value.*

![Admin health](docs-site/static/img/screenshots/admin-health-cards.png)
*Admin System Health — service status, scan queue, disk, and Trivy DB freshness at a glance.*

## Feature highlights

- Component detection across 30+ language ecosystems (cdxgen, CycloneDX generator), with direct vs. transitive dependency-graph depth
- Dynamic per-environment scanning (opt-in, on-prem): `SCAN_EXECUTOR=local_docker` launches a per-environment cdxgen sidecar for toolchains the worker does not carry; closes the Android gap (no SDK in the worker → 0 components) by routing to the Android SDK image. See the [admin guide](https://bomlens.github.io/bomlens-portal/docs/admin-guide/dynamic-scan-executor)
- License classification with allowed / conditional / forbidden tiers, scored against a fixed classification catalog (dynamic per-team policy editing is on the [roadmap](ROADMAP.md))
- Vulnerability detection via Trivy's unified DB (NVD + OSV + GitHub Advisory + EPSS + KEV) with weekly DB refresh, automatic re-detection of new CVEs, 7-state VEX triage, EPSS prioritization (column / sort / filter / policy-gate threshold), and per-finding `fixed_version`
- Container image scanning for OS-package CVEs (Trivy)
- SBOM export — CycloneDX (JSON/XML) + SPDX (JSON/Tag-Value), byte-stable; VEX export **and** VEX consumption (import OpenVEX / CycloneDX VEX to auto-suppress findings)
- SBOM ingest: upload a CycloneDX or SPDX SBOM your own tooling produced (`POST /v1/projects/{id}/sbom-ingest`); BomLens Portal scores its conformance (pass/warn/fail, advisory) and matches CVEs without cloning or building your source
- Vulnerability report as PDF (`GET /v1/projects/{id}/vulnerability-report.pdf`); Excel and compliance-PDF reports are on the [roadmap](ROADMAP.md)
- Obligations tracking + auto-generated `NOTICE` files (text / markdown / HTML)
- Component approval workflow (Pending → Under Review → Approved / Rejected)
- Notifications: Email (SMTP), Slack, Microsoft Teams
- Admin: user/team management, Trivy DB monitoring + weekly refresh, scan queue, disk dashboard, audit log
- CI integrations: GitHub Action, GitLab CI template, Jenkinsfile example (Jenkins has no native plugin — the Jenkinsfile is a worked example)
- Hosted OpenAPI reference on the docs site, a `/health/ready` schema-gated readiness probe, a read-only live-demo mode, and a production-grade Helm chart

## Tech stack

| Layer | Technology |
|---|---|
| Backend | FastAPI · SQLAlchemy 2.0 · Alembic |
| Database | PostgreSQL 17 |
| Async | Celery + Redis |
| Frontend | React 18 · Vite · shadcn/ui · Tailwind CSS |
| Server state | TanStack Query |
| Client state | Zustand |
| Realtime | WebSocket (scan progress streaming) |
| Auth | FastAPI-Users (JWT + OAuth2) |
| i18n | react-i18next |
| Tests | pytest · Playwright (harness pattern) |
| Docs | Docusaurus |
| CI/CD | GitHub Actions |
| Containers | Docker Compose (dev/prod split), Helm chart |

## Quick start (development)

```bash
git clone https://github.com/bomlens/bomlens-portal.git
cd bomlens-portal
cp .env.example .env

docker-compose -f docker-compose.dev.yml up
# → http://localhost:5173 (frontend) · http://localhost:8000/docs (API)
```

After roughly 30 seconds the dev containers (`postgres`, `redis`, `backend`, `celery-worker`, `frontend`) are healthy.

### Other ways to run it

- **Production (Docker Compose)**: use the bundled `docker-compose.yml` (Traefik + Let's Encrypt). See the [installation guide](https://bomlens.github.io/bomlens-portal/docs/installation/docker-compose).
- **Production (Kubernetes / Helm)**: the production-grade chart (`charts/trustedoss`) ships bundled-or-external PostgreSQL & Redis, an Ingress with cert-manager TLS, and a migration Job. See the [Helm / Kubernetes guide](https://bomlens.github.io/bomlens-portal/docs/installation/helm).
- **Read-only demo**: browse the [static demo](https://bomlens.github.io/bomlens-portal/demo/) in your browser, or run your own read-only instance with `DEMO_READ_ONLY=true`. See [Read-only demo](https://bomlens.github.io/bomlens-portal/docs/installation/live-demo).
- **API reference**: the hosted OpenAPI reference is at [`/reference/api`](https://bomlens.github.io/bomlens-portal/reference/api).

## Repository layout

```
bomlens-portal/
├── apps/
│   ├── backend/         FastAPI app (api, core, models, services, tasks, integrations)
│   └── frontend/        React + Vite + shadcn/ui app
├── charts/trustedoss/   Helm chart
├── docs-site/           Docusaurus documentation site (EN/KO)
├── actions/scan/        GitHub Actions composite action — trigger + gate a CI build
├── scripts/             install / upgrade / backup / restore
└── .github/             workflows, issue templates, PR template, CODEOWNERS
```

## Documentation

- **[Documentation site](https://bomlens.github.io/bomlens-portal/)**: install, scan, operate, and integrate (English + Korean)
- [`ROADMAP.md`](ROADMAP.md) — public roadmap
- [`CHANGELOG.md`](CHANGELOG.md) — release history

### For contributors

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — local setup, conventions, and the PR process
- [`GOVERNANCE.md`](GOVERNANCE.md) — decision-making model and maintainer responsibilities
- [`MAINTAINERS.md`](MAINTAINERS.md) — current maintainers and areas of ownership
- [`SUPPORT.md`](SUPPORT.md) — where to ask questions and report problems

## Contributing

Contributions are welcome — code, documentation, translations, bug reports, and design feedback. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md) for local setup and the PR process, and [`SUPPORT.md`](SUPPORT.md) if you have a question first. All participants are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## SCA self-scan

[![SCA self-scan](https://github.com/bomlens/bomlens-portal/actions/workflows/sca-self.yml/badge.svg)](https://github.com/bomlens/bomlens-portal/actions/workflows/sca-self.yml)

The portal dog-foods its own toolchain. A nightly GitHub Actions workflow ([`.github/workflows/sca-self.yml`](.github/workflows/sca-self.yml)) generates a CycloneDX SBOM with cdxgen, runs Trivy against it, and auto-opens / closes a labelled GitHub issue when Critical CVEs appear in our dependency tree.

## Security

Please do not open a public issue for an unpatched vulnerability. See [`SECURITY.md`](SECURITY.md) for the private disclosure process.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
