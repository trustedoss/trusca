---
id: intro
title: Introduction
description: Open-source SCA and security posture with BomLens Portal. Dependencies, pipeline results, and evidence in one self-hosted UI.
sidebar_label: Introduction
sidebar_position: 0
slug: /intro
---

# BomLens Portal

**BomLens Portal**, the self-hosted SCA and DevSecOps posture portal of the
BomLens project, is an Apache-2.0 Software Composition Analysis (SCA) platform. It
unifies CVE tracking, license compliance, and SBOM management in a single web UI,
without the per-seat licensing of commercial products. It also shows DevSecOps
posture: CI uploads security tool results as SARIF, and the portal turns them into
a maturity level per project and evidence for ISO/IEC 18974
([DevSecOps checks](./user-guide/devsecops.md)).

## Where to start

New to BomLens Portal? Follow the recommended path; each step builds on the one
before it:

1. **Try it in 5 minutes** → [Quickstart](./quickstart.md) — a few commands,
   preloaded with a realistic demo dataset.
2. **Scan your first real project** →
   [Quickstart, step 5](./quickstart.md#first-real-scan) — register a project
   and scan your own code, still on the demo stack.
3. **Move to production** → [Docker Compose](./installation/docker-compose.md)
   or the [Helm chart](./installation/helm.md).

Evaluating rather than installing? Click through the read-only
[static demo](https://bomlens.github.io/bomlens-portal/demo/) in your browser, with no install or account
([what it covers](./installation/live-demo.md#try-the-static-demo)).

## What it does

| Capability | Detail |
|---|---|
| Component detection | `cdxgen` discovers packages across 30+ language ecosystems (npm, Maven, PyPI, Go, Cargo, NuGet, RubyGems, …). |
| License classification | Allowed / conditional / forbidden tiers, with auto-generated `NOTICE` files. Forbidden licenses block the build. |
| Vulnerability detection | Trivy matches components against NVD + OSV + GitHub Advisory + EPSS + KEV via a local DB. New CVEs are picked up automatically on the weekly DB refresh. |
| Container scanning | Trivy detects OS-package CVEs in container images. |
| SBOM export | CycloneDX (JSON / XML) and SPDX (JSON / Tag-Value), byte-stable. |
| SBOM ingest | Upload a CycloneDX or SPDX SBOM your own tooling produced; BomLens Portal scores its conformance (pass / warn / fail) and matches CVEs without cloning your source. |
| CI/CD integration | GitHub Action, GitLab CI template, Jenkinsfile example, REST API + API keys. Build gate exits `1` on Critical CVE or forbidden license. |
| Workflow | Component approval, append-only audit log, notifications via email / Slack / Teams. |
| Bilingual | English and Korean — UI, error messages, and this documentation site. |

## What it is not

- **Not a SAST scanner.** No source-code analysis for your own code — the
  portal focuses on third-party components.
- **Not a vulnerability database.** It consumes feeds (NVD, OSV, GHSA, EPSS,
  KEV) via Trivy but does not curate them.
- **Not a hosted service by default.** Ships as `docker-compose` or a Helm
  chart you run yourself. A read-only [static demo](https://bomlens.github.io/bomlens-portal/demo/) runs in
  your browser.

## Project

- **License** — Apache-2.0.
- **Source**: [github.com/bomlens/bomlens-portal](https://github.com/bomlens/bomlens-portal).
- **Roadmap**: [`ROADMAP.md`](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md).
- **Security disclosures**: [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md).
- **Architecture and decisions** — [Architecture reference](./reference/architecture.md).
