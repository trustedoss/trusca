---
id: gcp-deploy
title: Demo hosting
description: Where the public demo runs (a static build on GitHub Pages) and why the earlier hosted instance and GCP runbook were retired.
sidebar_label: Demo hosting
sidebar_position: 3
---

# Demo hosting

The public demo is a static build of the web app, published with this
documentation site on GitHub Pages at
[bomlens.github.io/bomlens-portal/demo/](https://bomlens.github.io/bomlens-portal/demo/).
It has no server: the screens answer from API responses captured when a
release is built, so there is nothing to operate, back up or reset. How the
demo is built and published is in
[Releasing → The static demo](../contributor-guide/releasing.md#the-static-demo),
and what it shows is in [Read-only demo](live-demo.md#try-the-static-demo).

Before the static demo, the public demo was a hosted instance: one Hetzner
Cloud server running the same `docker-compose.yml` stack as a self-hosted
install, with read-only mode and a nightly reset. That instance was shut down
on 2026-12-11, and its deployment workflows were removed from this repository.

:::info This page replaced the GCP runbook
An earlier version of this page described a GCP deployment (Cloud Run +
Cloud SQL + Memorystore) driven by a `terraform/` module. That plan was
retired before launch — the worker's long-running scan processes and shared
workspace volume do not fit serverless runtimes, and the projected cost was
several times higher. The Terraform module was never shipped: there is no
`terraform/` directory in this repository.
:::

## Running a demo yourself

To run a read-only instance that people can sign in to, use a normal install
([Docker Compose](docker-compose.md) or the [Helm chart](helm.md)) with the
read-only mode and nightly reset described in
[Read-only demo](live-demo.md#run-your-own-read-only-demo). The demo
organization is recreated from scratch every night, so anything created there
is discarded. For real data, deploy without the demo mode.
