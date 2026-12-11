# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Capture of the static demo data bundle.

The public demo is a build of the web app that answers API requests from
stored files (apps/frontend/src/lib/demoStatic/FORMAT.md). This package writes
those files: it signs in to a running read-only demo stack as each demo role,
requests every entry of the capture plan (``plan.py``), checks each answer's
status against the plan, writes the bundle and then refuses it if anything
that must not be public is in it (``leak_check.py``).

Run it with ``python -m scripts.demo_capture --help`` from apps/backend.
"""
