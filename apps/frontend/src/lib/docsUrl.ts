// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Where the user guide lives (C1).
 *
 * The product ships a documentation site and the application never linked to
 * it. Someone who wants to know what a build gate does has to already know
 * the site exists, and then find it.
 *
 * Read from the optional build-time `VITE_DOCS_URL` so a self-hosted deploy
 * can point at its own mirror, with the public site as the default. Read
 * inside the function rather than at module scope, per CLAUDE.md rule #11.
 */

const PUBLIC_DOCS_URL = "https://bomlens.github.io/bomlens-portal/";

export function docsUrl(): string {
  const raw = import.meta.env.VITE_DOCS_URL as string | undefined;
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  return trimmed.length > 0 ? trimmed : PUBLIC_DOCS_URL;
}

/**
 * Absolute address of one page of the user guide, `path` relative to the
 * site root (for example `docs/quickstart`). Absolute because a relative link
 * would resolve against wherever the app is served, which is not where the
 * guide lives.
 */
export function docsPageUrl(path: string): string {
  const root = docsUrl().replace(/\/*$/, "/");
  return `${root}${path.replace(/^\/+/, "")}`;
}
