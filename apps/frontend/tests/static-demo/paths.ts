/**
 * Where the static demo check builds and serves the app. This is also the
 * build that is published: CI packages the folder the check walked
 * (scripts/static_demo_site.py), so the paths here are the public ones.
 *
 * The demo lives under the documentation site, at `<baseUrl>demo/`, and the
 * site's `baseUrl` is read from docs-site/docusaurus.config.ts rather than
 * repeated here. Moving the site (a repository rename) is then one edit, and
 * the Vite base, the data path and the folder the documentation deploy unpacks
 * into all follow it.
 *
 * Data sits under `data/<tag>/`. The published demo uses the release tag, so
 * a cached page from the previous release never reads the new release's data.
 *
 * With `STATIC_DEMO_BUNDLE` set (a folder written by the capture,
 * apps/backend/scripts/demo_capture) the check serves that bundle and runs
 * captured.spec.ts; without it, the hand-made fixture and explore.spec.ts.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const DOCS_CONFIG = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../docs-site/docusaurus.config.ts",
);

/** The demo's folder under the documentation site. */
export const STATIC_DEMO_SITE_FOLDER = "demo";

/** `baseUrl` from a Docusaurus config's source. */
export function docsBaseUrl(source: string): string {
  const matches = [...source.matchAll(/^\s*baseUrl:\s*"([^"]*)"/gm)];
  if (matches.length !== 1) {
    throw new Error(`expected one string baseUrl in the Docusaurus config, found ${matches.length}`);
  }
  const value = matches[0][1];
  if (!value.startsWith("/") || !value.endsWith("/")) {
    throw new Error(`the Docusaurus baseUrl must start and end with "/", got "${value}"`);
  }
  return value;
}

/** A data folder name: what a release tag or a plain word can be. */
export function checkDataTag(tag: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(tag)) {
    throw new Error(`STATIC_DEMO_DATA_TAG must be a plain folder name, got "${tag}"`);
  }
  return tag;
}

export const STATIC_DEMO_BUNDLE = process.env.STATIC_DEMO_BUNDLE ?? "";
export const STATIC_DEMO_BASE_PATH = `${docsBaseUrl(readFileSync(DOCS_CONFIG, "utf8"))}${STATIC_DEMO_SITE_FOLDER}/`;
export const STATIC_DEMO_DATA_TAG = checkDataTag(
  process.env.STATIC_DEMO_DATA_TAG || (STATIC_DEMO_BUNDLE ? "captured" : "fixture"),
);
export const STATIC_DEMO_DATA_BASE = `${STATIC_DEMO_BASE_PATH}data/${STATIC_DEMO_DATA_TAG}`;
/** Relative to apps/frontend. Ignored by git and eslint. */
export const STATIC_DEMO_OUT_DIR = "tests/static-demo/.output/dist";
/** Written into the build; the packaging and the documentation deploy read it. */
export const STATIC_DEMO_SITE_MANIFEST = "static-demo.json";
