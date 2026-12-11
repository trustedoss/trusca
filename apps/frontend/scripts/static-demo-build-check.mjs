#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Static demo build check.
 *
 * The static demo's request adapter must ship only in the static demo build.
 * `main.tsx` imports it behind `import.meta.env.VITE_DEMO_DATA_BASE`, which
 * Vite replaces at build time, so a normal build should not contain the chunk
 * at all. This looks for the adapter's marker constant
 * (`STATIC_DEMO_ADAPTER_MARKER` in src/lib/demoStatic/adapter.ts) in both
 * outputs and requires it to be absent from the normal one and present in
 * the static one. Checking only the absence would also pass if the marker
 * were misspelled here or minified away, so both directions are asserted.
 *
 * Usage
 *   node scripts/static-demo-build-check.mjs --normal dist --static dist-static-demo
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ADAPTER = join(ROOT, "src/lib/demoStatic/adapter.ts");

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

function fail(message) {
  console.error(`static-demo-build-check: ${message}`);
  process.exit(1);
}

function readMarker() {
  const source = readFileSync(ADAPTER, "utf8");
  const match = source.match(/STATIC_DEMO_ADAPTER_MARKER\s*=\s*"([^"]+)"/);
  if (!match) fail(`could not find STATIC_DEMO_ADAPTER_MARKER in ${ADAPTER}`);
  return match[1];
}

function* files(dir) {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) yield* files(path);
    else yield path;
  }
}

/** Files under `dir` that contain `marker`; `dir` must be a built app. */
function filesWithMarker(dir, marker) {
  let indexFound = false;
  const hits = [];
  try {
    for (const path of files(dir)) {
      if (path === join(dir, "index.html")) indexFound = true;
      if (readFileSync(path).includes(marker)) hits.push(path);
    }
  } catch (err) {
    fail(`could not read ${dir} (${err.message}). Build it first.`);
  }
  // An empty or wrong folder would pass the absence check without proving
  // anything.
  if (!indexFound) fail(`${dir} has no index.html; is it a build output?`);
  return hits;
}

const marker = readMarker();
const normalDir = resolve(ROOT, arg("--normal", "dist"));
const staticDir = resolve(ROOT, arg("--static", "dist-static-demo"));

const inNormal = filesWithMarker(normalDir, marker);
const inStatic = filesWithMarker(staticDir, marker);

if (inNormal.length > 0) {
  fail(
    `the normal build contains the static demo adapter (${marker}):\n` +
      inNormal.map((p) => `  ${p}`).join("\n"),
  );
}
if (inStatic.length === 0) {
  fail(`the static demo build does not contain the adapter marker ${marker}`);
}
console.log(
  `static-demo-build-check: ok (marker absent from ${normalDir}, present in ${inStatic.length} file(s) of ${staticDir})`,
);
