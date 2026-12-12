#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Re-pin the copy of BomLens's shared design tokens.
 *
 *   node scripts/refresh-bomlens-tokens.mjs            # upstream main
 *   node scripts/refresh-bomlens-tokens.mjs --ref <branch, tag or sha>
 *
 * Resolves the ref to a commit, downloads `docker/shared/bomlens-tokens.css`
 * at that commit byte for byte, and writes it to
 * `design-tokens/bomlens-tokens.css` together with the sidecar
 * `design-tokens/bomlens-tokens.provenance.json` (repository, path, ref,
 * commit, sha256). The copy is never edited by hand: an edit without a
 * re-pin fails `tests/unit/design/bomlensTokenParity.test.ts`, because the
 * sidecar's sha256 no longer matches.
 *
 * After a re-pin, run that test. A value that moved upstream fails the
 * parity table there; decide per token whether the portal follows (change
 * `src/index.css`) or keeps its own value (record the gap in the test).
 *
 * Network access to api.github.com and raw.githubusercontent.com is needed.
 * Set GITHUB_TOKEN to raise the API rate limit; it is sent to the API only.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPOSITORY = "sktelecom/bomlens";
const UPSTREAM_PATH = "docker/shared/bomlens-tokens.css";

const HERE = dirname(fileURLToPath(import.meta.url));
const TARGET_DIR = join(HERE, "..", "design-tokens");
const COPY = join(TARGET_DIR, "bomlens-tokens.css");
const SIDECAR = join(TARGET_DIR, "bomlens-tokens.provenance.json");

function parseRef(argv) {
  const i = argv.indexOf("--ref");
  if (i === -1) return "main";
  const ref = argv[i + 1];
  if (!ref || ref.startsWith("--")) {
    throw new Error("--ref needs a value (a branch, tag or commit sha)");
  }
  return ref;
}

async function resolveCommit(ref) {
  const headers = { Accept: "application/vnd.github.sha" };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  const url = `https://api.github.com/repos/${REPOSITORY}/commits/${encodeURIComponent(ref)}`;
  const res = await fetch(url, { headers });
  if (!res.ok) throw new Error(`resolving ${ref}: HTTP ${res.status} from ${url}`);
  const sha = (await res.text()).trim();
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`resolving ${ref}: unexpected answer ${sha}`);
  return sha;
}

async function download(commit) {
  const url = `https://raw.githubusercontent.com/${REPOSITORY}/${commit}/${UPSTREAM_PATH}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`downloading ${UPSTREAM_PATH}: HTTP ${res.status} from ${url}`);
  // Bytes, not text: the pin is a sha256 over exactly what upstream holds.
  return Buffer.from(await res.arrayBuffer());
}

async function main() {
  const ref = parseRef(process.argv.slice(2));
  const commit = await resolveCommit(ref);
  const bytes = await download(commit);
  const sha256 = createHash("sha256").update(bytes).digest("hex");

  const previous = JSON.parse(readFileSync(SIDECAR, "utf8"));
  writeFileSync(COPY, bytes);
  writeFileSync(
    SIDECAR,
    `${JSON.stringify(
      {
        ...previous,
        repository: `https://github.com/${REPOSITORY}`,
        path: UPSTREAM_PATH,
        ref,
        commit,
        sha256,
      },
      null,
      2,
    )}\n`,
  );
  const moved = previous.sha256 === sha256 ? "unchanged" : `was ${previous.sha256}`;
  console.log(`bomlens-tokens: pinned ${REPOSITORY}@${commit} (${ref}), sha256 ${sha256}, ${moved}`);
}

main().catch((err) => {
  console.error(`bomlens-tokens: ${err.message}`);
  process.exit(1);
});
