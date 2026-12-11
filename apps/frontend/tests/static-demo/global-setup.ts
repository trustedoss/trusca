/**
 * Puts a data bundle into the static demo build, named the way the adapter
 * looks files up (src/lib/demoStatic/FORMAT.md).
 *
 * By default that is the hand-made fixture. Its file names come from the same
 * key function the adapter uses; that function is pinned separately by the
 * shared vectors in src/lib/demoStatic/key-vectors.json, whose hashes were
 * computed outside it. With `STATIC_DEMO_BUNDLE` set, the captured bundle in
 * that folder is copied in as it is.
 */
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalRequestKey, requestKeyHash } from "../../src/lib/demoStatic/key";
import { STATIC_DEMO_ROLES } from "../../src/lib/staticDemo";
import { FIXTURE } from "./fixture";
import {
  STATIC_DEMO_BASE_PATH,
  STATIC_DEMO_BUNDLE,
  STATIC_DEMO_DATA_BASE,
  STATIC_DEMO_DATA_TAG,
  STATIC_DEMO_OUT_DIR,
  STATIC_DEMO_SITE_MANIFEST,
} from "./paths";

const FRONTEND = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

/**
 * What the build is: the sub-path it was built for and its data folder. The
 * packaging step (scripts/static_demo_site.py) checks the tree against it, and
 * the documentation deploy unpacks the build where the base path says.
 */
function writeSiteManifest(): void {
  const manifest = {
    format: 1,
    base_path: STATIC_DEMO_BASE_PATH,
    data_tag: STATIC_DEMO_DATA_TAG,
  };
  writeFileSync(
    join(FRONTEND, STATIC_DEMO_OUT_DIR, STATIC_DEMO_SITE_MANIFEST),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );
}

export default async function globalSetup(): Promise<void> {
  writeSiteManifest();
  const dataDir = join(
    FRONTEND,
    STATIC_DEMO_OUT_DIR,
    STATIC_DEMO_DATA_BASE.slice(STATIC_DEMO_BASE_PATH.length),
  );
  rmSync(dataDir, { recursive: true, force: true });
  if (STATIC_DEMO_BUNDLE) {
    for (const role of STATIC_DEMO_ROLES) {
      const folder = join(STATIC_DEMO_BUNDLE, role);
      if (!existsSync(folder) || readdirSync(folder).length === 0) {
        throw new Error(`the captured bundle has no files for ${role} in ${folder}`);
      }
    }
    cpSync(STATIC_DEMO_BUNDLE, dataDir, { recursive: true });
    return;
  }
  for (const [role, entries] of Object.entries(FIXTURE)) {
    mkdirSync(join(dataDir, role), { recursive: true });
    for (const entry of entries) {
      const key = canonicalRequestKey("GET", entry.path);
      const file = join(dataDir, role, `${await requestKeyHash(key)}.json`);
      writeFileSync(file, JSON.stringify(entry.response));
    }
  }
}
