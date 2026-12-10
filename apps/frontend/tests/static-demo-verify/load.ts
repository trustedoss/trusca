/**
 * Reads a captured bundle and the server's sample answers from disk into the
 * shape `verifySamples` takes. Node only; the app never loads this.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import {
  canonicalRequestKey,
  requestKeyHash,
} from "../../src/lib/demoStatic/key";
import { fullListRequest } from "../../src/lib/demoStatic/lists/index";
import type { Row } from "../../src/lib/demoStatic/lists/core";
import type {
  SampleRecord,
  VerifyInput,
} from "../../src/lib/demoStatic/lists/verify";
import { STATIC_DEMO_ROLES } from "../../src/lib/staticDemo";

async function storedBody(
  bundle: string,
  role: string,
  request: string,
): Promise<Row | null> {
  const name = await requestKeyHash(canonicalRequestKey("GET", request));
  const file = join(bundle, role, `${name}.json`);
  if (!existsSync(file)) return null;
  const stored = JSON.parse(readFileSync(file, "utf8")) as {
    status: number;
    body?: Row;
  };
  return stored.status === 200 && stored.body ? stored.body : null;
}

/** The verify input for a bundle folder and a samples folder (one `<role>.json` each). */
export async function loadCaptured(
  bundle: string,
  samples: string,
): Promise<VerifyInput> {
  const records: SampleRecord[] = [];
  const fulls = new Map<string, Row | null>();
  const users = new Map<string, string | null>();
  for (const role of STATIC_DEMO_ROLES) {
    const file = join(samples, `${role}.json`);
    if (!existsSync(file))
      throw new Error(`no sample answers for ${role} in ${samples}`);
    const own = JSON.parse(readFileSync(file, "utf8")) as SampleRecord[];
    records.push(...own);
    const me = await storedBody(bundle, role, "/auth/me");
    users.set(role, typeof me?.id === "string" ? me.id : null);
    for (const record of own) {
      const key = `${role} ${record.path}`;
      if (!fulls.has(key)) {
        fulls.set(
          key,
          await storedBody(bundle, role, fullListRequest(record.path)),
        );
      }
    }
  }
  return {
    records,
    full: (role, path) => fulls.get(`${role} ${path}`) ?? null,
    userId: (role) => users.get(role) ?? null,
  };
}
