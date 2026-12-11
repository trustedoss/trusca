// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Holds the browser's list answers against the server's.
 *
 * The capture sends sample queries to the live server and keeps its answers
 * (`samples/<role>.json`, written by apps/backend/scripts/demo_capture). For
 * each one this runs the list handler over the full list stored in the
 * bundle and compares the whole body: rows, their order, totals and every
 * summary field. The server is the oracle, so a handler cannot agree with
 * itself into passing.
 */
import {
  LIST_ENTRIES,
  answerList,
  type ListEntry,
} from "@/lib/demoStatic/lists/index";
import { Unsupported, type Row } from "@/lib/demoStatic/lists/core";

export interface SampleRecord {
  list: string;
  role: string;
  path: string;
  query: string;
  status: number;
  body: unknown;
}

/**
 * Envelope fields the server fills from its clock at request time; the
 * browser keeps the captured value, so they are not compared.
 */
export const CLOCK_FIELDS: Readonly<Record<string, readonly string[]>> = {
  "project-compliance": ["generated_at"],
};

/** Where `a` and `b` first differ, or `null` when they are equal. */
export function firstDifference(
  a: unknown,
  b: unknown,
  at = "$",
): string | null {
  if (a === b) return null;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length)
      return `${at}: ${a.length} entries, expected ${b.length}`;
    for (let i = 0; i < a.length; i += 1) {
      const d = firstDifference(a[i], b[i], `${at}[${i}]`);
      if (d) return d;
    }
    return null;
  }
  if (
    a &&
    b &&
    typeof a === "object" &&
    typeof b === "object" &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const ka = Object.keys(a as Row).sort();
    const kb = Object.keys(b as Row).sort();
    if (ka.join(",") !== kb.join(","))
      return `${at}: keys ${ka.join(",")}, expected ${kb.join(",")}`;
    for (const k of ka) {
      const d = firstDifference((a as Row)[k], (b as Row)[k], `${at}.${k}`);
      if (d) return d;
    }
    return null;
  }
  return `${at}: ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`;
}

function withoutClock(entry: ListEntry, body: unknown): unknown {
  const fields = CLOCK_FIELDS[entry.name];
  if (!fields || !body || typeof body !== "object") return body;
  const copy = { ...(body as Row) };
  for (const f of fields) delete copy[f];
  return copy;
}

export interface VerifyInput {
  records: readonly SampleRecord[];
  /** The stored full-list body for `role` and `path`, or `null` if none. */
  full: (role: string, path: string) => Row | null;
  /** The signed-in user id of `role`. */
  userId: (role: string) => string | null;
  entries?: readonly ListEntry[];
}

export interface VerifyResult {
  compared: number;
  failures: string[];
}

export function verifySamples(input: VerifyInput): VerifyResult {
  const entries = input.entries ?? LIST_ENTRIES;
  const byName = new Map(entries.map((e) => [e.name, e]));
  const failures: string[] = [];
  const seen = new Set<string>();
  let compared = 0;
  for (const record of input.records) {
    const label = `${record.role} GET ${record.path}?${record.query}`;
    const entry = byName.get(record.list);
    if (!entry) {
      failures.push(`${label}: no list named ${record.list}`);
      continue;
    }
    seen.add(entry.name);
    const full = input.full(record.role, record.path);
    if (!full) {
      failures.push(`${label}: the bundle has no full list for ${record.path}`);
      continue;
    }
    let body: unknown;
    try {
      body = answerList(entry, full, record.query, {
        userId: input.userId(record.role),
      });
    } catch (err) {
      const reason =
        err instanceof Unsupported
          ? // problem-detail-lint-allow: the engine's own refusal, never a Problem
            `unsupported (${err.message})`
          : String(err);
      failures.push(`${label}: ${reason}`);
      continue;
    }
    compared += 1;
    const diff = firstDifference(
      withoutClock(entry, body),
      withoutClock(entry, record.body),
    );
    if (diff) failures.push(`${label}: ${diff}`);
  }
  for (const entry of entries) {
    if (!seen.has(entry.name))
      failures.push(`${entry.name}: no sample was compared`);
  }
  return { compared, failures };
}
