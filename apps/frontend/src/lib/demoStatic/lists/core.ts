// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Building blocks for answering list requests in the browser the way the
 * server's SQL does: string order, NULL placement, timestamps, paging.
 *
 * The server is the reference. Every rule here names the PostgreSQL
 * behaviour it copies, and the capture compares this code's output with the
 * server's answers for a set of sample queries (`verify.ts`).
 */

export type Row = Record<string, unknown>;

/** A query string as the server sees it: repeated keys stay repeated. */
export class Query {
  private readonly pairs: [string, string][];

  constructor(search: string) {
    this.pairs = [];
    const raw = search.startsWith("?") ? search.slice(1) : search;
    for (const part of raw.split("&")) {
      if (part.length === 0) continue;
      const eq = part.indexOf("=");
      const key = eq === -1 ? part : part.slice(0, eq);
      const value = eq === -1 ? "" : part.slice(eq + 1);
      this.pairs.push([decodePart(key), decodePart(value)]);
    }
  }

  keys(): Set<string> {
    return new Set(this.pairs.map(([k]) => k));
  }

  /** The last value for `key` (FastAPI keeps the last of a repeated scalar). */
  get(key: string): string | undefined {
    let found: string | undefined;
    for (const [k, v] of this.pairs) if (k === key) found = v;
    return found;
  }

  all(key: string): string[] {
    return this.pairs.filter(([k]) => k === key).map(([, v]) => v);
  }
}

function decodePart(raw: string): string {
  const spaced = raw.replace(/\+/g, " ");
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
}

/** Thrown for a query the server would refuse (422) or one this code cannot answer. */
export class Unsupported extends Error {}

/**
 * Text order under the `C` collation: the UTF-8 bytes, which is code point
 * order. The capture database is created with `--lc-collate=C` (the musl
 * based images the compose files ship sort the same way), so this is the
 * order the server's `ORDER BY name` produced.
 */
export function compareText(a: string, b: string): number {
  if (a === b) return 0;
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    const x = a.codePointAt(i) ?? 0;
    const y = b.codePointAt(i) ?? 0;
    if (x !== y) return x < y ? -1 : 1;
    if (x > 0xffff) i += 1;
  }
  return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
}

const INSTANT =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?)?(Z|[+-]\d{2}:?\d{2})?$/;

/**
 * Microseconds since the epoch for an ISO timestamp as the API writes it,
 * or `null`. Microseconds, not milliseconds: rows created in one
 * transaction differ only there, and the server's order sees the difference.
 */
export function instant(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const m = INSTANT.exec(value);
  if (!m) return null;
  const [, y, mo, d, h = "0", mi = "0", s = "0", frac = "", zone] = m;
  const ms = Date.UTC(+y, +mo - 1, +d, +h, +mi, +s);
  let micros = ms * 1000 + Number(frac.padEnd(6, "0") || "0");
  if (zone && zone !== "Z") {
    const sign = zone.startsWith("-") ? -1 : 1;
    const digits = zone.slice(1).replace(":", "");
    const offsetMinutes =
      Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2));
    micros -= sign * offsetMinutes * 60_000_000;
  }
  return micros;
}

export type Compare = (a: unknown, b: unknown) => number;

export const byText: Compare = (a, b) => compareText(String(a), String(b));
export const byNumber: Compare = (a, b) => (a as number) - (b as number);
/** PostgreSQL orders `false` before `true`. */
export const byBool: Compare = (a, b) => Number(a) - Number(b);
export const byInstant: Compare = (a, b) =>
  (instant(a) ?? 0) - (instant(b) ?? 0);

export interface SortKey<T = Row> {
  value: (row: T) => unknown;
  compare: Compare;
  desc?: boolean;
  /**
   * Where NULL goes. PostgreSQL's default is last for ascending and first
   * for descending, which is what `undefined` means here.
   */
  nulls?: "first" | "last";
}

function isNull(value: unknown): boolean {
  return value === null || value === undefined;
}

/** A comparator for `ORDER BY k1, k2, ...` with PostgreSQL's NULL rules. */
export function orderBy<T>(keys: SortKey<T>[]): (a: T, b: T) => number {
  return (a, b) => {
    for (const key of keys) {
      const x = key.value(a);
      const y = key.value(b);
      const nulls = key.nulls ?? (key.desc ? "first" : "last");
      if (isNull(x) || isNull(y)) {
        if (isNull(x) && isNull(y)) continue;
        const nullFirst = nulls === "first" ? -1 : 1;
        return isNull(x) ? nullFirst : -nullFirst;
      }
      const c = key.compare(x, y);
      if (c !== 0) return key.desc ? -c : c;
    }
    return 0;
  };
}

/** A copy of `rows` in `ORDER BY` order. */
export function sortRows<T>(rows: readonly T[], keys: SortKey<T>[]): T[] {
  return [...rows].sort(orderBy(keys));
}

/**
 * `ILIKE '%term%'`: case-insensitive substring. The capture database keeps a
 * UTF-8 `ctype`, so PostgreSQL folds case beyond ASCII as `toLowerCase` does
 * for the names in the data.
 */
export function ilikeContains(value: unknown, term: string): boolean {
  if (typeof value !== "string") return false;
  return value.toLowerCase().includes(term.toLowerCase());
}

/** An integer query value within FastAPI's bounds, or `Unsupported` (a 422). */
export function intParam(
  query: Query,
  key: string,
  fallback: number,
  bounds: { min?: number; max?: number } = {},
): number {
  const raw = query.get(key);
  if (raw === undefined) return fallback;
  if (!/^[+-]?\d+$/.test(raw.trim())) throw new Unsupported(`${key}=${raw}`);
  const value = Number(raw.trim());
  if (bounds.min !== undefined && value < bounds.min)
    throw new Unsupported(`${key}=${raw}`);
  if (bounds.max !== undefined && value > bounds.max)
    throw new Unsupported(`${key}=${raw}`);
  return value;
}

/** A boolean query value the way FastAPI (pydantic) reads one. */
export function boolParam(query: Query, key: string): boolean | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  const v = raw.trim().toLowerCase();
  if (["true", "1", "yes", "on", "t", "y"].includes(v)) return true;
  if (["false", "0", "no", "off", "f", "n"].includes(v)) return false;
  throw new Unsupported(`${key}=${raw}`);
}

/** A value that must be one of `allowed`, or absent. */
export function enumParam<T extends string>(
  query: Query,
  key: string,
  allowed: readonly T[],
): T | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(raw))
    throw new Unsupported(`${key}=${raw}`);
  return raw as T;
}

/** Refuses any parameter outside `known`: the answer would ignore it. */
export function onlyParams(query: Query, known: readonly string[]): void {
  for (const key of query.keys()) {
    if (!known.includes(key))
      throw new Unsupported(`unsupported parameter ${key}`);
  }
}
