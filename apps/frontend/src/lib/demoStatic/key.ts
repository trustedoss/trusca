// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Request keys for the static demo data bundle.
 *
 * The capture side (a script that calls a live read-only stack) and this
 * reading side have to agree on one name for one request. Both build the
 * canonical key below and store or look up the response under the SHA-256 of
 * that key. `FORMAT.md` in this folder is the written contract, and
 * `key-vectors.json` holds input/output pairs both sides test against.
 *
 * Canonical key: `<METHOD> <path>[?<query>]`
 *   - METHOD in upper case.
 *   - path without the API base, each segment percent-decoded once and then
 *     encoded with `encodeURIComponent`. A segment that arrived as `%2F` stays
 *     one segment, and `:` comes out as `%3A` whether or not the caller
 *     encoded it.
 *   - query pairs from the request URL, each key and value decoded (`+` is a
 *     space) and re-encoded the same way, then sorted by encoded key and then
 *     encoded value, joined with `&`. Repeated keys stay repeated. No `?`
 *     when there are none.
 *
 * Hashing the key rather than using it as a file name keeps `%2F`, `?` and
 * long filter strings out of the static host's path handling.
 */

/** Decode once; a malformed escape is kept as written. */
function decodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function canonicalPath(rawPath: string): string {
  const path = rawPath.length === 0 ? "/" : rawPath;
  return path
    .split("/")
    .map((segment) => encodeURIComponent(decodeOnce(segment)))
    .join("/");
}

function canonicalQuery(rawQuery: string): string {
  if (rawQuery.length === 0) return "";
  const pairs: [string, string][] = [];
  for (const part of rawQuery.split("&")) {
    if (part.length === 0) continue;
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const rawValue = eq === -1 ? "" : part.slice(eq + 1);
    pairs.push([
      encodeURIComponent(decodeOnce(rawKey.replace(/\+/g, " "))),
      encodeURIComponent(decodeOnce(rawValue.replace(/\+/g, " "))),
    ]);
  }
  // Sorted after encoding, so every character compared is ASCII and any
  // language's plain string ordering gives the same result.
  pairs.sort((a, b) => {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
    return 0;
  });
  return pairs
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
}

/**
 * The canonical key for `method` and `pathAndQuery` (a path relative to the
 * API base, optionally followed by `?query`; a fragment is ignored).
 */
export function canonicalRequestKey(
  method: string,
  pathAndQuery: string,
): string {
  const withoutFragment = pathAndQuery.split("#")[0];
  const q = withoutFragment.indexOf("?");
  const rawPath = q === -1 ? withoutFragment : withoutFragment.slice(0, q);
  const rawQuery = q === -1 ? "" : withoutFragment.slice(q + 1);
  const query = canonicalQuery(rawQuery);
  const key = `${method.toUpperCase()} ${canonicalPath(rawPath)}`;
  return query.length > 0 ? `${key}?${query}` : key;
}

/** Lower-case hex SHA-256 of the UTF-8 bytes of `key`. */
export async function requestKeyHash(key: string): Promise<string> {
  const bytes = new TextEncoder().encode(key);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
