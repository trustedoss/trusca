// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * RFC 7807 Problem Details — shared error type used by every HTTP layer.
 *
 * Originally lived in `lib/authApi.ts` (PR #6 / 1.6, fetch-based). Promoted
 * out so the axios surface in `lib/api.ts` (PR #6 / 1.7) can throw the same
 * shape and the auth pages don't have to learn a second error class.
 *
 * Contract:
 *   - `status === 0` is reserved for transport-level failures (network, CORS,
 *     DNS, aborted). The backend never returns 0.
 *   - `detail` is always populated (falls back to `title`) so the UI can
 *     render `err.detail` without further branching.
 *   - `problem` is the parsed JSON when the server returned `application/
 *     problem+json`; `null` when the body wasn't JSON or the request never
 *     reached the server.
 *
 * Extension hardening (security review finding):
 *   RFC 7807 §3.2 allows arbitrary "extension members" alongside the standard
 *   fields. The previous parser passed them through with an unbounded index
 *   signature — a future backend change that accidentally puts a sensitive
 *   shape into a Problem extension would silently round-trip through this
 *   layer. We now run extensions through a zod schema that:
 *     - whitelists the known domain extension keys (last_super_admin_protected,
 *       cannot_modify_self, team_has_active_scans, last_team_admin_protected,
 *       team_id from F9, etc.) with explicit types;
 *     - accepts unknown keys ONLY as JSON primitives (string / number /
 *       boolean / null) — nested objects and arrays from unknown extension
 *       keys are dropped with a console warning so a leak of a sensitive
 *       shape (e.g. a stack trace nested under an unfamiliar key) is
 *       prevented automatically.
 */

import { z } from "zod";

/**
 * Domain Problem Details extension keys we know about today. Adding a new
 * extension key in the backend requires updating BOTH this whitelist and
 * the corresponding zod schema below — by design, so a future contributor
 * cannot accidentally surface a sensitive shape on the wire.
 *
 * snake_case to mirror the backend (RFC 7807 §3.2 says extension members
 * are arbitrary; we pin the convention).
 */
export const KNOWN_PROBLEM_EXTENSION_KEYS = [
  "last_super_admin_protected",
  "cannot_modify_self",
  // L1: "invalid_role_assignment" and "validation_error" were listed here but
  // the backend never emits them as extension boolean flags — removed.
  "team_has_active_scans",
  "last_team_admin_protected",
  "team_id", // F9 — team-not-found Problem Details
  // RFC 7807 sometimes sees `errors` as a sub-array on validation problems.
  // We keep it because our 422 envelope embeds Pydantic's redacted error
  // list. Strict-typed below.
  "errors",
  // Phase 4 PR #14 — admin operational endpoints (Scans / Disk / Audit /
  // Health). Each is a snake_case boolean flag that surfaces a specific
  // domain invariant. Adding them to the strict whitelist gives the UI a
  // stable, locale-independent error key without round-tripping through the
  // unknown-primitive fallback.
  "scan_already_cancelled",
  "scan_not_found",
  "audit_export_too_large",
  // B5: the same refusal for the three tables that gained CSV export. One
  // key per table rather than one shared one: the message has to name the
  // filter the reader should narrow, and "the export is too large" without
  // saying which export is not much of an answer.
  "vulnerabilities_export_too_large",
  "components_export_too_large",
  "inventory_export_too_large",
  // v2.1 Track B (B5) — public read-only demo. The demo middleware
  // (apps/backend/core/middleware.py) blocks every write with a 403 +
  // `application/problem+json` carrying this boolean flag. Whitelisting it
  // gives the UI a stable, locale-independent signal to show the friendly
  // "this is a read-only live demo" toast instead of a generic 403.
  "demo_read_only",
  // The same middleware hides some administration screens on the public
  // demo and marks that refusal of a READ with this flag (next to
  // demo_read_only), so the admin pages can say the screen is unavailable.
  "demo_admin_hidden",
  "retry_after_seconds",
] as const;

export type KnownProblemExtensionKey =
  (typeof KNOWN_PROBLEM_EXTENSION_KEYS)[number];

/** Standard RFC 7807 reserved fields — never treated as extensions. */
const RESERVED_PROBLEM_KEYS: ReadonlySet<string> = new Set([
  "type",
  "title",
  "status",
  "detail",
  "instance",
]);

/**
 * Strict schemas for each known extension key. ``z.unknown()`` is only used
 * for the validation-error sub-array because its shape is large + driven by
 * Pydantic; the standard primitive whitelist below is what gates new keys.
 */
const KNOWN_EXTENSION_SCHEMAS: Record<KnownProblemExtensionKey, z.ZodTypeAny> = {
  last_super_admin_protected: z.boolean(),
  cannot_modify_self: z.boolean(),
  team_has_active_scans: z.boolean(),
  last_team_admin_protected: z.boolean(),
  team_id: z.string(),
  errors: z.array(z.unknown()).optional(),
  scan_already_cancelled: z.boolean(),
  scan_not_found: z.boolean(),
  audit_export_too_large: z.boolean(),
  vulnerabilities_export_too_large: z.boolean(),
  components_export_too_large: z.boolean(),
  inventory_export_too_large: z.boolean(),
  demo_read_only: z.boolean(),
  demo_admin_hidden: z.boolean(),
  // How long a refused sign-in has to wait. Whitelisted so the login form can
  // say when to come back rather than only that something went wrong: the
  // 429 body deliberately says nothing about whether the address exists, so
  // this number is the only actionable thing in it.
  retry_after_seconds: z.number(),
};

/**
 * The shape we accept for an extension value when the key is NOT in the
 * whitelist. Primitive-only — nested objects / arrays from unknown keys are
 * dropped, on the theory that a backend change that accidentally leaks a
 * complex shape (stack trace fragment, internal config, etc.) under a
 * brand-new key should not silently land in the UI's error envelope.
 */
const UNKNOWN_EXTENSION_PRIMITIVE = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.null(),
]);

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  /**
   * RFC 7807 §3.2 allows arbitrary "extension members" alongside the standard
   * fields. The backend uses snake_case extension fields to surface domain
   * invariants — e.g. ``last_super_admin_protected: true``,
   * ``cannot_modify_self: true``, ``team_has_active_scans: true``. We carry
   * them through verbatim (after schema validation, see ``parseProblemBody``)
   * via an index signature so callers don't have to cast the whole problem
   * to ``Record<string, unknown>`` to read one field.
   */
  [extension: string]: unknown;
}

export class ProblemError extends Error {
  readonly status: number;
  readonly title: string;
  readonly detail: string;
  readonly problem: ProblemDetails | null;

  constructor(
    message: string,
    options: {
      status: number;
      title: string;
      detail: string;
      problem: ProblemDetails | null;
    },
  ) {
    super(message);
    this.name = "ProblemError";
    this.status = options.status;
    this.title = options.title;
    this.detail = options.detail;
    this.problem = options.problem;
  }
}

/**
 * Filter a raw extension map through the known-key whitelist + the
 * primitive-only fallback for unknown keys. Returns the sanitized map.
 *
 * Side effect: logs a console.warn for each rejection so a backend change
 * that lands a new extension key shows up in the dev console but cannot
 * silently round-trip through to the UI.
 */
function sanitizeExtensions(
  raw: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (KNOWN_PROBLEM_EXTENSION_KEYS.includes(key as KnownProblemExtensionKey)) {
      const schema = KNOWN_EXTENSION_SCHEMAS[key as KnownProblemExtensionKey];
      const parsed = schema.safeParse(value);
      if (parsed.success) {
        out[key] = parsed.data;
      } else {
        // Known key with wrong type — drop. The backend contract was
        // violated; keeping a malformed value would be worse than the
        // graceful fallback (UI uses title/detail).
        console.warn(
          `[problem] dropping malformed extension ${key}:`,
          parsed.error.issues,
        );
      }
    } else {
      // Unknown key — accept ONLY primitives. Drops nested objects /
      // arrays (which could leak a sensitive shape from the backend).
      const parsed = UNKNOWN_EXTENSION_PRIMITIVE.safeParse(value);
      if (parsed.success) {
        out[key] = parsed.data;
      } else {
        console.warn(
          `[problem] dropping unknown non-primitive extension ${key}`,
        );
      }
    }
  }
  return out;
}

/**
 * Parse an arbitrary JSON-ish body into a {@link ProblemDetails} when the
 * shape matches RFC 7807. Returns null if the body isn't an object.
 *
 * Used by both the fetch-based legacy path (`lib/authApi.ts`) and the axios
 * response interceptor (`lib/api.ts`).
 */
export function parseProblemBody(
  data: unknown,
  fallback: { status: number; statusText?: string },
): { problem: ProblemDetails | null; title: string; detail: string } {
  let title = fallback.statusText || `HTTP ${fallback.status}`;
  let detail = "";
  let problem: ProblemDetails | null = null;
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const obj = data as Record<string, unknown>;
    if (typeof obj.title === "string") title = obj.title;
    if (typeof obj.detail === "string") detail = obj.detail;

    // Strip the standard fields, then sanitize the rest as extensions.
    const rawExtensions: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj)) {
      if (!RESERVED_PROBLEM_KEYS.has(key)) rawExtensions[key] = value;
    }
    const extensions = sanitizeExtensions(rawExtensions);

    problem = {
      ...extensions,
      type: typeof obj.type === "string" ? obj.type : "about:blank",
      title,
      status: typeof obj.status === "number" ? obj.status : fallback.status,
      detail: detail || title,
      instance: typeof obj.instance === "string" ? obj.instance : undefined,
    };
  }
  return { problem, title, detail: detail || title };
}

/**
 * Read a blob as text.
 *
 * `Blob.text()` is what every browser this ships to provides, and it is what
 * runs in production. jsdom does not implement it, so without the
 * `FileReader` path the blob unwrapping below would be untestable.
 */
export async function readBlobText(blob: Blob): Promise<string> {
  if (typeof blob.text === "function") return blob.text();
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

/**
 * Turn an error body that arrived as a Blob back into parsed JSON.
 *
 * A request made with `responseType: "blob"` (every file download) gets its
 * error bodies as a Blob too, so the RFC 7807 problem the backend sent is
 * invisible to {@link parseProblemBody} until it is read. Anything that is
 * not a Blob is returned unchanged. A Blob that is not JSON (a proxy error
 * page, an empty 502) becomes null, so the caller falls back to the status
 * line instead of building a problem out of the Blob object itself.
 */
export async function unwrapBlobBody(data: unknown): Promise<unknown> {
  if (typeof Blob === "undefined" || !(data instanceof Blob)) return data;
  try {
    return JSON.parse(await readBlobText(data));
  } catch {
    return null;
  }
}
