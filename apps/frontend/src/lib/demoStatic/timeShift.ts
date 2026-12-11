// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Keeps a captured bundle looking recent: every time a thing happened inside
 * the system (a scan ran, a notification arrived, a finding was first seen)
 * moves forward by the time since the capture, so "3 minutes ago" stays
 * "3 minutes ago" and an SLA due date keeps its distance from today.
 *
 * Facts from outside the system keep their dates: when a CVE was published,
 * when CISA listed it and its due date there, a release's end of life, a
 * package's publication. Those keys are simply not in the list below. The
 * list engine works on the captured values; this runs on its output.
 */

/** Keys whose ISO date or timestamp values move. */
export const SHIFTED_KEYS: ReadonlySet<string> = new Set([
  "archived_at",
  "collected_at",
  "completed_at",
  "created_at",
  "date",
  "decided_at",
  "discovered_at",
  "due_on",
  "effective_due_date",
  "end_date",
  "evaluated_at",
  "expires_at",
  "finished_at",
  "first_detected_at",
  "generated_at",
  "last_login_at",
  "last_refresh_at",
  "last_scan_at",
  "last_succeeded_scan_at",
  "last_updated_at",
  "last_used_at",
  "next_refresh_at",
  "reachability_analyzed_at",
  "read_at",
  "requested_at",
  "revoked_at",
  "scanned_at",
  "sla_due_date",
  "snapshot_date",
  "start_date",
  "started_at",
  "updated_at",
]);

const DAY_MS = 86_400_000;
const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;
const TIMESTAMP =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.(\d{1,6}))?(Z|\+00:00)$/;

function pad(n: number, width = 2): string {
  return String(n).padStart(width, "0");
}

/** `value` moved by `deltaMs`, or `value` unchanged when it is not a UTC date. */
export function shiftValue(value: string, deltaMs: number): string {
  const date = DATE_ONLY.exec(value);
  if (date) {
    const days = Math.round(deltaMs / DAY_MS);
    const d = new Date(
      Date.UTC(+date[1], +date[2] - 1, +date[3]) + days * DAY_MS,
    );
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  }
  const ts = TIMESTAMP.exec(value);
  if (!ts) return value;
  const [, y, mo, dd, h, mi, s, , frac = "", zone] = ts;
  // Whole milliseconds move; the digits below a millisecond stay as written,
  // so two rows that differed there still do.
  const ms = Date.UTC(
    +y,
    +mo - 1,
    +dd,
    +h,
    +mi,
    +s,
    Number(frac.slice(0, 3).padEnd(3, "0")),
  );
  const d = new Date(ms + Math.round(deltaMs));
  const millis = pad(d.getUTCMilliseconds(), 3);
  const fraction =
    frac.length === 0
      ? ""
      : `.${(millis + frac.slice(3)).slice(0, frac.length)}`;
  // A value written without a fraction keeps none; the moved milliseconds
  // of such a value are dropped with it (the delta is in whole seconds).
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}` +
    `T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}` +
    `${fraction}${zone}`
  );
}

/** A copy of `body` with every shifted key's date moved by `deltaMs`. */
export function shiftDates(body: unknown, deltaMs: number): unknown {
  if (deltaMs === 0) return body;
  if (Array.isArray(body)) return body.map((item) => shiftDates(item, deltaMs));
  if (body === null || typeof body !== "object") return body;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(body as Record<string, unknown>)) {
    out[key] =
      typeof value === "string" && SHIFTED_KEYS.has(key)
        ? shiftValue(value, deltaMs)
        : shiftDates(value, deltaMs);
  }
  return out;
}

/**
 * The shift for a bundle captured at `capturedAt`, in whole seconds so a
 * value with no fraction stays exact. Never negative: a clock behind the
 * capture leaves the dates as captured.
 */
export function shiftSince(
  capturedAt: string | undefined,
  nowMs: number,
): number {
  if (!capturedAt) return 0;
  const at = Date.parse(capturedAt);
  if (Number.isNaN(at)) return 0;
  return Math.max(0, Math.floor((nowMs - at) / 1000) * 1000);
}
