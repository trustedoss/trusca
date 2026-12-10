/**
 * The static demo's date shift (lib/demoStatic/timeShift.ts), on bodies
 * captured from a live read-only demo backend (fixtures/list-samples.json).
 */
import { describe, expect, it } from "vitest";

import {
  SHIFTED_KEYS,
  shiftDates,
  shiftSince,
  shiftValue,
} from "@/lib/demoStatic/timeShift";

import captured from "./fixtures/list-samples.json";

const DAY = 86_400_000;
const DATE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|\+00:00))?$/;

/** Every `path: [before, after]` where the two trees differ. */
function changes(
  a: unknown,
  b: unknown,
  at = "$",
  out: [string, unknown, unknown][] = [],
) {
  if (a && typeof a === "object" && b && typeof b === "object") {
    for (const k of Object.keys(a as object)) {
      changes(
        (a as Record<string, unknown>)[k],
        (b as Record<string, unknown>)[k],
        `${at}.${k}`,
        out,
      );
    }
  } else if (a !== b) {
    out.push([at, a, b]);
  }
  return out;
}

describe("date shift on captured bodies", () => {
  it("moves only listed keys, and only their date values", () => {
    const fulls = (captured as unknown as { fulls: Record<string, unknown> })
      .fulls;
    const moved = changes(fulls, shiftDates(fulls, 3 * DAY + 3_600_000));
    expect(moved.length).toBeGreaterThan(50);
    for (const [path, before, after] of moved) {
      const key = path
        .split(".")
        .pop()!
        .replace(/\[\d+\]$/, "");
      expect(SHIFTED_KEYS.has(key), path).toBe(true);
      expect(String(before), path).toMatch(DATE);
      expect(String(after), path).toMatch(DATE);
    }
    // Every system time the lists carry moved somewhere.
    const keys = new Set(moved.map(([p]) => p.split(".").pop()));
    for (const k of [
      "created_at",
      "updated_at",
      "first_detected_at",
      "sla_due_date",
      "started_at",
    ]) {
      expect(keys.has(k), k).toBe(true);
    }
  });

  it("leaves facts from outside the system alone", () => {
    const body = {
      published_at: "2024-01-01T00:00:00Z",
      kev_due_date: "2024-02-01",
      eol_date: "2025-01-01",
      nested: [{ created_at: "2026-01-01T00:00:00Z", summary: "2026-01-01" }],
    };
    expect(shiftDates(body, DAY)).toEqual({
      ...body,
      nested: [{ created_at: "2026-01-02T00:00:00Z", summary: "2026-01-01" }],
    });
  });
});

describe("shiftValue", () => {
  it("keeps the written precision and zone style", () => {
    expect(shiftValue("2026-12-10T14:55:17.876209Z", DAY)).toBe(
      "2026-12-11T14:55:17.876209Z",
    );
    expect(shiftValue("2026-12-10T14:55:17Z", 61_000)).toBe(
      "2026-12-10T14:56:18Z",
    );
    expect(shiftValue("2026-12-31T23:59:59.5+00:00", 1000)).toBe(
      "2027-01-01T00:00:00.5+00:00",
    );
    expect(shiftValue("2026-12-10T14:55:17.123Z", 0)).toBe(
      "2026-12-10T14:55:17.123Z",
    );
  });

  it("moves bare dates by whole days", () => {
    expect(shiftValue("2026-02-28", DAY)).toBe("2026-03-01");
    expect(shiftValue("2026-02-28", 11 * 3_600_000)).toBe("2026-02-28");
    expect(shiftValue("2026-02-28", 13 * 3_600_000)).toBe("2026-03-01");
  });

  it("leaves anything else as written", () => {
    expect(shiftValue("2026-12-10T14:55:17+09:00", DAY)).toBe(
      "2026-12-10T14:55:17+09:00",
    );
    expect(shiftValue("soon", DAY)).toBe("soon");
  });
});

describe("shiftSince", () => {
  it("is the whole seconds since the capture, never negative", () => {
    const at = Date.parse("2026-12-10T00:00:00Z");
    expect(shiftSince("2026-12-10T00:00:00Z", at + 1500)).toBe(1000);
    expect(shiftSince("2026-12-10T00:00:00Z", at - 5000)).toBe(0);
    expect(shiftSince(undefined, at)).toBe(0);
    expect(shiftSince("never", at)).toBe(0);
  });

  it("returns the body itself when there is nothing to move", () => {
    const body = { created_at: "2026-01-01T00:00:00Z" };
    expect(shiftDates(body, 0)).toBe(body);
  });
});
