/**
 * The DevSecOps tab's vocabulary against the backend's
 * (`apps/backend/models/security_check_vocab.py`) and against both locales.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  ALWAYS_APPLICABLE,
  CHECK_TYPES,
  TRIGGERS,
} from "@/features/projects/devsecops/vocabulary";
import en from "@/locales/en/devsecops.json";
import ko from "@/locales/ko/devsecops.json";

const SOURCE = readFileSync(
  resolve(__dirname, "../../../../backend/models/security_check_vocab.py"),
  "utf-8",
);

/** The string literals of one tuple or set assignment in the Python module. */
function backend(name: string): string[] {
  const match = new RegExp(
    `^${name}\\b[^=]*=\\s*(?:frozenset\\(\\s*)?[({]([\\s\\S]*?)[)}]`,
    "m",
  ).exec(SOURCE);
  expect(match, `${name} not found in security_check_vocab.py`).not.toBeNull();
  const body = match![1].replace(/#.*$/gm, "");
  return [...body.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]).sort();
}

const sorted = (values: readonly string[]) => [...values].sort();

describe("security check vocabulary", () => {
  it("mirrors the backend check types, triggers and always-applicable set", () => {
    expect(sorted(CHECK_TYPES)).toEqual(backend("CHECK_TYPE_VALUES"));
    expect(sorted(TRIGGERS)).toEqual(backend("TRIGGER_VALUES"));
    expect(sorted(ALWAYS_APPLICABLE)).toEqual(
      backend("NOT_APPLICABLE_FORBIDDEN_CHECK_TYPES"),
    );
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s names every backend value the tab prints", (_locale, bundle) => {
    expect(sorted(Object.keys(bundle.check))).toEqual(
      backend("CHECK_TYPE_VALUES"),
    );
    expect(sorted(Object.keys(bundle.trigger))).toEqual(
      backend("TRIGGER_VALUES"),
    );
    expect(sorted(Object.keys(bundle.outcome))).toEqual(
      backend("REPORTED_OUTCOME_VALUES"),
    );
    expect(sorted(Object.keys(bundle.processing))).toEqual(
      backend("PROCESSING_STATUS_VALUES"),
    );
    expect(sorted(Object.keys(bundle.reason))).toEqual(
      sorted([
        ...backend("BASELINE_INELIGIBLE_API_REASONS"),
        ...backend("BASELINE_INELIGIBLE_NORMALIZER_REASONS"),
      ]),
    );
  });
});
