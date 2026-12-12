/**
 * The company-wide DevSecOps and ISO/IEC 18974 evidence vocabulary against
 * the backend (the coverage service, the dashboard and evidence schemas, the
 * evidence catalog) and against both locales.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  APPLICABILITY_STATES,
  EVIDENCE_ITEM_IDS,
  EVIDENCE_LINK_KINDS,
  EVIDENCE_LINK_TAB,
  EVIDENCE_STATES,
  FAILURE_REASONS,
  OTHER_CHECK_CATEGORIES,
  OTHER_CHECKS,
  evidenceItemKey,
} from "@/features/devsecops/vocabulary";
import en from "@/locales/en/devsecops.json";
import ko from "@/locales/ko/devsecops.json";

const BACKEND = resolve(__dirname, "../../../../backend");
const read = (path: string) => readFileSync(resolve(BACKEND, path), "utf-8");

const CATALOG = JSON.parse(read("services/iso18974_evidence.json")) as {
  evidence_states: string[];
  items: { id: string; summary: string }[];
  linked_checks: string[];
  beyond_standard_checks: string[];
  unmapped_checks: string[];
};

/** The string literals of `NAME ... = (...)` or `NAME = Literal[...]` in a Python module. */
function literals(source: string, name: string): string[] {
  const match = new RegExp(`^${name}\\b[^=]*=\\s*(?:Literal\\[|\\()([\\s\\S]*?)[\\])]`, "m").exec(
    source,
  );
  expect(match, `${name} not found`).not.toBeNull();
  return [...match![1].replace(/#.*$/gm, "").matchAll(/"([a-z_]+)"/g)].map((m) => m[1]).sort();
}

const sorted = (values: readonly string[]) => [...values].sort();

describe("DevSecOps dashboard and evidence vocabulary", () => {
  it("mirrors the applicability states of the coverage service and the schema", () => {
    expect(sorted(APPLICABILITY_STATES)).toEqual(
      literals(read("services/coverage_service.py"), "APPLICABILITY_STATES"),
    );
    expect(sorted(APPLICABILITY_STATES)).toEqual(
      literals(read("schemas/devsecops_dashboard.py"), "ApplicabilityState"),
    );
  });

  it("mirrors the failure reasons of the dashboard schema", () => {
    expect(sorted(FAILURE_REASONS)).toEqual(
      literals(read("schemas/devsecops_dashboard.py"), "FailureReason"),
    );
  });

  it("mirrors the evidence states, link kinds and categories of the evidence schema", () => {
    const schema = read("schemas/iso18974_evidence.py");
    expect(sorted(EVIDENCE_STATES)).toEqual(literals(schema, "EvidenceState"));
    expect(sorted(EVIDENCE_STATES)).toEqual(sorted(CATALOG.evidence_states));
    expect(sorted(EVIDENCE_LINK_KINDS)).toEqual(literals(schema, "EvidenceLinkKind"));
    expect(sorted(OTHER_CHECK_CATEGORIES)).toEqual(literals(schema, "OtherCheckCategory"));
  });

  it("lists the catalog's items in the catalog's order", () => {
    expect([...EVIDENCE_ITEM_IDS]).toEqual(CATALOG.items.map((item) => item.id));
  });

  it("files the unlinked checks the way the catalog does", () => {
    expect(sorted(OTHER_CHECKS.beyond_standard)).toEqual(sorted(CATALOG.beyond_standard_checks));
    expect(sorted(OTHER_CHECKS.no_linked_item)).toEqual(sorted(CATALOG.unmapped_checks));
  });

  it("sends every link kind somewhere, or names it on purpose", () => {
    expect(sorted(Object.keys(EVIDENCE_LINK_TAB))).toEqual(sorted(EVIDENCE_LINK_KINDS));
  });

  it("keeps the English item text the catalog's summary", () => {
    for (const item of CATALOG.items) {
      expect(
        (en.evidence.item as Record<string, string>)[evidenceItemKey(item.id)],
        item.id,
      ).toBe(item.summary);
    }
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s names every value the screens print", (_locale, bundle) => {
    expect(sorted(Object.keys(bundle.state))).toEqual(sorted(APPLICABILITY_STATES));
    expect(sorted(Object.keys(bundle.evidence.state))).toEqual(sorted(CATALOG.evidence_states));
    expect(sorted(Object.keys(bundle.evidence.item))).toEqual(
      sorted(CATALOG.items.map((item) => evidenceItemKey(item.id))),
    );
    expect(sorted(Object.keys(bundle.evidence.link))).toEqual(sorted(EVIDENCE_LINK_KINDS));
    expect(sorted(Object.keys(bundle.portfolio.failures.reason))).toEqual(sorted(FAILURE_REASONS));
    for (const category of OTHER_CHECK_CATEGORIES) {
      expect(bundle.evidence.other[category].title, category).toBeTruthy();
    }
  });
});
