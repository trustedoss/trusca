// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * GET /v1/projects/{project_id}/compliance, after `list_project_compliance`
 * in apps/backend/services/compliance_service.py. The Obligations view is
 * the same list with `has_obligations=true`.
 */
import {
  Unsupported,
  boolParam,
  byNumber,
  byText,
  enumParam,
  ilikeContains,
  intParam,
  onlyParams,
  sortRows,
  type Query,
  type Row,
  type SortKey,
} from "@/lib/demoStatic/lists/core";
import type { ListHandler } from "@/lib/demoStatic/lists/types";

const CATEGORIES = ["allowed", "conditional", "forbidden", "unknown"];
/** `_license_rank_case`: unknown (and anything else) is 0. */
const RANK: Record<string, number> = {
  forbidden: 3,
  conditional: 2,
  allowed: 1,
};

function obligationKinds(row: Row): string[] {
  const list = Array.isArray(row.obligations) ? (row.obligations as Row[]) : [];
  return list.map((o) => String(o.kind));
}

function answer(full: Row, query: Query): Row {
  onlyParams(query, [
    "limit",
    "offset",
    "category",
    "kind",
    "search",
    "has_obligations",
    "sort",
    "order",
    "conflict",
  ]);
  const limit = intParam(query, "limit", 50, { min: 1, max: 500 });
  const offset = intParam(query, "offset", 0, { min: 0 });
  const search = query.get("search");
  if (search !== undefined && search.length > 255)
    throw new Unsupported("search");
  const hasObligations = boolParam(query, "has_obligations");
  const sort =
    enumParam(query, "sort", [
      "category",
      "license_name",
      "spdx_id",
      "affected_count",
    ]) ?? "category";
  const order = enumParam(query, "order", ["asc", "desc"]) ?? "desc";
  const conflict = enumParam(query, "conflict", [
    "compatible",
    "conditional",
    "incompatible",
    "unknown",
  ]);

  const rows0 = (full.items as Row[]) ?? [];
  const page = (items: Row[], total: number, summary: unknown) => ({
    ...full,
    items,
    total,
    limit,
    offset,
    conflict_summary: summary,
  });
  // A project with no succeeded scan has no rows and no summary whatever the filters.
  if (rows0.length === 0 && full.conflict_summary == null)
    return page([], 0, null);

  const rawCategories = query.all("category");
  const categories =
    rawCategories.length === 0
      ? null
      : rawCategories.filter((c) => CATEGORIES.includes(c));
  // Both return before the conflict verdicts are worked out, so no summary.
  if (categories?.length === 0) return page([], 0, null);
  const rawKinds = query.all("kind");
  const kinds =
    rawKinds.length === 0
      ? null
      : [
          ...new Set(
            rawKinds
              .map((k) => k.trim())
              .filter((k) => k.length > 0 && k.length <= 64),
          ),
        ];
  if (kinds?.length === 0) return page([], 0, null);

  let rows = rows0;
  if (categories)
    rows = rows.filter((r) => categories.includes(String(r.category)));
  if (conflict) {
    rows = rows.filter((r) => (r.conflict as Row | null)?.verdict === conflict);
  }
  if (search) {
    const term = search.trim();
    rows = rows.filter(
      (r) =>
        ilikeContains(r.spdx_id, term) || ilikeContains(r.license_name, term),
    );
  }
  if (kinds) {
    rows = rows.filter((r) =>
      obligationKinds(r).some((k) => kinds.includes(k)),
    );
  } else if (hasObligations !== undefined) {
    rows = rows.filter((r) => obligationKinds(r).length > 0 === hasObligations);
  }

  const desc = order === "desc";
  const primary: SortKey =
    sort === "category"
      ? { value: (r) => RANK[String(r.category)] ?? 0, compare: byNumber, desc }
      : sort === "license_name"
        ? { value: (r) => r.license_name, compare: byText, desc }
        : sort === "spdx_id"
          ? { value: (r) => r.spdx_id, compare: byText, desc, nulls: "last" }
          : {
              value: (r) => r.affected_component_count,
              compare: byNumber,
              desc,
            };
  const sorted = sortRows(rows, [
    primary,
    { value: (r) => r.license_name, compare: byText },
    { value: (r) => r.license_id, compare: byText },
  ]);
  return page(
    sorted.slice(offset, offset + limit),
    sorted.length,
    full.conflict_summary,
  );
}

export const projectCompliance: ListHandler = {
  name: "project-compliance",
  answer: (full, query) => answer(full, query),
};
