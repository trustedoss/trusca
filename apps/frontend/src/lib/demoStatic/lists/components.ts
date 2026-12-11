// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * GET /v1/projects/{project_id}/components, after
 * `list_components_for_project` in apps/backend/services/project_detail_service.py,
 * and GET /v1/inventory/components, after `list_inventory_components` in
 * apps/backend/services/inventory_service.py.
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

/** `_SEVERITY_RANK`; the response carries `_SEVERITY_FROM_RANK` of it. */
const SEVERITY_RANK: Record<string, number> = {
  none: 0,
  info: 1,
  unknown: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};
const LICENSE_RANK: Record<string, number> = {
  unknown: 0,
  allowed: 1,
  conditional: 2,
  forbidden: 3,
};
const SCOPE_RANK: Record<string, number> = {
  unspecified: 0,
  optional: 1,
  required: 2,
};

/** A rank filter with unknown values dropped; `[]` means "matches nothing". */
function ranks(
  query: Query,
  key: string,
  table: Record<string, number>,
): number[] | null {
  const values = query.all(key);
  if (values.length === 0) return null;
  return values.filter((v) => v in table).map((v) => table[v]);
}

function rankOf(table: Record<string, number>, value: unknown): number {
  return table[String(value)] ?? 0;
}

/**
 * `Component.purl`, the package without its version. The row carries the
 * versioned purl; the version is the part after the last `@` of the name.
 */
export function unversionedPurl(purl: unknown): string | null {
  if (typeof purl !== "string") return null;
  const cut = purl.search(/[?#]/);
  const head = cut === -1 ? purl : purl.slice(0, cut);
  const slash = head.lastIndexOf("/");
  const at = head.indexOf("@", slash + 1);
  return at === -1 ? head : head.slice(0, at);
}

function projectComponents(full: Row, query: Query): Row {
  onlyParams(query, [
    "limit",
    "offset",
    "search",
    "severity",
    "license_category",
    "dependency_scope",
    "direct",
    "eol",
    "outdated",
    "malicious",
    "sort",
    "order",
  ]);
  const limit = intParam(query, "limit", 50, { min: 1, max: 500 });
  const offset = intParam(query, "offset", 0, { min: 0 });
  const search = query.get("search");
  if (search !== undefined && search.length > 255)
    throw new Unsupported("search");
  const direct = boolParam(query, "direct");
  const eol = boolParam(query, "eol");
  const outdated = boolParam(query, "outdated");
  const malicious = boolParam(query, "malicious");
  const sort =
    enumParam(query, "sort", ["name", "severity", "license"]) ?? "name";
  const order = enumParam(query, "order", ["asc", "desc"]) ?? "asc";
  const empty = { items: [], total: 0, limit, offset };

  const severity = ranks(query, "severity", SEVERITY_RANK);
  const license = ranks(query, "license_category", LICENSE_RANK);
  const scope = ranks(query, "dependency_scope", SCOPE_RANK);
  if (severity?.length === 0 || license?.length === 0 || scope?.length === 0)
    return empty;

  let rows = (full.items as Row[]) ?? [];
  const term = search?.trim();
  if (term) {
    rows = rows.filter(
      (r) =>
        ilikeContains(r.name, term) ||
        ilikeContains(unversionedPurl(r.purl), term),
    );
  }
  if (severity)
    rows = rows.filter((r) =>
      severity.includes(rankOf(SEVERITY_RANK, r.severity_max)),
    );
  if (license) {
    rows = rows.filter((r) =>
      license.includes(rankOf(LICENSE_RANK, r.license_category)),
    );
  }
  if (direct !== undefined)
    rows = rows.filter((r) => Boolean(r.direct) === direct);
  if (scope) {
    rows = rows.filter((r) =>
      scope.includes(
        r.dependency_scope == null ? 0 : rankOf(SCOPE_RANK, r.dependency_scope),
      ),
    );
  }
  if (eol !== undefined)
    rows = rows.filter((r) => (r.eol_state === "eol") === eol);
  if (outdated !== undefined) {
    rows = rows.filter((r) => (r.currency_state === "outdated") === outdated);
  }
  if (malicious !== undefined) {
    rows = rows.filter((r) => (r.malicious_state === "flagged") === malicious);
  }

  const desc = order === "desc";
  const name: SortKey = { value: (r) => r.name, compare: byText };
  const id: SortKey = { value: (r) => r.id, compare: byText };
  const keys: SortKey[] =
    sort === "name"
      ? [{ ...name, desc }, { value: (r) => r.version, compare: byText }, id]
      : sort === "severity"
        ? [
            {
              value: (r) => rankOf(SEVERITY_RANK, r.severity_max),
              compare: byNumber,
              desc,
            },
            name,
            id,
          ]
        : [
            {
              value: (r) => rankOf(LICENSE_RANK, r.license_category),
              compare: byNumber,
              desc,
            },
            name,
            id,
          ];
  const sorted = sortRows(rows, keys);
  return {
    items: sorted.slice(offset, offset + limit),
    total: sorted.length,
    limit,
    offset,
  };
}

function inventoryComponents(full: Row, query: Query): Row {
  onlyParams(query, [
    "limit",
    "offset",
    "q",
    "package_type",
    "severity",
    "license_category",
    "eol",
    "outdated",
    "sort",
    "order",
  ]);
  const limit = intParam(query, "limit", 50, { min: 1, max: 200 });
  const offset = intParam(query, "offset", 0, { min: 0 });
  const q = query.get("q");
  if (q !== undefined && q.length > 255) throw new Unsupported("q");
  const eol = boolParam(query, "eol");
  const outdated = boolParam(query, "outdated");
  // `false` keeps only rows whose versions were checked and none matched; a
  // row whose versions were never checked shows `false` too, so the row
  // cannot tell the two apart.
  if (eol === false || outdated === false)
    throw new Unsupported("eol/outdated=false");
  const sort =
    enumParam(query, "sort", [
      "name",
      "project_count",
      "severity",
      "license",
    ]) ?? "project_count";
  const order = enumParam(query, "order", ["asc", "desc"]) ?? "desc";
  const empty = { items: [], total: 0, limit, offset };

  const severity = ranks(query, "severity", SEVERITY_RANK);
  const license = ranks(query, "license_category", LICENSE_RANK);
  if (severity?.length === 0 || license?.length === 0) return empty;
  const rawTypes = query.all("package_type");
  const types =
    rawTypes.length === 0
      ? null
      : rawTypes.map((t) => t.trim()).filter(Boolean);
  if (types?.length === 0) return empty;

  let rows = (full.items as Row[]) ?? [];
  const term = q?.trim();
  if (term)
    rows = rows.filter(
      (r) => ilikeContains(r.name, term) || ilikeContains(r.purl, term),
    );
  if (types) rows = rows.filter((r) => types.includes(String(r.package_type)));
  if (severity)
    rows = rows.filter((r) =>
      severity.includes(rankOf(SEVERITY_RANK, r.severity_max)),
    );
  if (license) {
    rows = rows.filter((r) =>
      license.includes(rankOf(LICENSE_RANK, r.license_category_max)),
    );
  }
  if (eol) rows = rows.filter((r) => r.eol === true);
  if (outdated) rows = rows.filter((r) => r.outdated === true);

  const desc = order === "desc";
  const primary: SortKey =
    sort === "name"
      ? { value: (r) => r.name, compare: byText, desc }
      : sort === "project_count"
        ? { value: (r) => r.project_count, compare: byNumber, desc }
        : sort === "severity"
          ? {
              value: (r) => rankOf(SEVERITY_RANK, r.severity_max),
              compare: byNumber,
              desc,
            }
          : {
              value: (r) => rankOf(LICENSE_RANK, r.license_category_max),
              compare: byNumber,
              desc,
            };
  const sorted = sortRows(rows, [
    primary,
    { value: (r) => r.name, compare: byText },
    { value: (r) => r.component_id, compare: byText },
  ]);
  return {
    items: sorted.slice(offset, offset + limit),
    total: sorted.length,
    limit,
    offset,
  };
}

export const projectComponentsList: ListHandler = {
  name: "project-components",
  answer: (full, query) => projectComponents(full, query),
};

export const inventoryComponentsList: ListHandler = {
  name: "inventory-components",
  answer: (full, query) => inventoryComponents(full, query),
};
