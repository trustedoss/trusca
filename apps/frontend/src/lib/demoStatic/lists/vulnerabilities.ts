// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * GET /v1/projects/{project_id}/vulnerabilities, after
 * `list_project_vulnerabilities` in apps/backend/services/vulnerability_service.py.
 */
import {
  Unsupported,
  byInstant,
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
import type { ListContext, ListHandler } from "@/lib/demoStatic/lists/types";

const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
const STATUSES = [
  "new",
  "analyzing",
  "exploitable",
  "not_affected",
  "false_positive",
  "fixed",
  "suppressed",
];
const LICENSE_CATEGORIES = ["unknown", "allowed", "conditional", "forbidden"];
const SORTS = [
  "severity",
  "cvss",
  "status",
  "discovered_at",
  "epss",
  "reachable",
  "component",
  "priority",
  "sla_due",
] as const;

/** `_severity_rank_case`: anything else is 0. */
function severityRank(row: Row): number {
  switch (row.severity) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    case "info":
    case "unknown":
      return 1;
    default:
      return 0;
  }
}

function reachRank(row: Row): number {
  if (row.reachable === true) return 2;
  if (row.reachable === null || row.reachable === undefined) return 1;
  return 0;
}

/** A repeated filter with unknown values dropped; `[]` means "matches nothing". */
function cleaned(
  query: Query,
  key: string,
  allowed: string[],
): string[] | null {
  const values = query.all(key);
  if (values.length === 0) return null;
  return values.filter((v) => allowed.includes(v));
}

function sortKeys(sort: (typeof SORTS)[number], desc: boolean): SortKey[] {
  const severityDesc: SortKey = {
    value: severityRank,
    compare: byNumber,
    desc: true,
  };
  switch (sort) {
    case "severity":
      return [{ value: severityRank, compare: byNumber, desc }];
    case "priority":
      return [
        { value: (r) => (r.kev === true ? 1 : 0), compare: byNumber, desc },
        severityDesc,
        {
          value: (r) => r.epss_score,
          compare: byNumber,
          desc: true,
          nulls: "last",
        },
      ];
    case "reachable":
      return [{ value: reachRank, compare: byNumber, desc }, severityDesc];
    case "cvss":
      return [
        {
          value: (r) => r.cvss_score,
          compare: byNumber,
          desc,
          nulls: desc ? "last" : "first",
        },
      ];
    case "epss":
      return [
        { value: (r) => r.epss_score, compare: byNumber, desc, nulls: "last" },
      ];
    case "sla_due":
      return [
        {
          value: (r) => r.sla_due_date,
          compare: byInstant,
          desc,
          nulls: "last",
        },
      ];
    case "status":
      return [{ value: (r) => r.status, compare: byText, desc }];
    case "component":
      return [
        { value: (r) => r.affected_component_name, compare: byText, desc },
      ];
    case "discovered_at":
      return [{ value: (r) => r.discovered_at, compare: byInstant, desc }];
  }
}

function answer(full: Row, query: Query, ctx: ListContext): Row {
  onlyParams(query, [
    "limit",
    "offset",
    "search",
    "severity",
    "status",
    "license_category",
    "min_epss",
    "reachable",
    "sla",
    "assignee",
    "sort",
    "order",
  ]);
  const limit = intParam(query, "limit", 50, { min: 1, max: 500 });
  const offset = intParam(query, "offset", 0, { min: 0 });
  const search = query.get("search");
  if (search !== undefined && search.length > 255)
    throw new Unsupported("search");
  const minEpssRaw = query.get("min_epss");
  const minEpss = minEpssRaw === undefined ? undefined : Number(minEpssRaw);
  if (minEpss !== undefined && !(minEpss >= 0 && minEpss <= 1)) {
    throw new Unsupported("min_epss");
  }
  const reachable = enumParam(query, "reachable", ["true", "false", "unknown"]);
  const sla = enumParam(query, "sla", ["overdue", "imminent", "ok"]);
  const assignee = enumParam(query, "assignee", [
    "me",
    "unassigned",
    "inactive",
  ]);
  const sort = enumParam(query, "sort", SORTS) ?? "severity";
  const order = enumParam(query, "order", ["asc", "desc"]) ?? "desc";

  const empty = {
    items: [],
    total: 0,
    limit,
    offset,
    severity_distribution: {},
  };
  const all = (full.items as Row[]) ?? [];
  // No succeeded scan: the server returns before reading any filter.
  if (all.length === 0) return empty;
  const severity = cleaned(query, "severity", SEVERITIES);
  if (severity?.length === 0) return empty;
  const status = cleaned(query, "status", STATUSES);
  if (status?.length === 0) return empty;
  const license = cleaned(query, "license_category", LICENSE_CATEGORIES);
  if (license?.length === 0) return empty;

  let rows = all;
  if (search) {
    const term = search.trim();
    rows = rows.filter(
      (r) =>
        ilikeContains(r.cve_id, term) ||
        ilikeContains(r.summary, term) ||
        ilikeContains(r.affected_component_name, term),
    );
  }
  if (severity)
    rows = rows.filter((r) => severity.includes(String(r.severity)));
  if (status) rows = rows.filter((r) => status.includes(String(r.status)));
  if (license) {
    rows = rows.filter((r) =>
      license.includes(String(r.component_license_category)),
    );
  }
  if (minEpss !== undefined) {
    rows = rows.filter(
      (r) => typeof r.epss_score === "number" && r.epss_score >= minEpss,
    );
  }
  if (reachable === "true") rows = rows.filter((r) => r.reachable === true);
  if (reachable === "false") rows = rows.filter((r) => r.reachable === false);
  if (reachable === "unknown") rows = rows.filter((r) => r.reachable == null);
  if (assignee === "me") {
    if (ctx.userId === null)
      throw new Unsupported("assignee=me without a user");
    rows = rows.filter((r) => r.assignee_user_id === ctx.userId);
  }
  if (assignee === "unassigned")
    rows = rows.filter((r) => r.assignee_user_id == null);
  if (assignee === "inactive")
    rows = rows.filter((r) => r.assignee_is_active === false);
  if (sla) rows = rows.filter((r) => r.sla_status === sla);

  const sorted = sortRows(rows, [
    ...sortKeys(sort, order === "desc"),
    { value: (r) => r.cve_id, compare: byText },
    { value: (r) => r.id, compare: byText },
  ]);
  return {
    items: sorted.slice(offset, offset + limit),
    total: sorted.length,
    limit,
    offset,
    // Over the whole snapshot, whatever the filters (the service's own note).
    severity_distribution: full.severity_distribution,
  };
}

export const projectVulnerabilities: ListHandler = {
  name: "project-vulnerabilities",
  answer,
};
