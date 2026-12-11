// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The administration lists: users (admin_user_service), groups
 * (admin_team_service), audit log (admin_audit_service) and scans
 * (admin_scan_service). Each pages with `page`/`page_size` and orders by a
 * time column descending, then the id descending.
 */
import {
  Unsupported,
  boolParam,
  byInstant,
  byText,
  enumParam,
  ilikeContains,
  instant,
  intParam,
  onlyParams,
  sortRows,
  type Query,
  type Row,
} from "@/lib/demoStatic/lists/core";
import type { ListHandler } from "@/lib/demoStatic/lists/types";

const PAGE_MAX = 1_000_000;

function paging(query: Query, size = 50): { page: number; pageSize: number } {
  return {
    page: intParam(query, "page", 1, { min: 1, max: PAGE_MAX }),
    pageSize: intParam(query, "page_size", size, { min: 1, max: 200 }),
  };
}

function newestFirst(rows: Row[], time: (r: Row) => unknown): Row[] {
  return sortRows(rows, [
    { value: time, compare: byInstant, desc: true },
    { value: (r) => r.id, compare: byText, desc: true },
  ]);
}

function slice(rows: Row[], page: number, pageSize: number): Row[] {
  const start = (page - 1) * pageSize;
  return rows.slice(start, start + pageSize);
}

function searchTerm(query: Query, key: string): string | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (raw.length > 255) throw new Unsupported(key);
  const term = raw.trim();
  return term.length > 0 ? term : undefined;
}

function users(full: Row, query: Query): Row {
  onlyParams(query, ["page", "page_size", "role", "active", "search"]);
  const { page, pageSize } = paging(query);
  const role = enumParam(query, "role", [
    "super_admin",
    "group_admin",
    "developer",
    "viewer",
  ]);
  // The other roles filter on membership rows the list does not carry
  // (a developer membership somewhere, whatever the row's own role says).
  if (role !== undefined && role !== "super_admin")
    throw new Unsupported(`role=${role}`);
  const active = boolParam(query, "active");
  const term = searchTerm(query, "search");
  let rows = (full.items as Row[]) ?? [];
  if (active !== undefined) rows = rows.filter((r) => r.is_active === active);
  if (role === "super_admin")
    rows = rows.filter((r) => r.is_superuser === true);
  if (term)
    rows = rows.filter(
      (r) => ilikeContains(r.email, term) || ilikeContains(r.full_name, term),
    );
  const sorted = newestFirst(rows, (r) => r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

function teams(full: Row, query: Query): Row {
  onlyParams(query, ["page", "page_size", "search"]);
  const { page, pageSize } = paging(query);
  const term = searchTerm(query, "search");
  let rows = (full.items as Row[]) ?? [];
  if (term) rows = rows.filter((r) => ilikeContains(r.name, term));
  const sorted = newestFirst(rows, (r) => r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

const TARGET_TABLES_PATTERN = /^[a-z_]+$/;
const NAIVE_LOCAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?$/;

/**
 * A `from`/`to` bound. The screen sends the `datetime-local` value with no
 * zone, and the server reads such a value as UTC (its process zone).
 */
function bound(query: Query, key: string): number | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (!NAIVE_LOCAL.test(raw) && instant(raw) === null)
    throw new Unsupported(key);
  const value = instant(NAIVE_LOCAL.test(raw) ? `${raw}Z` : raw);
  if (value === null) throw new Unsupported(key);
  return value;
}

function audit(full: Row, query: Query): Row {
  onlyParams(query, [
    "page",
    "page_size",
    "actor_user_id",
    "target_table",
    "action",
    "action_match",
    "from",
    "to",
  ]);
  const { page, pageSize } = paging(query);
  const actor = query.get("actor_user_id");
  const table = query.get("target_table");
  if (table !== undefined && !TARGET_TABLES_PATTERN.test(table))
    throw new Unsupported("target_table");
  const rawAction = query.get("action");
  if (rawAction !== undefined && rawAction.length > 64)
    throw new Unsupported("action");
  const action = rawAction?.trim() || undefined;
  const match =
    enumParam(query, "action_match", ["contains", "exact"]) ?? "contains";
  // `contains` is an unescaped ILIKE, where `%` and `_` are wildcards.
  if (action && match === "contains" && /[%_\\]/.test(action))
    throw new Unsupported("action");
  const from = bound(query, "from");
  const to = bound(query, "to");
  let rows = (full.items as Row[]) ?? [];
  if (actor !== undefined)
    rows = rows.filter((r) => r.actor_user_id === actor.toLowerCase());
  if (table !== undefined) rows = rows.filter((r) => r.target_table === table);
  if (action && match === "exact") {
    rows = rows.filter(
      (r) => String(r.action).toLowerCase() === action.toLowerCase(),
    );
  }
  if (action && match === "contains")
    rows = rows.filter((r) => ilikeContains(r.action, action));
  if (from !== undefined)
    rows = rows.filter((r) => (instant(r.created_at) ?? 0) >= from);
  if (to !== undefined)
    rows = rows.filter((r) => (instant(r.created_at) ?? 0) <= to);
  const sorted = newestFirst(rows, (r) => r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
    has_more: page * pageSize < sorted.length,
  };
}

function scans(full: Row, query: Query): Row {
  onlyParams(query, ["page", "page_size", "status", "kind", "project"]);
  const { page, pageSize } = paging(query);
  const status = enumParam(query, "status", [
    "queued",
    "running",
    "succeeded",
    "failed",
    "cancelled",
  ]);
  const kind = enumParam(query, "kind", ["source", "container", "sbom"]);
  const term = searchTerm(query, "project");
  let rows = (full.items as Row[]) ?? [];
  if (status) rows = rows.filter((r) => r.status === status);
  if (kind) rows = rows.filter((r) => r.kind === kind);
  if (term) rows = rows.filter((r) => ilikeContains(r.project_name, term));
  const sorted = newestFirst(rows, (r) => r.started_at ?? r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

export const adminUsers: ListHandler = {
  name: "admin-users",
  answer: (f, q) => users(f, q),
};
export const adminTeams: ListHandler = {
  name: "admin-teams",
  answer: (f, q) => teams(f, q),
};
export const adminAudit: ListHandler = {
  name: "admin-audit",
  answer: (f, q) => audit(f, q),
};
export const adminScans: ListHandler = {
  name: "admin-scans",
  answer: (f, q) => scans(f, q),
};
