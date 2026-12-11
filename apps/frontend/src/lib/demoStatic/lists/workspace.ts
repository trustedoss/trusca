// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The workspace lists: projects (project_service.list_projects_for_actor),
 * scans (scan_service.list_scans_for_actor), component approvals
 * (component_approval_service.list_approvals) and notifications
 * (notification_service). Each has one fixed order, newest first with the id
 * as the tie-breaker, and pages with `page` and a size parameter.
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
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function newestFirst(rows: Row[], time: string): Row[] {
  return sortRows(rows, [
    { value: (r) => r[time], compare: byInstant, desc: true },
    { value: (r) => r.id, compare: byText, desc: true },
  ]);
}

function pageOf(rows: Row[], page: number, size: number): Row[] {
  const start = (page - 1) * size;
  return rows.slice(start, start + size);
}

function uuidParam(query: Query, key: string): string | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (!UUID.test(raw)) throw new Unsupported(key);
  return raw.toLowerCase();
}

function projects(full: Row, query: Query): Row {
  onlyParams(query, [
    "team_id",
    "include_archived",
    "q",
    "business_unit",
    "distribution_model",
    "page",
    "size",
  ]);
  const page = intParam(query, "page", 1, { min: 1, max: PAGE_MAX });
  const size = intParam(query, "size", 20, { min: 1, max: 100 });
  const teamId = uuidParam(query, "team_id");
  const includeArchived = boolParam(query, "include_archived") ?? false;
  const q = query.get("q");
  if (q !== undefined && q.length > 255) throw new Unsupported("q");
  const unit = query.get("business_unit");
  if (unit !== undefined && unit.length > 120)
    throw new Unsupported("business_unit");
  const model = query.get("distribution_model");
  if (model !== undefined && model.length > 32)
    throw new Unsupported("distribution_model");

  let rows = (full.items as Row[]) ?? [];
  if (teamId !== undefined) {
    rows = rows.filter((r) => r.team_id === teamId);
    // A group the caller cannot read is a 403 on the server; one with no
    // projects is an empty page. The full list cannot tell them apart.
    if (rows.length === 0) throw new Unsupported("team_id with no projects");
  }
  if (!includeArchived) rows = rows.filter((r) => r.archived_at == null);
  if (unit?.trim()) rows = rows.filter((r) => r.business_unit === unit.trim());
  if (model?.trim()) {
    const value = model.trim();
    rows = rows.filter((r) =>
      value === "unset"
        ? r.distribution_model == null
        : r.distribution_model === value,
    );
  }
  const term = q?.trim();
  if (term) {
    // `git_url` is matched as stored and shown with any credentials masked;
    // the two agree for every address without credentials in it.
    rows = rows.filter(
      (r) =>
        ilikeContains(r.name, term) ||
        ilikeContains(r.slug, term) ||
        ilikeContains(r.git_url, term),
    );
  }
  const sorted = newestFirst(rows, "updated_at");
  return {
    items: pageOf(sorted, page, size),
    total: sorted.length,
    page,
    size,
  };
}

function scans(full: Row, query: Query): Row {
  onlyParams(query, ["status", "page", "size"]);
  const page = intParam(query, "page", 1, { min: 1, max: PAGE_MAX });
  const size = intParam(query, "size", 20, { min: 1, max: 100 });
  const status = enumParam(query, "status", [
    "queued",
    "running",
    "succeeded",
    "failed",
    "cancelled",
  ]);
  let rows = (full.items as Row[]) ?? [];
  if (status) rows = rows.filter((r) => r.status === status);
  const sorted = newestFirst(rows, "created_at");
  return {
    items: pageOf(sorted, page, size),
    total: sorted.length,
    page,
    size,
  };
}

const APPROVAL_STATUS =
  /^(pending|under_review|approved|rejected)(,(pending|under_review|approved|rejected))*$/;
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

/** A `from_dt`/`to_dt` bound; a bare date is midnight, read as UTC by the server. */
function dateBound(query: Query, key: string): number | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (DATE_ONLY.test(raw)) return instant(`${raw}T00:00:00Z`) ?? undefined;
  const value = /(Z|[+-]\d{2}:?\d{2})$/.test(raw) ? instant(raw) : null;
  if (value === null) throw new Unsupported(key);
  return value;
}

function approvals(full: Row, query: Query): Row {
  onlyParams(query, [
    "status",
    "team_id",
    "project_id",
    "requested_by_user_id",
    "from_dt",
    "to_dt",
    "page",
    "page_size",
  ]);
  const page = intParam(query, "page", 1, { min: 1, max: PAGE_MAX });
  const pageSize = intParam(query, "page_size", 50, { min: 1, max: 200 });
  const rawStatus = query.get("status");
  if (rawStatus !== undefined && !APPROVAL_STATUS.test(rawStatus))
    throw new Unsupported("status");
  const statuses = rawStatus?.split(",");
  const teamId = uuidParam(query, "team_id");
  const projectId = uuidParam(query, "project_id");
  const requester = uuidParam(query, "requested_by_user_id");
  const from = dateBound(query, "from_dt");
  const to = dateBound(query, "to_dt");
  let rows = (full.items as Row[]) ?? [];
  if (teamId) rows = rows.filter((r) => r.team_id === teamId);
  if (projectId) rows = rows.filter((r) => r.project_id === projectId);
  if (statuses) rows = rows.filter((r) => statuses.includes(String(r.status)));
  if (requester)
    rows = rows.filter((r) => r.requested_by_user_id === requester);
  if (from !== undefined)
    rows = rows.filter((r) => (instant(r.requested_at) ?? 0) >= from);
  if (to !== undefined)
    rows = rows.filter((r) => (instant(r.requested_at) ?? 0) <= to);
  const sorted = newestFirst(rows, "requested_at");
  return {
    items: pageOf(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

function notifications(full: Row, query: Query): Row {
  onlyParams(query, ["unread_only", "page", "page_size"]);
  const page = intParam(query, "page", 1, { min: 1, max: PAGE_MAX });
  const pageSize = intParam(query, "page_size", 20, { min: 1, max: 200 });
  const unreadOnly = boolParam(query, "unread_only") ?? false;
  const all = (full.items as Row[]) ?? [];
  const rows = unreadOnly ? all.filter((r) => r.read_at == null) : all;
  const sorted = newestFirst(rows, "created_at");
  return {
    items: pageOf(sorted, page, pageSize),
    total: sorted.length,
    // The caller's unread notifications, whatever this page shows.
    unread_count: all.filter((r) => r.read_at == null).length,
    page,
    page_size: pageSize,
  };
}

export const projectList: ListHandler = {
  name: "projects",
  answer: (f, q) => projects(f, q),
};
export const scanList: ListHandler = {
  name: "scans",
  answer: (f, q) => scans(f, q),
};
export const approvalList: ListHandler = {
  name: "approvals",
  answer: (f, q) => approvals(f, q),
};
export const notificationList: ListHandler = {
  name: "notifications",
  answer: (f, q) => notifications(f, q),
};
