// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * List requests answered in the browser.
 *
 * A list screen sends filters, a sort and a page the capture never asked the
 * server for, and the combinations are far too many to store. For each list
 * in `lists.json` the capture stores one full list instead (every row, under
 * the request key with `static_demo_list=full`), and the handler here filters,
 * sorts and pages it the way the server's query does.
 *
 * `lists.json` is shared with the capture (apps/backend/scripts/demo_capture),
 * which reads the paging rules from it to fetch each full list and compares
 * this code's answers with the server's for sample queries before a bundle
 * is accepted (`verify.ts`).
 */
import registry from "@/lib/demoStatic/lists.json";
import { Query, Unsupported, type Row } from "@/lib/demoStatic/lists/core";
import type { ListContext, ListHandler } from "@/lib/demoStatic/lists/types";
import {
  adminAudit,
  adminScans,
  adminTeams,
  adminUsers,
} from "@/lib/demoStatic/lists/admin";
import { projectCompliance } from "@/lib/demoStatic/lists/compliance";
import {
  inventoryComponentsList,
  projectComponentsList,
} from "@/lib/demoStatic/lists/components";
import { projectVulnerabilities } from "@/lib/demoStatic/lists/vulnerabilities";
import {
  approvalList,
  notificationList,
  projectList,
  scanList,
} from "@/lib/demoStatic/lists/workspace";

export { Unsupported } from "@/lib/demoStatic/lists/core";
export type { ListContext, ListHandler } from "@/lib/demoStatic/lists/types";

export interface ListEntry {
  name: string;
  path: string;
  source: string | null;
  paging: Record<string, unknown>;
  fixed: string;
}

export const LIST_ENTRIES: readonly ListEntry[] = registry.lists as ListEntry[];
export const FULL_LIST_PARAMETER: string = registry.full_list_parameter;

export const LIST_HANDLERS: readonly ListHandler[] = [
  projectVulnerabilities,
  projectComponentsList,
  projectCompliance,
  inventoryComponentsList,
  projectList,
  scanList,
  approvalList,
  notificationList,
  adminUsers,
  adminTeams,
  adminAudit,
  adminScans,
];

const HANDLERS = new Map(LIST_HANDLERS.map((h) => [h.name, h]));

function templatePattern(template: string): RegExp {
  const body = template
    .split("/")
    .map((segment) =>
      /^\{[a-z_]+\}$/.test(segment)
        ? "[^/]+"
        : segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
    )
    .join("/");
  return new RegExp(`^${body}$`);
}

const MATCHERS = LIST_ENTRIES.map((entry) => ({
  entry,
  pattern: templatePattern(entry.path),
}));

/** The list entry whose path template matches `path`, if any. */
export function listFor(path: string): ListEntry | null {
  return MATCHERS.find((m) => m.pattern.test(path))?.entry ?? null;
}

/** The request path and query under which the capture stores `path`'s full list. */
export function fullListRequest(path: string): string {
  return `${path}?${FULL_LIST_PARAMETER}=full`;
}

/**
 * The body the server would send for `path` with `search` (the query string),
 * computed from the full list's body. Throws `Unsupported` when the handler
 * cannot answer that query.
 */
export function answerList(
  entry: ListEntry,
  full: Row,
  search: string,
  ctx: ListContext,
): unknown {
  const handler = HANDLERS.get(entry.name);
  if (!handler) throw new Unsupported(`no handler for ${entry.name}`);
  return handler.answer(full, new Query(search), ctx);
}
