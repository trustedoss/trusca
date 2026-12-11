// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * AdminAuditPage — Phase 4 PR #14 §4.7.
 *
 * Inline filter toolbar (no modal) over a compact 40px-row table. Filters:
 *   - actor_user_id     - user picker by name or email (AuditActorCombobox).
 *   - target_table      - closed-enum select (matches AuditTargetTable).
 *   - action            - select over AUDIT_ACTIONS (pinned to the backend by
 *                         tests/unit/contracts/auditActions.test.ts).
 *   - from / to         — datetime-local inputs.
 *   - q                 — diff substring search (300ms debounce).
 *
 * L-14: filter state lives in the URL (`useSearchParams`, ApprovalsPage
 * pattern) so a filtered view survives reload and can be shared. Params:
 * actor / target_table / action / from / to / q / page / page_size.
 * Defaults DELETE the param so the URL stays clean; unknown or invalid
 * values fall back to the default. The diff search keeps a local mirror and
 * commits to the URL after a 300ms debounce so typing doesn't spam history.
 *
 * L-15: the list auto-refreshes every 2.5s (see useAdminAudit) so writes
 * show up without pressing Refresh.
 *
 * Export CSV sits in the page header as a secondary button: this page is
 * read-only, so nothing on it is a primary action. It runs an authenticated fetch + blob download so
 * the bearer token stays in the Authorization header (out of URL / history).
 *
 * PII columns (email / full_name) are sha256-fingerprinted at write time
 * (chore PR #8 F4) — the toolbar surfaces a hint that plain-text search
 * will not match those columns.
 */
import {
  DownloadIcon,
  HistoryIcon,
  SyncIcon,
} from "@primer/octicons-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { MoreFiltersMenu } from "@/components/filters/MoreFiltersMenu";
import { PageHeader } from "@/components/PageHeader";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Skeleton } from "@/components/primer/Skeleton";
import RelativeTime from "@/components/RelativeTime";
import { AdminAuditDrawer } from "@/features/admin/audit/AdminAuditDrawer";
import { AuditActorCombobox } from "@/features/admin/audit/AuditActorCombobox";
import {
  AUDIT_ACTIONS,
  AUDIT_TARGET_TABLES,
  downloadAdminAuditCsv,
  type AuditLogItem,
  type AuditTargetTable,
} from "@/features/admin/audit/api/adminAuditApi";
import { useAdminAudit } from "@/features/admin/audit/api/useAdminAudit";
import { useToast } from "@/components/primer/toast";
import {
  adminErrorExtension,
  adminErrorMessageKey,
} from "@/features/admin/lib/adminErrorMessage";
import { cn } from "@/lib/utils";

const EXTRA_FILTER_IDS = ["target_table", "action", "from", "to"] as const;
type ExtraFilterId = (typeof EXTRA_FILTER_IDS)[number];
const EXTRA_PARAM: Record<ExtraFilterId, string> = {
  target_table: "target_table",
  action: "action",
  from: "from",
  to: "to",
};

const PAGE_SIZE_OPTIONS = [25, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 50;

// L-14 — URL filter parsers (ApprovalsPage pattern). Reject any value
// outside the allowed shape so a stale or hand-edited URL doesn't poison
// the typed state — invalid values fall back to the default.
function parseTargetTableParam(v: string | null): AuditTargetTable | "all" {
  return v && (AUDIT_TARGET_TABLES as readonly string[]).includes(v)
    ? (v as AuditTargetTable)
    : "all";
}
// datetime-local values — YYYY-MM-DDTHH:mm with optional :ss.
const DATETIME_LOCAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/;
function parseDateTimeParam(v: string | null): string {
  return v && DATETIME_LOCAL_RE.test(v) ? v : "";
}
function parseTextParam(v: string | null, maxLength: number): string {
  return v ? v.slice(0, maxLength) : "";
}
function parsePageParam(v: string | null): number {
  if (!v) return 1;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) && n >= 1 ? n : 1;
}
function parsePageSizeParam(
  v: string | null,
): (typeof PAGE_SIZE_OPTIONS)[number] {
  const n = v ? Number.parseInt(v, 10) : Number.NaN;
  return (PAGE_SIZE_OPTIONS as readonly number[]).includes(n)
    ? (n as (typeof PAGE_SIZE_OPTIONS)[number])
    : DEFAULT_PAGE_SIZE;
}

/**
 * Local mirror for a URL-backed text filter. The input updates on every
 * keystroke; the URL param updates after 300ms of quiet so typing doesn't
 * create a history entry (and a server query) per character. A param
 * change from outside (back/forward, hand-edited URL) flows back into the
 * input. Committing the raw value keeps `paramValue === input` after the
 * round-trip so the debounce effect settles.
 */
function useDebouncedFilterInput(
  paramValue: string,
  commit: (next: string | null) => void,
): [string, (next: string) => void] {
  const [input, setInput] = useState(paramValue);
  useEffect(() => {
    setInput(paramValue);
  }, [paramValue]);
  useEffect(() => {
    if (input === paramValue) return undefined;
    const id = setTimeout(() => commit(input === "" ? null : input), 300);
    return () => clearTimeout(id);
  }, [input, paramValue, commit]);
  return [input, setInput];
}

export function AdminAuditPage() {
  const { t } = useTranslation("admin");

  // --- filter state — URL-derived (L-14). searchParams is the single
  //     source; the three text inputs keep a debounced local mirror. ---
  const [searchParams, setSearchParams] = useSearchParams();
  const actorParam = parseTextParam(searchParams.get("actor"), 255);
  const targetTable = parseTargetTableParam(searchParams.get("target_table"));
  const actionParam = parseTextParam(searchParams.get("action"), 64);
  const fromParam = parseDateTimeParam(searchParams.get("from"));
  const toParam = parseDateTimeParam(searchParams.get("to"));
  const qParam = parseTextParam(searchParams.get("q"), 255);
  const page = parsePageParam(searchParams.get("page"));
  const pageSize = parsePageSizeParam(searchParams.get("page_size"));

  const updateFilterParam = useCallback(
    (key: string, next: string | null) => {
      setSearchParams(
        (prev) => {
          const out = new URLSearchParams(prev);
          if (next == null || next === "") out.delete(key);
          else out.set(key, next);
          // Any filter change rewinds to page 1 so the user doesn't land
          // on a now-empty page after narrowing the result set.
          out.delete("page");
          return out;
        },
        { replace: false },
      );
    },
    [setSearchParams],
  );
  const setPage = useCallback(
    (next: number) => {
      setSearchParams(
        (prev) => {
          const out = new URLSearchParams(prev);
          if (next <= 1) out.delete("page");
          else out.set("page", String(next));
          return out;
        },
        { replace: false },
      );
    },
    [setSearchParams],
  );
  const setPageSize = useCallback(
    (next: number) =>
      updateFilterParam(
        "page_size",
        next === DEFAULT_PAGE_SIZE ? null : String(next),
      ),
    [updateFilterParam],
  );

  // A hand-edited or older link can name an action this build does not
  // list. Keep it selectable rather than silently showing "All actions"
  // over a filtered table.
  const actionOptions = useMemo<readonly string[]>(
    () =>
      actionParam && !(AUDIT_ACTIONS as readonly string[]).includes(actionParam)
        ? [...AUDIT_ACTIONS, actionParam]
        : AUDIT_ACTIONS,
    [actionParam],
  );
  const commitQ = useCallback(
    (next: string | null) => updateFilterParam("q", next),
    [updateFilterParam],
  );
  const [qInput, setQInput] = useDebouncedFilterInput(qParam, commitQ);

  // Secondary filters (table, action, from, to) sit behind "Add filter" so the
  // toolbar fits one row at 1024 px. A filter that holds a value in the URL is
  // always shown, so a shared link never hides an active constraint.
  const [shownExtras, setShownExtras] = useState<ReadonlySet<ExtraFilterId>>(
    () => new Set(),
  );
  const activeExtras = useMemo(() => {
    const out = new Set<ExtraFilterId>(shownExtras);
    if (targetTable !== "all") out.add("target_table");
    if (actionParam) out.add("action");
    if (fromParam) out.add("from");
    if (toParam) out.add("to");
    return out;
  }, [shownExtras, targetTable, actionParam, fromParam, toParam]);
  const toggleExtra = useCallback(
    (id: string) => {
      const key = id as ExtraFilterId;
      if (activeExtras.has(key)) {
        // Selecting a shown filter removes it and clears its value.
        updateFilterParam(EXTRA_PARAM[key], null);
        setShownExtras((prev) => {
          const next = new Set(prev);
          next.delete(key);
          return next;
        });
      } else {
        setShownExtras((prev) => new Set(prev).add(key));
      }
    },
    [activeExtras, updateFilterParam],
  );
  const extraOptions = useMemo(
    () =>
      EXTRA_FILTER_IDS.map((id) => ({
        id,
        label: t(`admin.audit.filter.${id}_label`),
      })),
    [t],
  );

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [moreRight, setMoreRight] = useState(false);
  const updateScrollCue = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    setMoreRight(el.scrollWidth - el.scrollLeft - el.clientWidth > 1);
  }, []);
  useEffect(() => {
    updateScrollCue();
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === "undefined") return undefined;
    const ro = new ResizeObserver(updateScrollCue);
    ro.observe(el);
    return () => ro.disconnect();
  }, [updateScrollCue]);

  const [openEntry, setOpenEntry] = useState<AuditLogItem | null>(null);
  const { toast } = useToast();
  const [exporting, setExporting] = useState(false);

  const queryParams = useMemo(
    () => ({
      actor_user_id: actorParam.trim() || null,
      target_table: targetTable === "all" ? null : targetTable,
      action: actionParam.trim() || null,
      from: fromParam || null,
      to: toParam || null,
      q: qParam.trim() || null,
      page,
      page_size: pageSize,
    }),
    [
      actorParam,
      targetTable,
      actionParam,
      fromParam,
      toParam,
      qParam,
      page,
      pageSize,
    ],
  );

  // L-15 — the 2.5s polling stays active while the drawer is open: the
  // drawer renders from the `openEntry` snapshot captured at click time
  // (it never re-derives from the refetched list), so replacing the row
  // objects underneath cannot shake its content.
  const auditQuery = useAdminAudit(queryParams);
  const items = auditQuery.data?.items ?? [];
  // The observer watches the scroll region, whose box does not change when the
  // table replaces (or is replaced by) the empty state, so re-measure then.
  const hasRows = items.length > 0;
  useEffect(() => {
    updateScrollCue();
  }, [updateScrollCue, hasRows, auditQuery.isLoading, auditQuery.isError]);
  const total = auditQuery.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  function notify(text: string, tone: "success" | "error", key?: string) {
    toast(text, { tone, key });
  }

  async function handleExport() {
    setExporting(true);
    try {
      const { blobUrl, filename } = await downloadAdminAuditCsv({
        actor_user_id: queryParams.actor_user_id,
        target_table: queryParams.target_table,
        action: queryParams.action,
        from: queryParams.from,
        to: queryParams.to,
        q: queryParams.q,
      });
      // Programmatic anchor click — keeps the bearer header path; the
      // browser drives the download dialog from the blob.
      const anchor = document.createElement("a");
      anchor.href = blobUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      // Free the blob URL after the navigation has been queued. setTimeout
      // gives the browser a tick to start the download before we revoke.
      setTimeout(() => URL.revokeObjectURL(blobUrl), 4000);
      notify(t("admin.audit.toast.csv_started"), "success", "csv_started");
    } catch (err) {
      notify(t(adminErrorMessageKey(err)), "error", adminErrorExtension(err));
    } finally {
      setExporting(false);
    }
  }

  const isEmpty = !auditQuery.isLoading && !auditQuery.isError && items.length === 0;

  return (
    <div className="flex h-full flex-col" data-testid="admin-audit-page">
      <PageHeader
        title={t("admin.audit.title")}
        description={t("admin.audit.subtitle")}
        actions={
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => auditQuery.refetch()}
              disabled={auditQuery.isFetching}
              data-testid="admin-audit-refresh"
            >
              <SyncIcon
                size={16}
                className={cn(auditQuery.isFetching && "animate-spin")}
              />
              {t("admin.audit.actions.refresh")}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={handleExport}
              disabled={exporting}
              data-testid="admin-audit-export-csv"
            >
              <DownloadIcon size={16} />
              {t("admin.audit.actions.export_csv")}
            </Button>
          </>
        }
      />

      <div
        // One row at 1024 px: actor + diff search inline, the rest behind
        // "Add filter" (the pane is 720 px wide after the sidebar and padding).
        className="flex flex-wrap items-end gap-3 border-b bg-card px-6 py-3"
        data-testid="admin-audit-toolbar"
      >
        <div className="w-48">
          <Label
            htmlFor="admin-audit-actor"
            className="text-xs text-muted-foreground"
          >
            {t("admin.audit.filter.actor_label")}
          </Label>
          <AuditActorCombobox
            triggerId="admin-audit-actor"
            selectedId={actorParam}
            onSelect={(id) => updateFilterParam("actor", id)}
          />
        </div>
        <div className="min-w-40 flex-1">
          <Label
            htmlFor="admin-audit-q"
            className="text-xs text-muted-foreground"
          >
            {t("admin.audit.filter.q_label")}
          </Label>
          <Input
            id="admin-audit-q"
            data-testid="admin-audit-q"
            value={qInput}
            placeholder={t("admin.audit.filter.q_placeholder")}
            onChange={(e) => setQInput(e.target.value)}
            className="h-8"
            maxLength={255}
          />
        </div>
        {activeExtras.has("target_table") ? (
        <div className="w-36">
          <Label
            htmlFor="admin-audit-target-table"
            className="text-xs text-muted-foreground"
          >
            {t("admin.audit.filter.target_table_label")}
          </Label>
          <Select block
            id="admin-audit-target-table"
            data-testid="admin-audit-target-table"
            value={targetTable}
            onChange={(e) =>
              updateFilterParam(
                "target_table",
                e.target.value === "all" ? null : e.target.value,
              )
            }
          >
            <option value="all">
              {t("admin.audit.filter.target_table_all")}
            </option>
            {AUDIT_TARGET_TABLES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
        </div>
        ) : null}
        {activeExtras.has("action") ? (
        <div className="w-40">
          <Label
            htmlFor="admin-audit-action"
            className="text-xs text-muted-foreground"
          >
            {t("admin.audit.filter.action_label")}
          </Label>
          <Select block
            id="admin-audit-action"
            data-testid="admin-audit-action"
            value={actionParam || "all"}
            onChange={(e) =>
              updateFilterParam(
                "action",
                e.target.value === "all" ? null : e.target.value,
              )
            }
          >
            <option value="all">{t("admin.audit.filter.action_all")}</option>
            {actionOptions.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
        </div>
        ) : null}
        {activeExtras.has("from") ? (
        <div className="w-48 shrink-0">
          <Label
            htmlFor="admin-audit-from"
            className="text-xs text-muted-foreground"
          >
            {t("admin.audit.filter.from_label")}
          </Label>
          <Input
            id="admin-audit-from"
            data-testid="admin-audit-from"
            type="datetime-local"
            value={fromParam}
            onChange={(e) => updateFilterParam("from", e.target.value || null)}
            className="h-8 font-mono text-xs"
          />
        </div>
        ) : null}
        {activeExtras.has("to") ? (
        <div className="w-48 shrink-0">
          <Label
            htmlFor="admin-audit-to"
            className="text-xs text-muted-foreground"
          >
            {t("admin.audit.filter.to_label")}
          </Label>
          <Input
            id="admin-audit-to"
            data-testid="admin-audit-to"
            type="datetime-local"
            value={toParam}
            onChange={(e) => updateFilterParam("to", e.target.value || null)}
            className="h-8 font-mono text-xs"
          />
        </div>
        ) : null}
        <MoreFiltersMenu
          availableFilters={extraOptions}
          activeFilterIds={activeExtras}
          onSelect={toggleExtra}
          testId="admin-audit-more-filters"
        />
      </div>

      <div className="border-b bg-card px-6 py-2 text-xs text-muted-foreground">
        <span data-testid="admin-audit-pii-hint">
          {t("admin.audit.filter.q_pii_hint")}
        </span>
      </div>

      {/*
        The test id and aria-busy sit on the scroll region rather than the
        <table>: an empty result replaces the table with an empty state, and
        harnesses wait on this attribute either way.
      */}
      <div className="relative flex min-h-0 flex-1 flex-col">
      <div
        ref={scrollRef}
        onScroll={updateScrollCue}
        className="flex-1 overflow-x-auto overflow-y-auto"
        data-testid="admin-audit-table"
        aria-busy={auditQuery.isLoading}
      >
        {auditQuery.isError ? (
          <div className="px-6 py-4">
            <Alert variant="destructive" data-testid="admin-audit-error">
              <AlertDescription>{t("admin.errors.unknown")}</AlertDescription>
            </Alert>
          </div>
        ) : null}

        {isEmpty ? (
          <EmptyState
            icon={<HistoryIcon size={24} />}
            title={t("admin.audit.empty_title")}
            description={t("admin.audit.empty")}
            data-testid="admin-audit-empty"
          />
        ) : (
        <table className="w-full min-w-[56rem] text-sm">
          <thead className="sticky top-0 bg-card">
            <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
              <th className="px-6 py-2">{t("admin.audit.column.created_at")}</th>
              <th className="px-3 py-2">{t("admin.audit.column.actor")}</th>
              <th className="px-3 py-2">{t("admin.audit.column.target_table")}</th>
              <th className="px-3 py-2">{t("admin.audit.column.action")}</th>
              <th className="px-3 py-2">{t("admin.audit.column.target_id")}</th>
              <th className="py-2 pl-3 pr-6">{t("admin.audit.column.request_id")}</th>
            </tr>
          </thead>
          <tbody data-testid="admin-audit-tbody">
            {auditQuery.isLoading
              ? Array.from({ length: 6 }).map((_, i) => (
                  <tr key={`skeleton-${i}`} className="border-b">
                    <td className="px-6 py-2" colSpan={6}>
                      <Skeleton className="h-5 w-full" />
                    </td>
                  </tr>
                ))
              : items.map((entry) => (
                  <tr
                    key={entry.id}
                    data-testid="admin-audit-row"
                    data-row-id={entry.id}
                    data-target-table={entry.target_table}
                    data-action={entry.action}
                    className="cursor-pointer border-b transition-colors duration-fast ease-out-soft hover:bg-accent/40 focus-within:bg-accent/40"
                    style={{ height: "var(--table-row)" }}
                    tabIndex={0}
                    onClick={() => setOpenEntry(entry)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setOpenEntry(entry);
                      }
                    }}
                  >
                    {/*
                      `whitespace-nowrap` because the row is a fixed 40px and
                      the formatted instant is longer than the ISO it
                      replaced. Folding to a second line would break the row
                      height, and no visual gate walks this screen.
                    */}
                    <td className="whitespace-nowrap px-6 font-mono text-xs text-muted-foreground">
                      {/*
                        B3: was the raw ISO instant, in UTC, beside relative
                        times elsewhere in the product that render in the
                        reader's own zone. Absolute rather than relative
                        because this is the one table where the instant is
                        the content: a column of "3 hours ago" cannot be read
                        against an incident timeline.
                      */}
                      <RelativeTime
                        value={entry.created_at}
                        display="absolute"
                        data-testid="admin-audit-created-at"
                      />
                    </td>
                    <td
                      className="truncate px-3 font-mono text-xs"
                      title={entry.actor_email ?? entry.actor_user_id ?? undefined}
                    >
                      {entry.actor_email ?? entry.actor_user_id ?? "—"}
                    </td>
                    <td className="px-3 font-mono text-xs">
                      {entry.target_table}
                    </td>
                    <td className="px-3 font-mono text-xs">{entry.action}</td>
                    <td
                      className="truncate px-3 font-mono text-xs text-muted-foreground"
                      title={entry.target_id ?? undefined}
                    >
                      {entry.target_id ?? "—"}
                    </td>
                    <td
                      className="max-w-[14rem] truncate pl-3 pr-6 font-mono text-xs text-muted-foreground"
                      title={entry.request_id ?? undefined}
                    >
                      {entry.request_id ?? "—"}
                    </td>
                  </tr>
                ))}
          </tbody>
        </table>
        )}
      </div>
      {/* Scroll cue: the Request ID column sits past the fold at 1024 px. */}
      {moreRight ? (
        <div
          aria-hidden="true"
          data-testid="admin-audit-scroll-cue"
          className="pointer-events-none absolute inset-y-0 right-0 w-10 bg-gradient-to-l from-card to-transparent"
        />
      ) : null}
      </div>

      <footer
        className="flex shrink-0 items-center justify-between border-t bg-card px-6 py-2 text-xs"
        data-testid="admin-audit-pagination"
      >
        <div className="flex items-center gap-2">
          <label
            htmlFor="admin-audit-page-size"
            className="text-muted-foreground"
          >
            {t("admin.users.pagination.page_size_label")}
          </label>
          <Select
            id="admin-audit-page-size"
            data-testid="admin-audit-page-size"
            value={pageSize}
            onChange={(e) => setPageSize(Number(e.target.value))}
          >
            {PAGE_SIZE_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </Select>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-muted-foreground">
            {t("admin.users.pagination.page_label", {
              page,
              total: totalPages,
            })}
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={page <= 1}
            onClick={() => setPage(Math.max(1, page - 1))}
            data-testid="admin-audit-page-prev"
          >
            {t("admin.users.pagination.previous")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={page >= totalPages}
            onClick={() => setPage(Math.min(totalPages, page + 1))}
            data-testid="admin-audit-page-next"
          >
            {t("admin.users.pagination.next")}
          </Button>
        </div>
      </footer>

      <AdminAuditDrawer
        open={openEntry !== null}
        entry={openEntry}
        onOpenChange={(open) => {
          if (!open) setOpenEntry(null);
        }}
      />

    </div>
  );
}
