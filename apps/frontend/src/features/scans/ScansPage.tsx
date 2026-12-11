// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * ScansPage — Phase 3 / Step 4-C.
 *
 * Cross-project scan queue scoped to the current user's reachable teams.
 * A five-option segmented control (Running / Queued / Succeeded / Failed /
 * All) drives a status filter on `GET /v1/scans`. The table is compact (40 px rows) and is
 * paginated 20-per-page (the backend caps `size` at 100 but we stay small
 * to keep the queue feel snappy).
 *
 * Project name isn't returned by the list endpoint (the backend ships
 * `ScanPublic` with `project_id` only), so the column shows the first
 * eight characters of the UUID with a `font-mono` style — same convention
 * AdminScansPage uses for the scan id column.
 */
import {
  PulseIcon,
} from "@primer/octicons-react";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";
import { Button } from "@/components/primer/Button";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { TableRowsSkeleton } from "@/components/primer/skeletons";
import { ScanCancelButton } from "@/features/scans/ScanCancelButton";
import { isScanCancellable } from "@/features/scans/scanCancellable";
import {
  useEmptyColumns,
  type EmptyColumnRule,
} from "@/hooks/useEmptyColumns";
import { useScans } from "@/features/scans/useScans";
import { useClampPage, usePageParam, useUrlEnum } from "@/hooks/useUrlState";
import RelativeTime from "@/components/RelativeTime";
import { type ScanPublic, type ScanStatus } from "@/lib/projectsApi";
import { formatSeconds } from "@/lib/format-duration";
import { cn } from "@/lib/utils";

const PAGE_SIZE = 20;

type ScansTab = "running" | "queued" | "succeeded" | "failed" | "all";

const TABS: ScansTab[] = ["running", "queued", "succeeded", "failed", "all"];

const TAB_TO_STATUS: Record<ScansTab, ScanStatus | undefined> = {
  running: "running",
  queued: "queued",
  succeeded: "succeeded",
  failed: "failed",
  all: undefined,
};

function statusTone(
  status: ScanStatus,
): "running" | "queued" | "succeeded" | "failed" | "cancelled" {
  return status;
}

const PILL_TONE: Record<ReturnType<typeof statusTone>, StatusPillTone> = {
  succeeded: "success",
  running: "progress",
  queued: "warning",
  failed: "danger",
  cancelled: "neutral",
};

function StatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useTranslation("scans");
  const tone = statusTone(status);
  return (
    <StatusPill
      tone={PILL_TONE[tone]}
      data-testid="scans-status-badge"
      data-status={status}
      data-tone={tone}
    >
      {t(`page.status.${status}`)}
    </StatusPill>
  );
}

function durationSeconds(scan: ScanPublic): number | null {
  if (!scan.started_at) return null;
  const start = Date.parse(scan.started_at);
  const end = scan.completed_at ? Date.parse(scan.completed_at) : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end)) return null;
  return Math.max(0, Math.round((end - start) / 1000));
}

/** The Actions column only exists while some listed scan can be cancelled. */
const SCAN_COLUMN_RULES: readonly EmptyColumnRule<ScanPublic>[] = [
  { id: "actions", hasValue: (scan) => isScanCancellable(scan.status) },
];

export function ScansPage() {
  const { t, i18n } = useTranslation("scans");

  // P2 #4 — accept `?status=running|queued|succeeded|failed|all` so the
  // Dashboard StatCards can deep-link straight into the matching tab.
  // Default tab stays "all" so the page itself opens unchanged when there
  // are no params.
  //
  // B1: the tab used to be seeded from the URL once and written back on
  // change, so pressing Back moved the address bar and left the tab where it
  // was. It now reads the URL every render, and the page joins it.
  const [tab, setTab] = useUrlEnum<ScansTab>("status", TABS, "all");
  const [page, setPage] = usePageParam();

  const queryParams = useMemo(
    () => ({
      status: TAB_TO_STATUS[tab],
      page,
      size: PAGE_SIZE,
    }),
    [tab, page],
  );

  const scansQuery = useScans(queryParams);
  const items = scansQuery.data?.items ?? [];
  const total = scansQuery.data?.total ?? 0;
  const showActions = !useEmptyColumns(items, SCAN_COLUMN_RULES, tab).has(
    "actions",
  );
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  // The page is now something a link or a bookmark can carry, and it can
  // name a page this list no longer has.
  useClampPage(page, totalPages, setPage, scansQuery.isSuccess);

  return (
    <div className="flex h-full flex-col" data-testid="scans-page">
      <PageHeader
        title={t("page.title")}
        description={t("page.subtitle")}
      />

      {/* A status filter, not tabs: it narrows one table rather than
          switching panels, so it is a segmented control (aria-pressed
          buttons) and no option borrows the primary button's fill. The
          five options are wider than a 390 px phone and a segmented control
          does not wrap, so the row scrolls sideways there. */}
      <div className="flex items-center gap-2 overflow-x-auto border-b bg-card px-6 py-2">
        <SegmentedControl
          data-testid="scans-tabs"
          aria-label={t("page.status_filter_aria")}
          value={tab}
          onChange={setTab}
          options={TABS.map((value) => ({
            value,
            label: t(`page.tab.${value}`),
            testId: `scans-tab-${value}`,
          }))}
        />
      </div>

      <div className="flex-1 overflow-x-auto overflow-y-auto">
        {scansQuery.isError ? (
          <div className="px-6 py-4">
            <Alert variant="destructive" data-testid="scans-error">
              <AlertDescription>{t("page.error")}</AlertDescription>
            </Alert>
          </div>
        ) : null}

        <table
          className="w-full text-sm"
          data-testid="scans-table"
          aria-busy={scansQuery.isLoading}
        >
          <thead className="sticky top-0 bg-card">
            <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
              <th className="px-6 py-2">{t("page.column.project")}</th>
              <th className="px-3 py-2">{t("page.column.kind")}</th>
              <th className="px-3 py-2">{t("page.column.status")}</th>
              <th className="px-3 py-2">{t("page.column.started")}</th>
              <th
                className={cn("px-3 py-2 text-right", !showActions && "pr-6")}
              >
                {t("page.column.duration")}
              </th>
              {showActions ? (
                <th className="py-2 pl-3 pr-6 text-right">
                  {t("page.column.actions")}
                </th>
              ) : null}
            </tr>
          </thead>
          <tbody data-testid="scans-tbody">
            {scansQuery.isLoading
              ? (
                  <TableRowsSkeleton
                    columns={[
                      "w-40",
                      "w-16",
                      "w-20",
                      "w-24",
                      "w-12",
                      ...(showActions ? ["w-16"] : []),
                    ]}
                  />
                )
              : items.map((scan) => {
                  const dur = durationSeconds(scan);
                  return (
                    <tr
                      key={scan.id}
                      data-testid="scans-row"
                      data-scan-id={scan.id}
                      data-status={scan.status}
                      className="border-b transition-colors duration-fast ease-out-soft hover:bg-accent/40"
                      style={{ height: "var(--table-row)" }}
                    >
                      <td className="px-6">
                        <div className="flex items-center gap-2">
                          {/* P1 #5 — show the project name + link to
                              /projects/{id} when the BE surfaced it, fall
                              back to the legacy 8-char UUID otherwise so
                              older snapshots (or the single-row endpoints
                              that don't ship project_name yet) still
                              render. */}
                          {scan.project_name ? (
                            <Link
                              to={`/projects/${scan.project_id}`}
                              className="truncate font-medium text-foreground hover:underline"
                              title={scan.project_name}
                              data-testid="scans-row-project-link"
                            >
                              {scan.project_name}
                            </Link>
                          ) : (
                            <span className="truncate font-mono">
                              {scan.project_id.slice(0, 8)}
                            </span>
                          )}
                          {scan.release ? (
                            <span
                              className="inline-flex shrink-0 items-center rounded border border-border bg-muted px-1.5 py-0.5 text-xs font-medium text-foreground"
                              data-testid="scans-row-release"
                              data-release={scan.release}
                              title={t("release.chip_aria", {
                                release: scan.release,
                              })}
                            >
                              {scan.release}
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td className="px-3">
                        <Badge
                          variant="outline"
                          className="bg-muted text-xs text-muted-foreground"
                        >
                          {t(`page.kind.${scan.kind}`)}
                        </Badge>
                      </td>
                      <td className="px-3">
                        <StatusBadge status={scan.status} />
                      </td>
                      <td className="px-3 text-xs text-muted-foreground">
                        {scan.started_at ? (
                          <RelativeTime
                            value={scan.started_at}
                            locale={i18n.resolvedLanguage}
                          />
                        ) : (
                          "—"
                        )}
                      </td>
                      <td
                        className={cn(
                          "px-3 text-right text-xs text-muted-foreground",
                          !showActions && "pr-6",
                        )}
                      >
                        {dur == null ? "\u2014" : formatSeconds(dur, i18n.language)}
                      </td>
                      {showActions ? (
                        <td className="pl-3 pr-6 text-right">
                          <div className="flex justify-end">
                            <ScanCancelButton
                              scanId={scan.id}
                              status={scan.status}
                            />
                          </div>
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
            {!scansQuery.isLoading &&
            !scansQuery.isError &&
            items.length === 0 ? (
              <tr>
                <td colSpan={showActions ? 6 : 5} className="p-0">
                  {/* C3 - the "all" tab sends no status filter, so on a fresh
                      deployment the filter copy blamed a control nobody had
                      touched and sent the reader looking for it. The two
                      states also want different things: one wants the filter
                      widened, the other wants a scan to exist at all, and a
                      scan starts from a project rather than here. */}
                  <EmptyState
                    data-testid="scans-empty"
                    icon={<PulseIcon />}
                    title={tab === "all" ? t("page.empty_all") : t("page.empty")}
                    description={
                      tab === "all" ? t("page.empty_all_hint") : undefined
                    }
                    action={
                      tab === "all" ? (
                        <Button
                          size="sm"
                          variant="outline"
                          asChild
                          data-testid="scans-empty-projects"
                        >
                          <Link to="/projects">{t("page.empty_all_cta")}</Link>
                        </Button>
                      ) : undefined
                    }
                  />
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>

      <footer
        className="flex shrink-0 items-center justify-between border-t bg-card px-6 py-2 text-xs"
        data-testid="scans-pagination"
      >
        <span className="text-muted-foreground">
          {t("page.pagination.summary", { page, total: totalPages })}
        </span>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            data-testid="scans-page-prev"
          >
            {t("page.pagination.previous")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            data-testid="scans-page-next"
          >
            {t("page.pagination.next")}
          </Button>
        </div>
      </footer>
    </div>
  );
}
