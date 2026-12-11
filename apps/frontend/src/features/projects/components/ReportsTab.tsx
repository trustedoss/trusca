// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * ReportsTab — W3 #32 (Reports center).
 *
 * Project-level "where are my downloads" surface. The generation UI for each of
 * the four artefact types deliberately stays on its domain tab (NOTICE on
 * Obligations, SBOM on SBOM, Vulnerability PDF + VEX on Vulnerabilities) so the
 * action lives next to the context that made it relevant. Reports tab is a
 * navigation hub + a single chronological activity table — nothing else.
 *
 * Layout (desktop):
 *
 *   ┌────────────────────────────────┬───────────────────────────────────────┐
 *   │ Generate                       │ Recent activity                       │
 *   │  ┌──────────────┐ ┌──────────┐ │  ┌───────────────────────────────────┐ │
 *   │  │ NOTICE       │ │ SBOM     │ │  │ When / Who / Type / Format / …    │ │
 *   │  ├──────────────┤ ├──────────┤ │  │ rows …                            │ │
 *   │  │ Vuln PDF     │ │ VEX      │ │  │ Pager                             │ │
 *   │  └──────────────┘ └──────────┘ │  └───────────────────────────────────┘ │
 *   └────────────────────────────────┴───────────────────────────────────────┘
 *
 * Mobile collapses to a single column (cards → table).
 *
 * Hard rules followed:
 *   - Every visible string flows through ``t()`` (CLAUDE.md i18n).
 *   - No hex literals — risk-tinted badges use the design tokens via the Badge
 *     ``tone`` variant.
 *   - ``?scan=`` (snapshot pinning) is preserved on every deeplink so a pinned
 *     snapshot does not silently un-pin when the user navigates between tabs.
 *   - 404 is rendered as a generic "Reports unavailable" message — the
 *     backend's existence-hide envelope must not leak permission semantics.
 *   - Color is never the only signal: the type badge pairs a token-tinted
 *     background with a localised label (Notice / SBOM / Vuln PDF / VEX).
 */
import {
  DownloadIcon,
} from "@primer/octicons-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { EmptyState as SharedEmptyState } from "@/components/EmptyState";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/primer/card";
import { MultiSelect } from "@/components/primer/multi-select";
import { Skeleton } from "@/components/primer/Skeleton";
import {
  REPORT_TYPES,
  type ReportDownloadEntry,
  type ReportType,
} from "@/features/projects/api/reportHistoryApi";
import type { NoticeFormat } from "@/features/projects/api/obligationsApi";
import { useNotice } from "@/features/projects/api/useNotice";
import { useReportHistory } from "@/features/projects/api/useReportHistory";
import {
  useVulnReport,
  useVulnReportXlsx,
} from "@/features/projects/api/useVulnReport";
import { SbomTab } from "@/features/projects/components/SbomTab";
import { ProblemError } from "@/lib/problem";
import RelativeTime from "@/components/RelativeTime";
import { problemMessage } from "@/lib/problemMessage";
import { isStaticDemo } from "@/lib/staticDemo";
import { cn } from "@/lib/utils";

const PAGE_SIZE = 50;

/**
 * NOTICE download formats surfaced in the UI. ``markdown`` is API-only (the
 * old ObligationsToolbar exposed the same two), so we keep the list local to
 * the Reports tab instead of importing from the now-unrouted ObligationsToolbar.
 */
const NOTICE_DOWNLOAD_FORMATS: NoticeFormat[] = ["text", "html"];

/**
 * Format a byte count as a humanised string ("1.2 MiB"). Kept local rather
 * than promoted to `lib/format` — the helper is one-shot and the disk page
 * has a near-identical copy; if a third caller appears later we lift it.
 *
 * Mirrors `apps/frontend/src/features/admin/disk/AdminDiskPage.tsx::formatBytes`
 * so labels are consistent across the admin surface.
 */
function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || Number.isNaN(bytes)) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

// Each report type maps to (1) the domain tab to deeplink into and (2) a tone
// for the type badge. The tone is a design-token (no hex) — pairs a tinted
// background with the localised label so color is not the only signal.
//
// W4-C #21 — the SBOM surface no longer has its own tab. It lives inside this
// Reports tab as an in-page section, so `targetTab: "reports"` keeps the user
// here while a dedicated "Scroll to SBOM" affordance handles the in-page jump.
type ReportTypeUiMeta = {
  /** Target value for `?tab=…` deeplink. */
  targetTab: "compliance" | "reports" | "vulnerabilities";
  /** Badge tone (design-token via the cva variant). */
  tone: "info" | "accent" | "high" | "progress";
  /** Stable test-id slug used by `reports-card-*` + `reports-history-*`. */
  slug: "notice" | "sbom" | "vuln-pdf" | "vex";
};

const REPORT_TYPE_UI: Record<ReportType, ReportTypeUiMeta> = {
  // W4-C #20 — NOTICE now lives under the unified Compliance tab.
  notice: { targetTab: "compliance", tone: "info", slug: "notice" },
  // W4-C #21 — SBOM is an in-page section here in Reports, not a separate tab.
  sbom: { targetTab: "reports", tone: "accent", slug: "sbom" },
  vuln_pdf: { targetTab: "vulnerabilities", tone: "high", slug: "vuln-pdf" },
  vex_export: { targetTab: "vulnerabilities", tone: "progress", slug: "vex" },
};

export interface ReportsTabProps {
  projectId: string;
  /**
   * Project name — used by the NOTICE card to name the downloaded file
   * (``NOTICE-<name>.txt``). Optional; the hook falls back to the project id
   * when omitted.
   */
  projectName?: string | null;
  /**
   * Pinned snapshot scan id (feature #28). When set, deeplinks preserve
   * ``?scan=`` so the user lands on the same snapshot context they had open
   * on Reports. The history list itself is project-wide (not scan-filtered)
   * because users come here to find historical downloads, not the present
   * snapshot's artefacts.
   */
  scanId?: string;
  /**
   * W4-C #21 — Timestamp of the latest *succeeded* scan (ISO-8601). Threaded
   * through to the embedded SBOM section so it can render the "Latest scan
   * was X" label without a second round-trip. Optional — the section renders
   * a "no scan yet" empty state when omitted/null.
   */
  lastSucceededScanAt?: string | null;
}

export function ReportsTab({
  projectId,
  projectName,
  scanId,
  lastSucceededScanAt,
}: ReportsTabProps) {
  const { t, i18n } = useTranslation("project_detail");
  const [searchParams, setSearchParams] = useSearchParams();
  const sbomSectionRef = useRef<HTMLElement>(null);

  // URL state — page + multi-select type filter persisted as comma-separated
  // tokens so a deep-link survives reload. Mirrors the ObligationsTab pattern
  // (PR #13). Page resets to 1 whenever the type
  // filter changes — the next-page boundary is meaningless across filters.
  const pageRaw = searchParams.get("rpt_page");
  const parsedPage = pageRaw ? Number.parseInt(pageRaw, 10) : 1;
  const page = Number.isFinite(parsedPage) && parsedPage >= 1 ? parsedPage : 1;

  const typesRaw = searchParams.get("rpt_type");
  const types = useMemo<ReportType[]>(() => {
    if (!typesRaw) return [];
    const valid = new Set<ReportType>(REPORT_TYPES);
    return typesRaw
      .split(",")
      .map((v) => v.trim())
      .filter((v): v is ReportType => valid.has(v as ReportType));
  }, [typesRaw]);

  const query = useReportHistory(projectId, {
    types,
    page,
    pageSize: PAGE_SIZE,
  });

  function setTypeFilter(next: ReportType[]) {
    setSearchParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (next.length === 0) {
          merged.delete("rpt_type");
        } else {
          merged.set("rpt_type", next.join(","));
        }
        // Switching filters invalidates the current page boundary — go back
        // to page 1 so "no results on page 7" doesn't strand the user.
        merged.delete("rpt_page");
        return merged;
      },
      { replace: true },
    );
  }

  function clearTypeFilter() {
    setTypeFilter([]);
  }

  function setPage(nextPage: number) {
    setSearchParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (nextPage <= 1) {
          merged.delete("rpt_page");
        } else {
          merged.set("rpt_page", String(nextPage));
        }
        return merged;
      },
      { replace: true },
    );
  }

  // Deeplink to a domain tab while preserving `?scan=` (snapshot pinning) and
  // dropping unrelated tab-scoped filter params that the parent ProjectDetail
  // tab handler would also have cleared. We deliberately do NOT clear
  // `rpt_type` / `rpt_page` because returning to the Reports tab should
  // restore the same filter state.
  //
  // W4-C #21 — when the target is "reports" (the SBOM card), no navigation is
  // needed: the SBOM section is inline. Pin the `rpt_section=sbom` flag and
  // scroll to the section so the user lands on it.
  function deeplinkToTab(target: ReportTypeUiMeta["targetTab"]) {
    if (target === "reports") {
      setSearchParams(
        (prev) => {
          const merged = new URLSearchParams(prev);
          merged.set("rpt_section", "sbom");
          return merged;
        },
        { replace: true },
      );
      sbomSectionRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    setSearchParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        merged.set("tab", target);
        return merged;
      },
      { replace: false },
    );
  }

  // The address each deeplink card points at. The cards are links, not
  // buttons, because they move the reader somewhere rather than doing
  // something; a real href is what lets them open in a new tab or be copied.
  // A plain click still goes through deeplinkToTab above, which also scrolls.
  function deeplinkHref(target: ReportTypeUiMeta["targetTab"]): string {
    const merged = new URLSearchParams(searchParams);
    if (target === "reports") {
      merged.set("rpt_section", "sbom");
      return `?${merged.toString()}#sbom`;
    }
    merged.set("tab", target);
    return `?${merged.toString()}`;
  }

  // W4-C #21 — when the URL carries `?rpt_section=sbom`, scroll to the SBOM
  // section once it mounts. This handles the redirect from the old `?tab=sbom`
  // URL (rewritten by ProjectDetailPage::setTab) so a deep-link still lands
  // the user on the SBOM downloads.
  const rptSection = searchParams.get("rpt_section");
  useEffect(() => {
    if (rptSection === "sbom") {
      // requestAnimationFrame defers until layout has settled so the ref has
      // the in-document node and the offsetTop reflects the rendered DOM.
      requestAnimationFrame(() => {
        sbomSectionRef.current?.scrollIntoView({
          behavior: "smooth",
          block: "start",
        });
      });
    }
  }, [rptSection]);

  const items = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const pageSize = query.data?.page_size ?? PAGE_SIZE;
  const totalPages = total > 0 ? Math.ceil(total / pageSize) : 1;

  const errorMessage = (() => {
    if (!query.isError) return null;
    const err = query.error;
    if (err instanceof ProblemError) {
      // 404 is the existence-hide envelope (cross-team or missing). Render
      // the generic message so the SPA does not leak permission semantics.
      if (err.status === 404) return t("reports.history.errors.unavailable");
      if (err.status === 429) return t("reports.history.errors.rate_limited");
    }
    return t("reports.history.errors.generic");
  })();

  return (
    <div className="flex flex-col gap-6 p-6" data-testid="reports-tab">
      <div className="flex flex-col gap-6 lg:flex-row">
        {/* ---------- Left: generate cards --------------------------------- */}
        <section
          className="flex flex-col gap-3 lg:w-80 lg:shrink-0"
          aria-labelledby="reports-generate-heading"
          data-testid="reports-generate"
        >
          <div>
            <h2
              id="reports-generate-heading"
              className="text-base font-semibold"
            >
              {t("reports.generate.heading")}
            </h2>
            <p className="text-xs text-muted-foreground">
              {t("reports.generate.subheading")}
            </p>
          </div>
          {/* NOTICE downloads directly here — the unified Compliance tab is a
              read-only grid and the old ObligationsTab affordance is unrouted,
              so deep-linking there was a dead end. Same direct-download pattern
              as VulnPdfCard. */}
          <NoticeCard
            projectId={projectId}
            projectName={projectName}
            scanId={scanId}
          />
          {/* W4-C #21 — SBOM card scrolls to the in-page SBOM section below
              instead of navigating to a separate tab. */}
          <GenerateCard
            slug="sbom"
            target="reports"
            href={deeplinkHref("reports")}
            onDeeplink={deeplinkToTab}
          />
          <VulnPdfCard projectId={projectId} />
          <GenerateCard
            slug="vex"
            target="vulnerabilities"
            href={deeplinkHref("vulnerabilities")}
            onDeeplink={deeplinkToTab}
          />
        </section>

      {/* ---------- Right: history table ----------------------------------- */}
      <section
        className="flex min-w-0 flex-1 flex-col gap-3"
        aria-labelledby="reports-history-heading"
        data-testid="reports-history"
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2
              id="reports-history-heading"
              className="text-base font-semibold"
            >
              {t("reports.history.heading")}
            </h2>
            <p className="text-xs text-muted-foreground">
              {t("reports.history.subheading")}
            </p>
          </div>
          <div className="flex flex-col">
            <label
              htmlFor="reports-history-type-filter"
              className="text-xs font-medium text-muted-foreground"
            >
              {t("reports.history.filter.type_label")}
            </label>
            <div className="flex items-center gap-2">
              <MultiSelect
                id="reports-history-type-filter"
                testId="reports-history-type-filter"
                className="w-40"
                label={t("reports.history.filter.type_label")}
                placeholder={t("reports.history.filter.type_placeholder")}
                options={REPORT_TYPES.map((rt) => ({
                  value: rt,
                  label: t(`reports.history.type.${rt}`),
                }))}
                selected={types}
                onChange={(next) => setTypeFilter(next as ReportType[])}
              />
              {types.length > 0 ? (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  data-testid="reports-history-type-clear"
                  onClick={clearTypeFilter}
                >
                  {t("reports.history.filter.clear")}
                </Button>
              ) : null}
            </div>
          </div>
        </div>

        {query.isLoading ? (
          <HistorySkeleton />
        ) : errorMessage ? (
          <Alert variant="destructive" data-testid="reports-history-error">
            <AlertDescription>{errorMessage}</AlertDescription>
          </Alert>
        ) : items.length === 0 ? (
          <ReportsHistoryEmpty />
        ) : (
          <HistoryTable items={items} locale={i18n.resolvedLanguage} />
        )}

        {!query.isLoading && !errorMessage && total > 0 ? (
          <div
            className="flex items-center justify-between text-xs"
            data-testid="reports-history-pagination"
          >
            <span className="text-muted-foreground">
              {t("reports.history.pagination.page_of", {
                page,
                total: totalPages,
              })}
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={page <= 1}
                onClick={() => setPage(Math.max(1, page - 1))}
                data-testid="reports-history-prev"
              >
                {t("reports.history.pagination.prev")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={page >= totalPages}
                onClick={() => setPage(Math.min(totalPages, page + 1))}
                data-testid="reports-history-next"
              >
                {t("reports.history.pagination.next")}
              </Button>
            </div>
          </div>
        ) : null}
      </section>
      </div>

      {/* ---------- Below: SBOM section (W4-C #21 absorbs SbomTab) -------- */}
      <section
        ref={sbomSectionRef}
        id="sbom"
        aria-labelledby="reports-sbom-heading"
        data-testid="reports-sbom-section"
        className="flex flex-col gap-3 scroll-mt-16"
      >
        <div>
          <h2
            id="reports-sbom-heading"
            className="text-base font-semibold"
          >
            {t("reports.sbom.heading")}
          </h2>
          <p className="text-xs text-muted-foreground">
            {t("reports.sbom.subheading")}
          </p>
        </div>
        <SbomTab
          projectId={projectId}
          lastScanAt={lastSucceededScanAt ?? null}
          scanId={scanId}
        />
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

interface GenerateCardProps {
  slug: "notice" | "sbom" | "vuln-pdf" | "vex";
  target: ReportTypeUiMeta["targetTab"];
  /** Where the link points, for a new tab or a copied address. */
  href: string;
  onDeeplink: (target: ReportTypeUiMeta["targetTab"]) => void;
}

function GenerateCard({ slug, target, href, onDeeplink }: GenerateCardProps) {
  const { t } = useTranslation("project_detail");
  // i18n keys live under reports.cards.<slug>.{title,description,action}.
  const titleKey = `reports.cards.${slug}.title` as const;
  const descKey = `reports.cards.${slug}.description` as const;
  const actionKey = `reports.cards.${slug}.action` as const;
  return (
    <Card data-testid={`reports-card-${slug}`}>
      <CardHeader className="space-y-1 p-4">
        <CardTitle className="text-sm font-semibold">{t(titleKey)}</CardTitle>
        <CardDescription className="text-xs">{t(descKey)}</CardDescription>
      </CardHeader>
      <CardContent className="p-4 pt-0">
        <Link
          to={href}
          onClick={(event) => {
            // A modified click (new tab, new window) keeps the browser's own
            // behaviour; a plain one stays in the page and scrolls.
            if (
              event.button !== 0 ||
              event.metaKey ||
              event.ctrlKey ||
              event.shiftKey ||
              event.altKey
            ) {
              return;
            }
            event.preventDefault();
            onDeeplink(target);
          }}
          className="rounded-sm text-sm font-medium text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
          data-testid={`reports-card-${slug}-deeplink`}
        >
          {t(actionKey)}
        </Link>
      </CardContent>
    </Card>
  );
}

/**
 * VulnPdfCard — direct PDF download trigger.
 *
 * User-test follow-up (2026-05-27): the Vulnerabilities tab toolbar previously
 * owned the PDF button. Reports tab is the natural home for artefact
 * downloads, so this card replaces the prior ``vuln-pdf`` deeplink card with
 * the same hook (``useVulnReport``) so a click here downloads the report
 * directly — no detour through Vulnerabilities first.
 */
function VulnPdfCard({ projectId }: { projectId: string }) {
  const { t } = useTranslation("project_detail");
  const vulnReport = useVulnReport(projectId);
  const vulnXlsx = useVulnReportXlsx(projectId);
  const titleKey = "reports.cards.vuln-pdf.title" as const;
  const descKey = "reports.cards.vuln-pdf.description" as const;
  // The static demo's bundle has no PDF (the capture's leak check cannot read
  // one), so the button would only fail. It stays visible, disabled, with the
  // reason next to it; the Excel report is in the bundle and stays live.
  const pdfAvailable = !isStaticDemo();
  return (
    <Card data-testid="reports-card-vuln-pdf">
      <CardHeader className="space-y-1 p-4">
        <CardTitle className="text-sm font-semibold">{t(titleKey)}</CardTitle>
        <CardDescription className="text-xs">{t(descKey)}</CardDescription>
      </CardHeader>
      <CardContent className="p-4 pt-0">
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              // Hook surfaces errors via `vulnReport.error`; swallow the reject
              // so the click doesn't bubble up as an unhandled promise.
              vulnReport.download().catch(() => {});
            }}
            disabled={vulnReport.isLoading || !pdfAvailable}
            aria-describedby={pdfAvailable ? undefined : "reports-card-vuln-pdf-static-demo"}
            data-testid="reports-card-vuln-pdf-download"
          >
            {vulnReport.isLoading
              ? t("vulnerabilities.toolbar.download_pdf_generating", {
                  defaultValue: "Generating…",
                })
              : t("vulnerabilities.toolbar.download_pdf", {
                  defaultValue: "DownloadIcon PDF",
                })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              vulnXlsx.download().catch(() => {});
            }}
            disabled={vulnXlsx.isLoading}
            data-testid="reports-card-vuln-xlsx-download"
          >
            {vulnXlsx.isLoading
              ? t("vulnerabilities.toolbar.download_xlsx_generating", {
                  defaultValue: "Generating…",
                })
              : t("vulnerabilities.toolbar.download_xlsx", {
                  defaultValue: "DownloadIcon Excel",
                })}
          </Button>
        </div>
        {pdfAvailable ? null : (
          <p
            id="reports-card-vuln-pdf-static-demo"
            className="mt-2 text-xs text-muted-foreground"
            data-testid="reports-card-vuln-pdf-static-demo"
          >
            {t("reports.cards.vuln-pdf.static_demo")}
          </p>
        )}
        {vulnReport.error || vulnXlsx.error ? (
          <p
            className="mt-2 text-xs text-destructive"
            data-testid="reports-card-vuln-pdf-error"
          >
            {problemMessage(vulnReport.error ?? vulnXlsx.error, t, {
              action: "reports.cards.vuln-pdf.error",
            })}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

/**
 * NoticeCard — direct NOTICE download trigger.
 *
 * Replaces the prior deep-link-to-Compliance card. The unified Compliance tab
 * is a read-only grid and never owned a NOTICE download, so the deep-link was
 * a dead end. This card downloads the attribution NOTICE directly via
 * ``useNotice`` (same imperative-download shape as VulnPdfCard) with a
 * text/html format picker mirroring the old ObligationsToolbar.
 */
function NoticeCard({
  projectId,
  projectName,
  scanId,
}: {
  projectId: string;
  projectName?: string | null;
  scanId?: string;
}) {
  const { t } = useTranslation("project_detail");
  const notice = useNotice(projectId, projectName ?? undefined, {
    defaultFormat: "text",
    scanId,
  });
  const [format, setFormat] = useState<NoticeFormat>("text");
  return (
    <Card data-testid="reports-card-notice">
      <CardHeader className="space-y-1 p-4">
        <CardTitle className="text-sm font-semibold">
          {t("reports.cards.notice.title")}
        </CardTitle>
        <CardDescription className="text-xs">
          {t("reports.cards.notice.description")}
        </CardDescription>
      </CardHeader>
      <CardContent className="p-4 pt-0">
        <div className="flex items-center gap-2">
          <Select
            value={format}
            onChange={(event) => setFormat(event.target.value as NoticeFormat)}
            disabled={notice.isLoading}
            aria-label={t("reports.cards.notice.format_label")}
            data-testid="reports-card-notice-format"
          >
            {NOTICE_DOWNLOAD_FORMATS.map((fmt) => (
              <option key={fmt} value={fmt}>
                {t(`reports.cards.notice.format_${fmt}`)}
              </option>
            ))}
          </Select>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              // Hook surfaces errors via `notice.error`; swallow the reject so
              // the click doesn't bubble up as an unhandled promise.
              notice.download({ format }).catch(() => {});
            }}
            disabled={notice.isLoading}
            data-testid="reports-card-notice-download"
          >
            {notice.isLoading
              ? t("reports.cards.notice.action_generating")
              : t("reports.cards.notice.action")}
          </Button>
        </div>
        {notice.error ? (
          <p
            className="mt-2 text-xs text-destructive"
            data-testid="reports-card-notice-error"
          >
            {problemMessage(notice.error, t, {
              action: "reports.cards.notice.error",
            })}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

function HistorySkeleton() {
  return (
    <div className="space-y-2" data-testid="reports-history-loading">
      {Array.from({ length: 4 }).map((_, i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  );
}

function ReportsHistoryEmpty() {
  const { t } = useTranslation("project_detail");
  return (
    <SharedEmptyState
      data-testid="reports-history-empty"
      icon={<DownloadIcon />}
      title={t("reports.history.empty.title")}
      description={t("reports.history.empty.body")}
    />
  );
}

interface HistoryTableProps {
  items: ReportDownloadEntry[];
  locale: string | undefined;
}

function HistoryTable({ items, locale }: HistoryTableProps) {
  const { t } = useTranslation("project_detail");
  return (
    <div
      className="overflow-x-auto rounded-md border"
      data-testid="reports-history-table"
    >
      <table className="w-full min-w-[640px] table-fixed text-sm">
        <thead className="border-b bg-muted/30 text-xs font-semibold text-muted-foreground">
          <tr className="text-left">
            <th className="px-3 py-2 font-medium">
              {t("reports.history.columns.when")}
            </th>
            <th className="px-3 py-2 font-medium">
              {t("reports.history.columns.who")}
            </th>
            <th className="px-3 py-2 font-medium">
              {t("reports.history.columns.type")}
            </th>
            <th className="px-3 py-2 font-medium">
              {t("reports.history.columns.format")}
            </th>
            <th className="px-3 py-2 font-medium">
              {t("reports.history.columns.scan")}
            </th>
            <th className="px-3 py-2 text-right font-medium">
              {t("reports.history.columns.size")}
            </th>
          </tr>
        </thead>
        <tbody>
          {items.map((row) => (
            <HistoryRow key={row.id} row={row} locale={locale} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

interface HistoryRowProps {
  row: ReportDownloadEntry;
  locale: string | undefined;
}

function HistoryRow({ row, locale }: HistoryRowProps) {
  const { t } = useTranslation("project_detail");
  const meta = REPORT_TYPE_UI[row.report_type];
  // 8-char prefix mirrors how Components / Vulnerabilities surfaces show
  // scan IDs. Tooltip carries the full UUID so the value remains copyable.
  const scanShort = row.scan_id ? row.scan_id.slice(0, 8) : null;
  return (
    <tr
      className={cn("h-10 border-b last:border-b-0")}
      data-testid={`reports-history-row`}
      data-row-id={row.id}
      data-report-type={row.report_type}
    >
      <td className="px-3 py-1.5">
        <RelativeTime
          className="text-xs text-muted-foreground"
          value={row.created_at}
          locale={locale}
        />
      </td>
      <td className="px-3 py-1.5">
        <span className="truncate text-xs">
          {row.user
            ? row.user.email
            : t("reports.history.user_unknown")}
        </span>
      </td>
      <td className="px-3 py-1.5">
        <Badge
          tone={meta.tone}
          data-testid="reports-history-type-badge"
          data-report-type={row.report_type}
        >
          {t(`reports.history.type.${row.report_type}`)}
        </Badge>
      </td>
      <td className="px-3 py-1.5">
        <span className="font-mono text-xs text-muted-foreground">
          {row.format}
        </span>
      </td>
      <td className="px-3 py-1.5">
        {scanShort ? (
          <span
            className="font-mono text-xs text-muted-foreground"
            title={row.scan_id ?? undefined}
          >
            {scanShort}
          </span>
        ) : (
          <span className="text-xs text-muted-foreground">
            {t("reports.history.scan_unknown")}
          </span>
        )}
      </td>
      <td className="px-3 py-1.5 text-right">
        <span className="font-mono text-xs text-muted-foreground">
          {row.size_bytes != null
            ? formatBytes(row.size_bytes)
            : t("reports.history.size_unknown")}
        </span>
      </td>
    </tr>
  );
}
