// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * DashboardPage — W9-#50 (audit D1-001).
 *
 * Dedicated portfolio overview rendered at "/". Replaces the previous
 * `Navigate to="/projects"` redirect: landing on a list makes the operator
 * assemble the portfolio view in their head before they can act on it.
 *
 * Structure (top → bottom):
 *
 *   1. Header                  — "Dashboard" h1 + relative-time "last updated"
 *   2. KPI cards (grid-cols-4) — active projects, open vulns, pending
 *                                approvals, last scan. Each card carries an
 *                                inline "view all" link (W11-G EmptyState
 *                                tokens, no hex literals).
 *   3. Distribution charts     — vuln severity (by project) + license
 *      (grid-cols-2)            classification (by project). Both reuse the
 *                                W4-B chart primitives; segment click deep-
 *                                links into /projects?severity=… (legacy
 *                                ProjectListPage already honours these query
 *                                params, no new behavior needed here).
 *   4. Recent scans + activity — scans = `useScans` slice (top-10), activity
 *      (grid-cols-3)            = notifications slice (top-10).
 *
 * Server state lives in TanStack Query exclusively. Every number on this page
 * comes from `GET /v1/dashboard/summary`, which aggregates the whole portfolio
 * server-side. It used to be counted here in the browser from one page of
 * `GET /v1/projects`, whose `size` caps at 100, which silently under-reported
 * above 100 projects and skewed the charts: that list is ordered
 * `updated_at DESC`, so the projects it dropped were the least recently
 * touched, which is where risk accumulates.
 *
 * Two list reads remain because the summary does not carry what they carry.
 * `/v1/scans` gives the recent-scans table its `started_at`, without which no
 * duration can be shown. `/v1/projects` feeds the onboarding checklist, which
 * needs per-project `release_count`; the checklist only appears on a brand-new
 * portfolio, so one page is all of it.
 */
import {
  AlertIcon,
  ChecklistIcon,
  FileDirectoryIcon,
  PulseIcon,
  ShieldIcon,
  WorkflowIcon,
  type Icon,
} from "@primer/octicons-react";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/primer/Button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/primer/card";
import { Skeleton } from "@/components/primer/Skeleton";
import {
  MiniSeverityBar,
  type SeverityCounts,
} from "@/features/dashboard/MiniSeverityBar";
import { ScanStatusPill } from "@/features/dashboard/ScanStatusPill";
import { LicenseDistributionChart } from "@/features/projects/components/LicenseDistributionChart";
import { SeverityDistributionChart } from "@/features/projects/components/SeverityDistributionChart";
import { useScans } from "@/features/scans/useScans";
import { useDemoMode } from "@/hooks/useDemoMode";
import {
  listProjects,
  type ProjectPublic,
  type ScanPublic,
} from "@/lib/projectsApi";
import { formatNumber, resolveLocale } from "@/lib/format";
import { formatSeconds } from "@/lib/format-duration";
import { formatRelativeToNow } from "@/lib/relativeTime";
import RelativeTime from "@/components/RelativeTime";
import { SavedSearchesPanel } from "@/features/dashboard/components/SavedSearchesPanel";
import { ActionQueuePanel } from "@/features/dashboard/ActionQueuePanel";
import { PortfolioGrid } from "@/features/dashboard/PortfolioGrid";
import {
  OnboardingChecklist,
  useOnboardingChecklist,
} from "@/features/dashboard/OnboardingChecklist";
import {
  openVulnerabilityTotal,
  useDashboardSummary,
} from "@/features/dashboard/api/summary";
import { TrendsPanel } from "@/features/dashboard/TrendsPanel";

// Project list page-size ceiling matches ProjectListPage (size=100, the
// backend `GET /v1/projects` cap). Nothing counted on this page reads this
// slice any more; it feeds the onboarding checklist, which is only rendered
// while the portfolio is small enough for one page to be all of it.
const PROJECT_PAGE_SIZE = 100;
const RECENT_SCANS_LIMIT = 10;

// ---------------------------------------------------------------------------
// KPI card primitives
// ---------------------------------------------------------------------------

interface KpiCardProps {
  testId: string;
  icon: Icon;
  label: string;
  /**
   * Primary metric — a pre-formatted number/short string, or a node (e.g.
   * `<RelativeTime>` for the "last scan" stamp so it carries an absolute-time
   * tooltip).
   */
  value: React.ReactNode;
  /**
   * Optional supporting line (e.g. project name for "last scan", relative
   * time, "never scanned" fallback). Already translated.
   */
  hint?: string;
  /** Optional "view all" deep link rendered as a tertiary button. */
  link?: { to: string; label: string };
  /** Optional decoration slot (severity mini-bar etc.). */
  decoration?: React.ReactNode;
  loading?: boolean;
}

function KpiCard({
  testId,
  icon: Icon,
  label,
  value,
  hint,
  link,
  decoration,
  loading,
}: KpiCardProps) {
  return (
    <Card
      data-testid={testId}
      className="flex h-full flex-col"
      data-loading={loading ? "true" : "false"}
    >
      <CardHeader className="px-5 py-4 pb-2">
        <div className="flex items-center justify-between gap-3">
          <CardDescription className="flex items-center gap-2 text-xs font-semibold">
            <Icon size={16} className="text-muted-foreground" />
            <span>{label}</span>
          </CardDescription>
          {link ? (
            <Link
              to={link.to}
              className="text-xs font-medium text-muted-foreground transition-colors duration-fast ease-out-soft hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
              data-testid={`${testId}-view-all`}
            >
              {link.label}
            </Link>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="flex flex-1 flex-col gap-1 px-5 pb-4 pt-0">
        {loading ? (
          <Skeleton className="h-7 w-24" />
        ) : (
          <CardTitle
            className="font-mono text-2xl tabular-nums"
            data-testid={`${testId}-value`}
          >
            {value}
          </CardTitle>
        )}
        {hint ? (
          <p
            className="truncate text-xs text-muted-foreground"
            data-testid={`${testId}-hint`}
            title={hint}
          >
            {hint}
          </p>
        ) : null}
        {decoration ? <div className="pt-1">{decoration}</div> : null}
      </CardContent>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Aggregation helpers — pure functions, easy to unit test. `SeverityCounts`
// is imported from MiniSeverityBar so the two surfaces share one type.
// ---------------------------------------------------------------------------

interface LicenseCounts {
  forbidden: number;
  conditional: number;
  allowed: number;
  unknown: number;
}

/**
 * Per-project worst-bucket aggregation. Mirrors the
 * `severityDistByProject` calc the ProjectListPage already does on its
 * distribution card, so segment-click deep-link semantics match.
 */
const EMPTY_SEVERITY_COUNTS: SeverityCounts = {
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
  none: 0,
};

const EMPTY_LICENSE_COUNTS: LicenseCounts = {
  forbidden: 0,
  conditional: 0,
  allowed: 0,
  unknown: 0,
};

export function aggregateSeverityByProject(
  projects: readonly ProjectPublic[],
): SeverityCounts {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    none: 0,
  };
  for (const p of projects) {
    const s = p.severity_summary;
    if (!s) continue;
    const worst =
      s.critical > 0
        ? "critical"
        : s.high > 0
          ? "high"
          : s.medium > 0
            ? "medium"
            : s.low > 0
              ? "low"
              : null;
    if (worst !== null) counts[worst] += 1;
  }
  return counts;
}

export function aggregateLicenseByProject(
  projects: readonly ProjectPublic[],
): LicenseCounts {
  const counts: LicenseCounts = {
    forbidden: 0,
    conditional: 0,
    allowed: 0,
    unknown: 0,
  };
  for (const p of projects) {
    const l = p.license_category_summary;
    if (!l) continue;
    const worst =
      l.forbidden > 0
        ? "forbidden"
        : l.conditional > 0
          ? "conditional"
          : l.allowed > 0
            ? "allowed"
            : l.unknown > 0
              ? "unknown"
              : null;
    if (worst !== null) counts[worst] += 1;
  }
  return counts;
}

/**
 * Total open vulnerability count across the loaded project slice. Sums the
 * latest-succeeded-scan severity buckets. Returns 0 when no project has a
 * succeeded scan yet.
 */
export function aggregateOpenVulnerabilities(
  projects: readonly ProjectPublic[],
): number {
  let total = 0;
  for (const p of projects) {
    const s = p.severity_summary;
    if (!s) continue;
    total += s.critical + s.high + s.medium + s.low;
  }
  return total;
}

/**
 * Pick the most-recent scan attempt across the project slice. `last_scan_at`
 * is null on never-scanned projects; we ignore those.
 */
export function pickLastScannedProject(
  projects: readonly ProjectPublic[],
): ProjectPublic | null {
  let winner: ProjectPublic | null = null;
  for (const p of projects) {
    if (p.last_scan_at == null) continue;
    if (winner == null || p.last_scan_at > winner.last_scan_at!) {
      winner = p;
    }
  }
  return winner;
}

function durationSeconds(scan: ScanPublic): number | null {
  if (!scan.started_at) return null;
  const start = Date.parse(scan.started_at);
  const end = scan.completed_at ? Date.parse(scan.completed_at) : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end)) return null;
  return Math.max(0, Math.round((end - start) / 1000));
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export function DashboardPage() {
  const { t, i18n } = useTranslation("dashboard");
  const { demoReadOnly } = useDemoMode();
  const locale = resolveLocale(i18n);
  // Chart clicks go through the router: a full page load would lose the
  // query cache and, under a sub-path or hash routing, land on the wrong URL.
  const navigate = useNavigate();

  // Portfolio totals, aggregated server-side over every accessible project.
  // This is the source for both KPI numbers and both distribution charts.
  const summaryQuery = useDashboardSummary();

  // Projects slice: the onboarding checklist and the "no projects yet" empty
  // state, nothing counted. Same query shape / size as ProjectListPage so the
  // TanStack cache lights up immediately on navigation between the two.
  const projectsQuery = useQuery({
    queryKey: ["projects", { page: 1, size: PROJECT_PAGE_SIZE }],
    queryFn: () => listProjects({ page: 1, size: PROJECT_PAGE_SIZE }),
  });

  // Recent scans — newest first. The `useScans` hook handles the 30 s
  // refetch so the table stays roughly live. We slice to 10 client-side
  // because the hook defaults page-size to 20.
  const scansQuery = useScans({ page: 1, size: RECENT_SCANS_LIMIT });

  // Stable reference so dependent useMemo blocks below don't re-fire when
  // the surrounding render is unrelated. `projectsQuery.data` itself is
  // already memoised by TanStack Query — we just need to coalesce the
  // `?? []` fallback into the same identity.
  const projects = useMemo(
    () => projectsQuery.data?.items ?? [],
    [projectsQuery.data],
  );
  // `project_count` already excludes archived projects, which is what the
  // "active projects" KPI has always meant.
  const activeProjectCount = summaryQuery.data?.project_count ?? 0;
  const severityByProject: SeverityCounts = summaryQuery.data
    ? {
        critical: summaryQuery.data.project_severity_counts.critical,
        high: summaryQuery.data.project_severity_counts.high,
        medium: summaryQuery.data.project_severity_counts.medium,
        low: summaryQuery.data.project_severity_counts.low,
        info: summaryQuery.data.project_severity_counts.info,
        none: summaryQuery.data.project_severity_counts.none,
      }
    : EMPTY_SEVERITY_COUNTS;
  const licenseByProject: LicenseCounts = summaryQuery.data
    ? {
        forbidden: summaryQuery.data.project_license_counts.forbidden,
        conditional: summaryQuery.data.project_license_counts.conditional,
        allowed: summaryQuery.data.project_license_counts.allowed,
        unknown: summaryQuery.data.project_license_counts.unknown,
      }
    : EMPTY_LICENSE_COUNTS;
  const openVulns = summaryQuery.data
    ? openVulnerabilityTotal(summaryQuery.data.vulnerability_severity_counts)
    : 0;
  // Newest scan across the whole portfolio, not just a page of it. `finished_at`
  // is null while a scan is still running, and `recent_scans` is already
  // ordered newest-first, so the first row with a timestamp is the answer.
  const lastScan =
    summaryQuery.data?.recent_scans.find((scan) => scan.finished_at != null) ??
    null;

  const pendingApprovalsCount = summaryQuery.data?.pending_approvals_count ?? 0;
  const recentScans = scansQuery.data?.items.slice(0, RECENT_SCANS_LIMIT) ?? [];

  const isAnyLoading =
    summaryQuery.isLoading || projectsQuery.isLoading || scansQuery.isLoading;
  const isAnyError =
    summaryQuery.isError || projectsQuery.isError || scansQuery.isError;

  // M-18 — retry only the queries that actually failed; the healthy ones
  // keep their cache and re-render instantly once the failed ones recover.
  function retryFailedQueries() {
    if (summaryQuery.isError) void summaryQuery.refetch();
    if (projectsQuery.isError) void projectsQuery.refetch();
    if (scansQuery.isError) void scansQuery.refetch();
  }
  const projectsLoaded = !projectsQuery.isLoading && !projectsQuery.isError;
  // "No projects" is a fact about the portfolio, so it comes from the count the
  // server computed. Reading it off the first page of the project list said the
  // same thing when the list query merely failed, which is a different
  // situation and already has its own error state.
  const summaryLoaded = !summaryQuery.isLoading && !summaryQuery.isError;
  const hasNoProjects = summaryLoaded && activeProjectCount === 0;

  // C2: the checklist and the no-projects empty state open with the same
  // sentence, so only one of them appears. This hook is the single source for
  // that decision; the card below runs it again and reaches the same answer.
  // Note this hands the checklist one page of projects, not all of them. See
  // the scan step in OnboardingChecklist for what that costs.
  const { visible: showOnboarding } = useOnboardingChecklist({
    projects,
    projectsLoaded,
  });

  // Last-updated stamp anchored to the moment the heaviest query (projects)
  // last resolved. Falls back to "—" before the first resolution so we don't
  // flash a stale absolute clock.
  const lastUpdatedIso =
    projectsQuery.dataUpdatedAt > 0
      ? new Date(projectsQuery.dataUpdatedAt).toISOString()
      : null;
  const lastUpdatedLabel = lastUpdatedIso
    ? formatRelativeToNow(lastUpdatedIso, locale)
    : t("kpi.no_data");

  return (
    <div
      className="flex flex-col bg-background text-foreground"
      data-testid="dashboard-page"
    >
      {/* Header — 48 px slim bar, with the "last updated" meta in the right slot. */}
      <PageHeader
        variant="bar"
        title={t("heading")}
        actions={
          <span
            className="text-xs text-muted-foreground"
            data-testid="dashboard-last-updated"
          >
            {t("last_updated", { time: lastUpdatedLabel })}
          </span>
        }
      />

      {/* C2: above the branch below, not inside it. The checklist has to
          outlive the first project: steps two through four are the ones a new
          organisation gets stuck on, and the no-projects branch swaps the
          whole body away the moment step one is done. */}
      {showOnboarding ? (
        <OnboardingChecklist
          projects={projects}
          projectsLoaded={projectsLoaded}
        />
      ) : null}

      {/* M-18 — a load failure REPLACES the KPI/chart/recent body instead of
          stacking an alert above zero-value tiles (zeros read as a healthy
          portfolio). `isAnyError` is already a composite of the three fan-out
          queries and every section below draws on at least one of them, so a
          full-body swap is the consistent granularity; the Retry button only
          refetches the queries that actually failed. */}
      {isAnyError ? (
        <div className="px-6 py-8" data-testid="dashboard-error-wrapper">
          <EmptyState
            data-testid="dashboard-error"
            icon={<AlertIcon />}
            title={t("error.load_failed")}
            description={t("error.retry_hint")}
            action={
              <Button
                variant="outline"
                onClick={retryFailedQueries}
                data-testid="dashboard-error-retry"
              >
                {t("error.retry")}
              </Button>
            }
          />
        </div>
      ) : hasNoProjects ? (
        // The checklist above already says "register a project", and says it
        // better, so this branch renders nothing while it is showing. What it
        // must NOT do is fall through to the body below: with no projects
        // every tile reads 0, and a wall of zeros looks like a clean
        // portfolio rather than an empty one.
        showOnboarding ? null : (
        <div className="px-6 py-8" data-testid="dashboard-empty-wrapper">
          <EmptyState
            data-testid="dashboard-empty"
            icon={<FileDirectoryIcon />}
            title={t("empty.title")}
            description={t("empty.description")}
            action={
              demoReadOnly ? (
                <Button disabled title={t("empty.cta")}>
                  {t("empty.cta")}
                </Button>
              ) : (
                <Button asChild data-testid="dashboard-empty-cta">
                  <Link to="/projects/new">{t("empty.cta")}</Link>
                </Button>
              )
            }
          />
        </div>
        )
      ) : (
        <>
          {/* The queue leads. A distribution is context; a queue is work, and
              reading order is the strongest statement a layout makes about
              which of the two the reader should deal with first. */}
          <SavedSearchesPanel />

        <section className="px-6 pt-4">
            <ActionQueuePanel />
          </section>

          {/* Then the direction of travel. The queue says what is waiting;
              this says whether the pile is growing — the question a report
              printed once cannot answer, because answering it needs history
              the tool has to have kept. */}
          <section className="px-6 pt-4">
            <TrendsPanel />
          </section>

          {/* Then who is carrying it. The queue and the trend are portfolio
              totals; this is the one view that says which team the totals
              belong to — a question that needs an org, teams and projects
              that outlive a scan. */}
          <section className="px-6 pt-4">
            <PortfolioGrid />
          </section>

          {/* KPI grid — 4 cards on lg+, 2 on md, 1 on mobile. */}
          <section
            className="grid gap-4 px-6 py-4 sm:grid-cols-2 lg:grid-cols-4"
            data-testid="dashboard-kpi-grid"
          >
            <KpiCard
              testId="dashboard-kpi-projects"
              icon={FileDirectoryIcon}
              label={t("kpi.active_projects")}
              value={formatNumber(activeProjectCount, locale)}
              link={{ to: "/projects", label: t("kpi.view_all") }}
              loading={projectsQuery.isLoading}
            />
            <KpiCard
              testId="dashboard-kpi-vulns"
              icon={ShieldIcon}
              label={t("kpi.open_vulnerabilities")}
              // B4: a portfolio-wide count, so this is the tile most likely to
              // pass 999. It renders in a `tabular-nums` slot built for
              // exactly that and had no separator.
              value={formatNumber(openVulns, locale)}
              link={{ to: "/projects", label: t("kpi.view_all") }}
              loading={projectsQuery.isLoading}
              decoration={
                openVulns > 0 ? (
                  <MiniSeverityBar counts={severityByProject} />
                ) : null
              }
            />
            <KpiCard
              testId="dashboard-kpi-approvals"
              icon={ChecklistIcon}
              label={t("kpi.pending_approvals")}
              value={formatNumber(pendingApprovalsCount, locale)}
              link={{ to: "/approvals", label: t("kpi.view_all") }}
              loading={summaryQuery.isLoading}
            />
            <KpiCard
              testId="dashboard-kpi-last-scan"
              icon={WorkflowIcon}
              label={t("kpi.last_scan")}
              value={
                lastScan?.finished_at ? (
                  <RelativeTime value={lastScan.finished_at} locale={locale} />
                ) : (
                  t("kpi.never_scanned")
                )
              }
              hint={lastScan?.project_name ?? undefined}
              link={
                lastScan
                  ? {
                      to: `/projects/${lastScan.project_id}`,
                      label: t("kpi.view_all"),
                    }
                  : undefined
              }
              loading={summaryQuery.isLoading}
            />
          </section>

          {/* Distribution charts — 2 columns on lg+. */}
          <section
            className="grid gap-4 px-6 pb-4 lg:grid-cols-2"
            data-testid="dashboard-charts"
          >
            <Card data-testid="dashboard-severity-card">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">
                  {t("chart.severity_heading")}
                </CardTitle>
                <CardDescription>
                  {t("chart.subtitle_severity")}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {summaryQuery.isLoading ? (
                  <Skeleton className="h-20 w-full" />
                ) : (
                  <SeverityDistributionChart
                    distribution={severityByProject}
                    onSegmentClick={(key) => {
                      if (key === "info" || key === "none") return;
                      navigate(`/projects?severity=${encodeURIComponent(key)}`);
                    }}
                  />
                )}
              </CardContent>
            </Card>
            <Card data-testid="dashboard-license-card">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">
                  {t("chart.license_heading")}
                </CardTitle>
                <CardDescription>
                  {t("chart.subtitle_license")}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {summaryQuery.isLoading ? (
                  <Skeleton className="h-20 w-full" />
                ) : (
                  <LicenseDistributionChart
                    distribution={licenseByProject}
                    onSegmentClick={(key) => {
                      navigate(
                        `/projects?license_category=${encodeURIComponent(key)}`,
                      );
                    }}
                  />
                )}
              </CardContent>
            </Card>
          </section>

          {/* Recent scans (col-span-2) + recent activity placeholder. */}
          <section
            // `grid-cols-1` below `lg` for the reason spelled out in
            // OverviewTab: an implicit template sizes tracks to max-content,
            // so a card with a wide row inside stops shrinking and pushes the
            // page past the viewport (501 px on a 390 px phone).
            className="grid grid-cols-1 gap-4 px-6 pb-6 lg:grid-cols-3"
            data-testid="dashboard-recent"
          >
            <Card
              className="lg:col-span-2"
              data-testid="dashboard-recent-scans-card"
            >
              <CardHeader className="flex flex-row items-baseline justify-between pb-3">
                <CardTitle className="text-base">
                  {t("recent_scans.heading")}
                </CardTitle>
                <Button
                  asChild
                  variant="ghost"
                  size="sm"
                  data-testid="dashboard-recent-scans-view-all"
                >
                  <Link to="/scans">{t("recent_scans.view_all")}</Link>
                </Button>
              </CardHeader>
              <CardContent className="p-0">
                {scansQuery.isLoading ? (
                  <div className="space-y-2 px-6 py-4">
                    {Array.from({ length: 5 }).map((_, i) => (
                      <Skeleton key={i} className="h-8 w-full" />
                    ))}
                  </div>
                ) : recentScans.length === 0 ? (
                  <EmptyState
                    data-testid="dashboard-recent-scans-empty"
                    icon={<WorkflowIcon />}
                    title={t("recent_scans.empty")}
                  />
                ) : (
                  // G0-5 — the five-column table needs 474 px of min-content
                  // (project name + four cells) and the card is 340 px wide on
                  // a 390 px phone, so it pushed the card, the grid section and
                  // the page shell past the viewport: all four of the
                  // dashboard's frozen narrow-viewport spills were this one
                  // table. A scroll container is the honest answer for a data
                  // table on a phone — the alternative is truncating scan
                  // status and duration into uselessness — and the gate treats
                  // a declared scroller as a decision rather than a defect.
                  <div className="overflow-x-auto">
                    <table
                      className="w-full text-sm"
                      data-testid="dashboard-recent-scans-table"
                    >
                      <thead className="bg-muted/40">
                        <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                          <th className="px-6 py-2">
                            {t("recent_scans.column.project")}
                          </th>
                          <th className="px-3 py-2">
                            {t("recent_scans.column.kind")}
                          </th>
                          <th className="px-3 py-2">
                            {t("recent_scans.column.status")}
                          </th>
                          <th className="px-3 py-2">
                            {t("recent_scans.column.started")}
                          </th>
                          <th className="px-3 py-2 text-right">
                            {t("recent_scans.column.duration")}
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {recentScans.map((scan) => {
                          const dur = durationSeconds(scan);
                          return (
                            <tr
                              key={scan.id}
                              data-testid="dashboard-recent-scan-row"
                              data-scan-id={scan.id}
                              className="border-b transition-colors duration-fast ease-out-soft hover:bg-accent/40"
                              style={{ height: "var(--table-row)" }}
                            >
                              <td className="px-6 text-xs">
                                {scan.project_name ? (
                                  <Link
                                    to={`/projects/${scan.project_id}`}
                                    className="font-medium text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
                                    data-testid="dashboard-recent-scan-project-link"
                                  >
                                    {scan.project_name}
                                  </Link>
                                ) : (
                                  <span className="font-mono">
                                    {scan.project_id.slice(0, 8)}
                                  </span>
                                )}
                              </td>
                              <td className="px-3 text-xs text-muted-foreground">
                                {scan.kind}
                              </td>
                              <td className="px-3">
                                <ScanStatusPill status={scan.status} />
                              </td>
                              <td className="px-3 text-xs text-muted-foreground">
                                {scan.started_at ? (
                                  <RelativeTime
                                    value={scan.started_at}
                                    locale={locale}
                                  />
                                ) : (
                                  t("kpi.no_data")
                                )}
                              </td>
                              <td className="px-3 text-right text-xs text-muted-foreground tabular-nums">
                                {dur == null ? t("kpi.no_data") : formatSeconds(dur, i18n.language)}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Recent activity slot — placeholder pane.
             *
             * The plan calls for a notification / audit feed here, but the
             * existing /v1/notifications endpoint is per-user (not portfolio)
             * and the audit feed is super-admin-only — neither matches a
             * dashboard widget contract cleanly. For now we land an empty
             * pane that holds the IA slot so a follow-up PR can wire either
             * source without re-shaping the grid. The empty state copy is
             * already i18n'd so the swap-in is purely the data layer.
             */}
            <Card data-testid="dashboard-recent-activity-card">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">
                  {t("recent_activity.heading")}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <EmptyState
                  data-testid="dashboard-recent-activity-empty"
                  icon={<PulseIcon />}
                  title={t("recent_activity.empty")}
                />
              </CardContent>
            </Card>
          </section>
        </>
      )}

      {/* While the very first projects fetch is in flight AND we haven't
          decided empty vs filled, show a top-of-page progress hint so the
          KPI grid skeletons don't read as an empty dashboard. */}
      {isAnyLoading && !projectsLoaded && !hasNoProjects ? (
        <div
          className="px-6 pb-6"
          data-testid="dashboard-loading-spacer"
          aria-hidden
        />
      ) : null}
    </div>
  );
}

