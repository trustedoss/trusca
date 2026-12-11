// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  AlertIcon,
  InfoIcon,
  StopIcon,
  LinkExternalIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/primer/card";
import { Skeleton } from "@/components/primer/Skeleton";
import type {
  ComponentSeverity,
  LicenseCategoryName,
  ScanSummary,
} from "@/features/projects/api/projectDetailApi";
import { useProjectOverview } from "@/features/projects/api/useProjectOverview";
import { AxisPill } from "@/features/projects/components/AxisPill";
import { GateResultCard } from "@/features/projects/components/GateResultCard";
import OverviewNoticeGroup from "@/features/projects/components/OverviewNoticeGroup";
import { LicenseDistributionChart } from "@/features/projects/components/LicenseDistributionChart";
import { RecentScansTable } from "@/features/projects/components/RecentScansTable";
import { SeverityDistributionChart } from "@/features/projects/components/SeverityDistributionChart";
import { problemMessage } from "@/lib/problemMessage";
import type { ProjectPublic } from "@/lib/projectsApi";
import { toggleSearchParam } from "@/lib/searchParamsToggle";

/**
 * OverviewTab — Phase 3 PR #10.
 *
 * Top section of the project detail page. Aggregates the project's risk
 * gauge, severity / license distributions, and the five most recent scans.
 * Wraps the `useProjectOverview` query with skeleton + RFC 7807 error UI.
 */

export interface OverviewTabProps {
  projectId: string;
  /**
   * The current project, when already resolved by the parent (the detail page
   * always fetches it for the breadcrumb / header). Threaded through so the
   * P2 #1 "Project info" card can render description / git_url / branch /
   * visibility without a second round-trip. Optional — when absent the card
   * is hidden (no double-fetch).
   */
  project?: ProjectPublic | null;
  /**
   * Called when a row in the recent-scans table is clicked AND the row's status
   * is queued/running. The parent uses it to re-open the live progress drawer
   * for that scan. Omit to render the table as read-only (no row affordance).
   */
  onSelectScan?: (scan: ScanSummary) => void;
  /**
   * W4-B #16 — Called when a row in the recent-scans table is clicked AND the
   * row's status is succeeded/failed/cancelled (the "result is final" lanes).
   * The parent pins that scan and jumps to the Components tab so the user
   * lands on the result the scan produced. Omit to keep all clicks routing
   * through `onSelectScan` (legacy behaviour).
   */
  onJumpToComponents?: (scan: ScanSummary) => void;
  /**
   * Pinned snapshot scan id (feature #28). When set, the risk gauge,
   * distributions, and gate card reflect that historical scan instead of the
   * latest succeeded one. Omit → latest (unchanged default).
   */
  scanId?: string;
  /**
   * C3 - opens the scan dialog from the recent-scans empty state, the same
   * prop the Vulnerabilities and Compliance tabs already take. Omitted when
   * the reader cannot scan, so the empty state offers nothing rather than a
   * button that refuses.
   */
  onScan?: () => void;
}

/**
 * Warning and info banners on this tab. In the dark theme they drop their
 * fill and keep the tone in the border and the icon, so that the danger
 * banner is the only filled one and still reads as the most urgent when
 * several are stacked. The body text goes to the foreground colour there,
 * because the tone's foreground shade is chosen against its own fill.
 */
const QUIET_BANNER = "md:col-span-2 dark:bg-transparent dark:text-foreground";

export function OverviewTab({
  projectId,
  project,
  onSelectScan,
  onJumpToComponents,
  scanId,
  onScan,
}: OverviewTabProps) {
  const { t } = useTranslation("project_detail");
  const overview = useProjectOverview(projectId, scanId);
  const [, setSearchParams] = useSearchParams();

  // W4-B #16 — chart segment deep-link to the corresponding filtered list.
  // We write tab + the single facet directly to URL params (CSV-encoded so
  // it stays compatible with the multi-select convention used by the
  // Components / Vulnerabilities filters). `setTab` in the parent PDP drops
  // tab-scoped filters when LEAVING a tab, but ENTERING Components or
  // Vulnerabilities preserves `severity` / `license_category` (see PDP
  // line 196-218), so the deep-link survives unchanged.
  // Chart deep-links push a history entry (same as the Tabs trigger in
  // ProjectDetailPage) so the browser back button returns the user to
  // Overview. The earlier `{ replace: true }` silently overwrote the
  // Overview entry and back-button left the project entirely.
  // W9-#57 (2026-05-28) — clicking the same segment a second time toggles the
  // facet OFF (param removed). Routed through `toggleSearchParam` so every
  // chart consumer in the portal shares one rule.
  function jumpToVulnerabilitiesBySeverity(key: ComponentSeverity) {
    setSearchParams(
      (prev) =>
        toggleSearchParam(prev, "severity", key, {
          also: { tab: "vulnerabilities" },
        }),
      { replace: false },
    );
  }

  function jumpToLicensesByCategory(key: LicenseCategoryName) {
    // W4-C #20 — Licenses tab was absorbed into the unified Compliance tab.
    // Land on its Licenses sub-view so the deep-link still surfaces the
    // license inventory filtered by category.
    setSearchParams(
      (prev) =>
        toggleSearchParam(prev, "license_category", key, {
          also: { tab: "compliance", cview: "licenses" },
        }),
      { replace: false },
    );
  }

  // W4-B #16 — Recent Scans row click branches on scan.status:
  //   succeeded/failed/cancelled → pin the snapshot + jump to Components.
  //   queued/running             → re-open the live progress drawer.
  // The two callbacks are independent so a host that wires only one (legacy
  // tests, snapshots) doesn't lose the other lane silently.
  function handleScanRowClick(scan: ScanSummary) {
    const status = scan.status;
    if (status === "queued" || status === "running") {
      onSelectScan?.(scan);
      return;
    }
    // succeeded / failed / cancelled / any future "result-final" status.
    if (onJumpToComponents) {
      onJumpToComponents(scan);
    } else {
      // Fallback to onSelectScan so the row remains clickable in standalone
      // tests / harnesses that haven't wired the new prop yet.
      onSelectScan?.(scan);
    }
  }

  if (overview.isLoading) {
    return (
      <div
        data-testid="overview-loading"
        className="grid gap-4 p-6 md:grid-cols-2"
      >
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-32 w-full md:col-span-2" />
        <Skeleton className="h-48 w-full md:col-span-2" />
      </div>
    );
  }

  if (overview.isError) {
    const err = overview.error;
    // The Problem's `title` used to be rendered verbatim here, which is how
    // "Project Not Found" reached Korean screens.
    const title = t("overview.errors.title");
    // No `action` here: the heading above already says what failed, and
    // `overview.errors.detail` is a prescription ("try refreshing"), which in
    // front of the class sentence tells a user without permission to refresh.
    const detail = problemMessage(err, t);
    return (
      <div className="p-6">
        <Alert variant="destructive" data-testid="overview-error">
          <AlertDescription>
            <div className="font-semibold">{title}</div>
            <div className="text-sm">{detail}</div>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  const data = overview.data;
  if (!data) return null;

  /* #26: known-malicious KPI. First among the attention chips, ahead
  of critical CVEs: a CVE is a defect to schedule a fix for, a
  malicious package is an attack already running inside the build.
  Destructive tone, one line: the count and the way to the rows. What
  to do about them is said once, in the build gate card's reason list,
  rather than here as well. Rendered only when the anchored scan
  carries flagged components; a zero here could equally mean "nothing
  was assessed", so it is never drawn as reassurance. */
  const maliciousNotice = data.malicious_count > 0
    ? (
      <Alert
        variant="destructive"
        className="md:col-span-2"
        data-testid="overview-malicious-chip"
        data-malicious-count={data.malicious_count}
      >
        <StopIcon size={16} />
        <AlertDescription className="flex flex-wrap items-baseline gap-2">
          <span className="font-semibold">
            {t("overview.malicious_chip.title", {
              count: data.malicious_count,
            })}
          </span>
          <button
            type="button"
            className="underline underline-offset-2 hover:no-underline"
            data-testid="overview-malicious-chip-link"
            onClick={() =>
              setSearchParams(
                (prev) => {
                  const next = new URLSearchParams(prev);
                  next.set("tab", "components");
                  next.set("malicious", "true");
                  return next;
                },
                { replace: false },
              )
            }
          >
            {t("overview.malicious_chip.link")}
          </button>
        </AlertDescription>
      </Alert>
      )
    : null;

  /* Phase M: end-of-life KPI. Rendered only when the anchored scan
  carries EOL components (absence is the signal, EolBadge contract);
  clicking deep-links into the Components tab pre-filtered on
  `?eol=true`. Amber (High family): maintenance risk, not confirmed
  exploitation. */
  const eolNotice = data.eol_count > 0
    ? (
      <Alert
        variant="warning"
        className={QUIET_BANNER}
        data-testid="overview-eol-chip"
        data-eol-count={data.eol_count}
      >
        <AlertIcon size={16} />
        <AlertDescription className="flex flex-wrap items-baseline gap-2">
          <span className="font-semibold">
            {t("overview.eol_chip.title", { count: data.eol_count })}
          </span>
          <span>{t("overview.eol_chip.body")}</span>
          <button
            type="button"
            className="underline underline-offset-2 hover:no-underline"
            data-testid="overview-eol-chip-link"
            onClick={() =>
              setSearchParams(
                (prev) => {
                  const next = new URLSearchParams(prev);
                  next.set("tab", "components");
                  next.set("eol", "true");
                  return next;
                },
                { replace: false },
              )
            }
          >
            {t("overview.eol_chip.link")}
          </button>
        </AlertDescription>
      </Alert>
      )
    : null;

  /* Version-currency KPI chip (0040): components behind the newest patch
  of their release line. Blue (Low family): a maintenance signal one
  notch below EOL's amber. Deep-links to Components `?outdated=true`. */
  const outdatedNotice = data.outdated_count > 0
    ? (
      <Alert
        variant="info"
        className={QUIET_BANNER}
        data-testid="overview-outdated-chip"
        data-outdated-count={data.outdated_count}
      >
        <InfoIcon size={16} />
        <AlertDescription className="flex flex-wrap items-baseline gap-2">
          <span className="font-semibold">
            {t("overview.outdated_chip.title", { count: data.outdated_count })}
          </span>
          <span>{t("overview.outdated_chip.body")}</span>
          <button
            type="button"
            className="underline underline-offset-2 hover:no-underline"
            data-testid="overview-outdated-chip-link"
            onClick={() =>
              setSearchParams(
                (prev) => {
                  const next = new URLSearchParams(prev);
                  next.set("tab", "components");
                  next.set("outdated", "true");
                  return next;
                },
                { replace: false },
              )
            }
          >
            {t("overview.outdated_chip.link")}
          </button>
        </AlertDescription>
      </Alert>
      )
    : null;

  // Malicious always renders in the visible set; the rest collapse behind one
  // toggle, except the single most severe one when nothing malicious is present.
  const noticeList = [maliciousNotice, eolNotice, outdatedNotice].filter(
    (n) => n !== null,
  );
  const primaryNotices = maliciousNotice
    ? [maliciousNotice]
    : noticeList.slice(0, 1);
  const extraNotices = noticeList.slice(primaryNotices.length);

  return (
    <div
      data-testid="overview-tab"
      data-total-components={data.total_components}
      // `items-start` is intentional — the grid pairs (Project info ↔ Build
      // gate) and (Severity ↔ License) have asymmetric content heights
      // (project info is a 4-row dl, gate is a 1-row badge + optional
      // violation list). With grid's default `stretch`, the shorter card in
      // each pair would inherit the taller card's height and show an empty
      // bottom band. Anchoring each card to its own content height removes
      // that gap so the rows read like two-card flex pairs, not stretched
      // grid cells.
      // `grid-cols-1` is load-bearing below `md`, not a default being spelled
      // out. Without an explicit column template a grid sizes its tracks to
      // `auto`, which is max-content: a card holding a long purl or a wide
      // table stops shrinking and takes the page with it — 516 px of content
      // on a 390 px phone. `grid-cols-1` is `repeat(1, minmax(0, 1fr))`, and
      // the `0` is the part that matters.
      className="grid grid-cols-1 items-start gap-4 p-6 md:grid-cols-2"
    >
      {/* W6 user-test follow-up — the W4-B #16 layout (info card spanning both
          columns) wasted vertical space; the Severity ↔ License pair was the
          natural anchor, but Project info / Build gate also pair up
          (metadata + policy verdict). Order is therefore:
            1. 0-CVE caveat alert (col-span-2, conditional)
            2. Project info  |  Build gate
            3. Severity dist |  License dist
            4. Recent scans (col-span-2)
          */}

      {/* Hoisted above everything else, because if the scan found nothing then
          every number below it is 0 for that reason and reading them in order
          would mean reading a clean bill of health first and the reason for it
          last. The two cases are kept apart deliberately: one is the expected
          answer for a build system we cannot read, the other is a scan that
          failed to do its job, and they need different actions from the user.
          Nothing is drawn when the outcome is null (a scan predating the
          capture): unknown is not the same as either answer. */}
      {data.component_outcome === "empty_no_manifests" ||
      data.component_outcome === "empty_with_manifests" ? (
        <Alert
          variant="warning"
          className={QUIET_BANNER}
          data-testid="overview-empty-sbom"
          data-outcome={data.component_outcome}
        >
          <AlertIcon size={16} />
          <AlertDescription>
            <span className="font-semibold">
              {data.component_outcome === "empty_with_manifests"
                ? t("overview.risk_card.empty_sbom_manifests_title")
                : t("overview.risk_card.empty_sbom_unsupported_title")}
            </span>
            <span className="mt-1 block">
              {data.component_outcome === "empty_with_manifests"
                ? t("overview.risk_card.empty_sbom_manifests_body")
                : t("overview.risk_card.empty_sbom_unsupported_body")}
            </span>
          </AlertDescription>
        </Alert>
      ) : null}

      {/* Two records of a scan that finished but did not do all of its work.
          Both are drawn only when something was skipped: absent means the work
          was done (or the scan predates the record), and a notice on every
          scan would teach people to ignore it. */}
      {data.license_lookup_gap ? (
        <Alert
          variant="warning"
          className={QUIET_BANNER}
          data-testid="overview-license-lookup-gap"
          data-reason={data.license_lookup_gap.reason}
        >
          <AlertIcon size={16} />
          <AlertDescription>
            <span className="font-semibold">
              {t("overview.scan_gaps.license_lookup_title")}
            </span>
            <span className="mt-1 block">
              {t(
                `overview.scan_gaps.license_lookup_body_${data.license_lookup_gap.reason}`,
                { count: data.license_lookup_gap.not_looked_up },
              )}
            </span>
          </AlertDescription>
        </Alert>
      ) : null}
      {data.scancode_skipped_reason ? (
        <Alert
          variant="warning"
          className={QUIET_BANNER}
          data-testid="overview-scancode-skipped"
          data-reason={data.scancode_skipped_reason}
        >
          <AlertIcon size={16} />
          <AlertDescription>
            <span className="font-semibold">
              {t("overview.scan_gaps.scancode_title")}
            </span>
            <span className="mt-1 block">
              {t(
                `overview.scan_gaps.scancode_reason_${data.scancode_skipped_reason}`,
              )}{" "}
              {t("overview.scan_gaps.scancode_effect")}
            </span>
          </AlertDescription>
        </Alert>
      ) : null}

      {data.degraded_stages.length > 0 ? (
        <Alert
          variant="warning"
          className={QUIET_BANNER}
          data-testid="overview-degraded-stages"
        >
          <AlertIcon size={16} />
          <AlertDescription>
            <span className="font-semibold">
              {t("overview.scan_gaps.stages_title")}
            </span>
            <span className="mt-1 block">
              {t("overview.scan_gaps.stages_intro")}
            </span>
            <ul className="mt-1 list-disc pl-5">
              {data.degraded_stages.map((entry) => (
                <li key={entry.stage} data-stage={entry.stage}>
                  {t(`overview.scan_gaps.stage_${entry.stage}`)} (
                  {t(`overview.scan_gaps.reason_${entry.reason}`)})
                  {/* The engine's own sentence (for an empty generation, the
                      manifests it found). It quotes file names from the
                      scanned tree, so it is a text node and nothing else:
                      never markup, never an i18n interpolation. */}
                  {entry.engine_detail ? (
                    <span
                      className="mt-0.5 block text-xs"
                      data-testid="overview-degraded-stage-detail"
                    >
                      {t("overview.scan_gaps.engine_detail_label")}{" "}
                      <span className="break-all font-mono">
                        {entry.engine_detail}
                      </span>
                    </span>
                  ) : null}
                </li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}

      <OverviewNoticeGroup
        primary={primaryNotices}
        extra={extraNotices}
      />

      {/* Row 1 left — Project info. Single column so it pairs with the gate
          card on the right; missing-`project` (standalone tests) keeps the
          card hidden and the gate card moves into the slot naturally. */}
      {project ? (
        <Card data-testid="overview-info-card">
          <CardHeader>
            <CardTitle className="text-base">
              {t("overview.info_card.title", { defaultValue: "Project info" })}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-3 text-sm md:grid-cols-2">
              <div className="flex flex-col gap-1">
                <dt className="text-xs text-muted-foreground">
                  {t("overview.info_card.description", {
                    defaultValue: "Description",
                  })}
                </dt>
                <dd className="text-foreground">
                  {project.description ?? (
                    <span className="text-muted-foreground">
                      {t("overview.info_card.no_description", {
                        defaultValue: "No description set.",
                      })}
                    </span>
                  )}
                </dd>
              </div>
              <div className="flex flex-col gap-1">
                <dt className="text-xs text-muted-foreground">
                  {t("overview.info_card.git_url", {
                    defaultValue: "Repository",
                  })}
                </dt>
                <dd className="text-foreground">
                  {project.git_url ? (
                    <a
                      href={project.git_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 break-all font-mono text-xs text-foreground hover:underline"
                      data-testid="overview-info-git-url"
                    >
                      <span>{project.git_url}</span>
                      <LinkExternalIcon size={12} className="shrink-0" />
                    </a>
                  ) : (
                    <span className="text-muted-foreground">
                      {t("overview.info_card.no_git_url", {
                        defaultValue: "No git URL configured.",
                      })}
                    </span>
                  )}
                </dd>
              </div>
              <div className="flex flex-col gap-1">
                <dt className="text-xs text-muted-foreground">
                  {t("overview.info_card.default_branch", {
                    defaultValue: "Default branch",
                  })}
                </dt>
                <dd className="font-mono text-xs text-foreground">
                  {project.default_branch ?? (
                    <span className="text-muted-foreground">—</span>
                  )}
                </dd>
              </div>
              <div className="flex flex-col gap-1">
                <dt className="text-xs text-muted-foreground">
                  {t("overview.info_card.visibility", {
                    defaultValue: "Visibility",
                  })}
                </dt>
                <dd>
                  <Badge
                    variant="outline"
                    className="font-mono text-xs"
                    data-testid="overview-info-visibility"
                    data-visibility={project.visibility}
                  >
                    {t(
                      `overview.info_card.visibility_value.${project.visibility}`,
                      { defaultValue: project.visibility },
                    )}
                  </Badge>
                  {project.has_git_credential ? (
                    <Badge
                      variant="outline"
                      className="ml-2 border-status-success-border bg-status-success-subtle text-xs text-status-success-foreground"
                      data-testid="overview-info-has-credential"
                    >
                      {t("overview.info_card.credential_configured", {
                        defaultValue: "Credential configured",
                      })}
                    </Badge>
                  ) : null}
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>
      ) : null}

      {/* Row 1 right — Build gate verdict for the resolved snapshot. Pairs
          with Project info on md+; collapses to a single column on narrower
          viewports. */}
      <GateResultCard projectId={projectId} scanId={scanId} />

      {/* Row 2 left — Severity distribution. */}
      <Card data-testid="overview-severity-card">
        <CardHeader>
          <CardTitle className="flex items-baseline gap-2 text-base">
            <span>{t("overview.severity_card.title")}</span>
            <AxisPill>{t("overview.severity_card.axis_components")}</AxisPill>
          </CardTitle>
          <CardDescription>
            {t("overview.severity_card.subtitle")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* W4-B #16 — segment click deep-links to the filtered Vulnerabilities
              tab. Zero-count buckets stay non-interactive (chart guards). */}
          <SeverityDistributionChart
            distribution={data.severity_distribution}
            onSegmentClick={jumpToVulnerabilitiesBySeverity}
          />
        </CardContent>
      </Card>

      <Card data-testid="overview-license-card">
        <CardHeader>
          <CardTitle className="flex items-baseline gap-2 text-base">
            <span>{t("overview.license_card.title")}</span>
            <AxisPill>{t("overview.license_card.axis_components")}</AxisPill>
          </CardTitle>
          <CardDescription>
            {t("overview.license_card.subtitle")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* W4-B #16 — segment click deep-links to the filtered Licenses tab. */}
          <LicenseDistributionChart
            distribution={data.license_distribution}
            onSegmentClick={jumpToLicensesByCategory}
          />
        </CardContent>
      </Card>

      <Card className="md:col-span-2" data-testid="overview-recent-scans-card">
        <CardHeader>
          <CardTitle className="text-base">
            {t("overview.recent_scans.title")}
          </CardTitle>
          {/* G0-5 — the subtitle is a claim about content ("Last five scans
              for this project"), so it has to go when there is no content.
              On a project that has never been scanned the card read "Last five
              scans for this project." and then, immediately below, "No scans
              have been recorded yet." — the description promising five of a
              thing the body says there are none of. */}
          {data.recent_scans.length > 0 ? (
            <CardDescription>
              {t("overview.recent_scans.subtitle")}
            </CardDescription>
          ) : null}
        </CardHeader>
        <CardContent>
          {/* W4-B #16 — row click is status-aware (see handleScanRowClick). */}
          <RecentScansTable
            scans={data.recent_scans}
            onScan={onScan}
            onSelectScan={
              onSelectScan || onJumpToComponents
                ? handleScanRowClick
                : undefined
            }
          />
        </CardContent>
      </Card>
    </div>
  );
}
