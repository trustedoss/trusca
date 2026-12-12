// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/devsecops`: the company-wide view of the six security checks. Which
 * project runs which check, how far each project has come, what failed
 * recently and what ISO/IEC 18974 records exist across the organization.
 */
import { ShieldCheckIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { useDocumentTitle } from "@/hooks/useDocumentTitle";

import { useDevSecOpsDashboard } from "./api";
import { CheckMatrix } from "./CheckMatrix";
import { DevSecOpsLayout } from "./DevSecOpsLayout";
import { LoadError } from "./LoadError";
import {
  EvidenceSummary,
  MaturityDistribution,
  RecentFailures,
  SummaryCards,
} from "./PortfolioPanels";
import type { FailureWindow } from "./vocabulary";

function Loading() {
  return (
    <div className="space-y-4" aria-busy="true" data-testid="devsecops-page-loading">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((index) => (
          <Skeleton key={index} className="h-24" />
        ))}
      </div>
      <Skeleton className="h-72 w-full" />
      <div className="grid gap-3 lg:grid-cols-3">
        {[0, 1, 2].map((index) => (
          <Skeleton key={index} className="h-48" />
        ))}
      </div>
    </div>
  );
}

export function DevSecOpsPage() {
  const { t } = useTranslation("devsecops");
  useDocumentTitle(t("portfolio.title"));
  const [days, setDays] = useState<FailureWindow>(7);
  const query = useDevSecOpsDashboard(days);
  const dashboard = query.data;

  let body;
  if (query.isPending) {
    body = <Loading />;
  } else if (query.isError || !dashboard) {
    body = (
      <LoadError
        error={query.error}
        action="portfolio.load_failed"
        onRetry={() => void query.refetch()}
        testId="devsecops-page-error"
      />
    );
  } else if (dashboard.totals.project_count === 0) {
    body = (
      <EmptyState
        icon={<ShieldCheckIcon size={24} />}
        title={t("portfolio.empty.title")}
        description={t("portfolio.empty.description")}
        action={
          <Button asChild size="sm">
            <Link to="/projects/new">{t("portfolio.empty.action")}</Link>
          </Button>
        }
        data-testid="devsecops-page-empty"
      />
    );
  } else {
    const { state_counts: counts } = dashboard.totals;
    // Every cell either has no runs or was declared not applicable: the
    // organization has not sent anything yet. The matrix still renders, all
    // "No runs", with a pointer to the CI integration guide above it.
    const nothingReceived = counts.covered + counts.stale + counts.failed === 0;
    body = (
      <>
        <SummaryCards dashboard={dashboard} />
        {nothingReceived ? (
          <Notice data-testid="devsecops-page-no-runs">
            {t("portfolio.no_runs")}
          </Notice>
        ) : null}
        {/* What the matrix leaves out is not a footnote: a matrix of the
            lowest-maturity 500 reads exactly like one of everything. */}
        {dashboard.truncated ? (
          <Notice data-testid="devsecops-page-truncated">
            {t("portfolio.truncated", {
              shownTeams: dashboard.shown_team_count,
              teams: dashboard.team_count,
              shown: dashboard.shown_project_count,
              total: dashboard.project_count,
            })}
          </Notice>
        ) : null}
        <CheckMatrix
          teams={dashboard.teams}
          appliedWindowDays={dashboard.applied_window_days}
        />
        <div className="grid gap-3 lg:grid-cols-3">
          <MaturityDistribution dashboard={dashboard} />
          <RecentFailures dashboard={dashboard} days={days} onDaysChange={setDays} />
          <EvidenceSummary evidence={dashboard.evidence} />
        </div>
      </>
    );
  }

  return (
    <DevSecOpsLayout testId="devsecops-page">
      {body}
    </DevSecOpsLayout>
  );
}
