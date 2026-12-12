// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The summary cards and the three panels under the matrix of `/devsecops`.
 * Every number here is over all visible projects: the API caps only the
 * matrix and the failure list.
 */
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";
import { cn } from "@/lib/utils";

import type { DevSecOpsDashboard, MaturityBucket, OrganizationEvidence } from "./api";
import { EvidenceNoticeBanner } from "./EvidenceItems";
import { EvidenceStateLabel, FailureReasonLabel } from "./labels";
import { EVIDENCE_STATES, FAILURE_WINDOWS, type FailureWindow } from "./vocabulary";

function Card({
  label,
  value,
  note,
  testId,
}: {
  label: string;
  value: string;
  note: string;
  testId: string;
}) {
  return (
    <div className="rounded-md border bg-card px-4 py-3" data-testid={testId}>
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums" data-testid={`${testId}-value`}>
        {value}
      </p>
      <p className="mt-1 text-xs text-muted-foreground">{note}</p>
    </div>
  );
}

export function SummaryCards({ dashboard }: { dashboard: DevSecOpsDashboard }) {
  const { t, i18n } = useTranslation("devsecops");
  const totals = dashboard.totals;
  const percent = new Intl.NumberFormat(i18n.resolvedLanguage, { style: "percent" });
  const rate =
    totals.applicable_cell_count > 0
      ? percent.format(totals.applied_cell_count / totals.applicable_cell_count)
      : t("portfolio.summary.no_value");
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Card
        testId="devsecops-card-applied"
        label={t("portfolio.summary.applied")}
        value={rate}
        note={t("portfolio.summary.applied_note", {
          applied: totals.applied_cell_count,
          applicable: totals.applicable_cell_count,
          excluded: totals.not_applicable_cell_count,
        })}
      />
      <Card
        testId="devsecops-card-level3"
        label={t("portfolio.summary.level3")}
        value={t("portfolio.summary.of", {
          value: totals.level_three_or_above_count,
          total: totals.project_count,
        })}
        note={
          dashboard.level_four_decided
            ? t("portfolio.summary.level3_note")
            : t("maturity.next_pending")
        }
      />
      <Card
        testId="devsecops-card-never"
        label={t("portfolio.summary.never")}
        value={t("portfolio.summary.cells", { count: totals.state_counts.never })}
        note={t("portfolio.summary.never_note")}
      />
      <Card
        testId="devsecops-card-failures"
        label={t("portfolio.summary.failures", { days: dashboard.failure_window_days })}
        value={t("portfolio.summary.runs", { count: dashboard.recent_failure_count })}
        note={t("portfolio.summary.failures_note", {
          count: totals.state_counts.failed,
        })}
      />
    </div>
  );
}

/** Bucket key for the i18n label and the test id. */
function bucketKey(bucket: MaturityBucket): string {
  if (bucket.level < 3) return `level_${bucket.level}`;
  return bucket.includes_not_applicable ? "level_3_na" : "level_3";
}

/**
 * Segment fill per bucket. The bar is decoration; the list beside it carries
 * every value as text, so the two level 3 shades never have to be told apart
 * by colour.
 */
const BUCKET_FILL: Record<string, string> = {
  level_1: "bg-muted-foreground/40",
  level_2: "bg-brand/40",
  level_3: "bg-brand",
  level_3_na: "bg-brand/70",
};

export function MaturityDistribution({ dashboard }: { dashboard: DevSecOpsDashboard }) {
  const { t } = useTranslation("devsecops");
  const buckets = dashboard.maturity_distribution;
  const total = buckets.reduce((sum, b) => sum + b.project_count, 0);
  return (
    <section
      aria-labelledby="devsecops-distribution-title"
      className="rounded-md border bg-card p-4"
      data-testid="devsecops-distribution"
    >
      <h2 id="devsecops-distribution-title" className="text-sm font-semibold">
        {t("portfolio.distribution.title")}
      </h2>
      <p className="mt-1 text-xs text-muted-foreground">{t("portfolio.distribution.note")}</p>
      <div aria-hidden className="mt-3 flex h-3 overflow-hidden rounded-sm bg-muted">
        {total > 0
          ? buckets.map((bucket) =>
              bucket.project_count > 0 ? (
                <span
                  key={bucketKey(bucket)}
                  className={BUCKET_FILL[bucketKey(bucket)]}
                  style={{ width: `${(bucket.project_count / total) * 100}%` }}
                />
              ) : null,
            )
          : null}
      </div>
      <dl className="mt-3 space-y-1.5 text-sm">
        {buckets.map((bucket) => {
          const key = bucketKey(bucket);
          return (
            <div
              key={key}
              className="flex items-center gap-2"
              data-testid={`devsecops-bucket-${key}`}
            >
              <span aria-hidden className={cn("h-2.5 w-2.5 shrink-0 rounded-sm", BUCKET_FILL[key])} />
              <dt className="flex-1">{t(`portfolio.distribution.${key}`)}</dt>
              <dd className="tabular-nums font-medium">{bucket.project_count}</dd>
            </div>
          );
        })}
        {dashboard.level_four_decided ? null : (
          <div className="flex items-center gap-2 text-muted-foreground" data-testid="devsecops-bucket-level_4">
            <span aria-hidden className="h-2.5 w-2.5 shrink-0 rounded-sm border border-dashed" />
            <dt className="flex-1">{t("portfolio.distribution.level_4")}</dt>
            <dd>{t("portfolio.distribution.level_4_pending")}</dd>
          </div>
        )}
      </dl>
    </section>
  );
}

export function RecentFailures({
  dashboard,
  days,
  onDaysChange,
}: {
  dashboard: DevSecOpsDashboard;
  days: FailureWindow;
  onDaysChange: (days: FailureWindow) => void;
}) {
  const { t } = useTranslation("devsecops");
  const failures = dashboard.recent_failures;
  return (
    <section
      aria-labelledby="devsecops-failures-title"
      className="rounded-md border bg-card p-4"
      data-testid="devsecops-failures"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="devsecops-failures-title" className="text-sm font-semibold">
          {t("portfolio.failures.title")}
        </h2>
        <SegmentedControl<FailureWindow>
          aria-label={t("portfolio.failures.window")}
          size="small"
          value={days}
          onChange={onDaysChange}
          options={FAILURE_WINDOWS.map((value) => ({
            value,
            label: t("portfolio.failures.days", { count: value }),
            testId: `devsecops-failures-days-${value}`,
          }))}
        />
      </div>
      {failures.length === 0 ? (
        <p className="mt-3 text-sm text-muted-foreground" data-testid="devsecops-failures-empty">
          {t("portfolio.failures.empty", { days: dashboard.failure_window_days })}
        </p>
      ) : (
        <ul className="mt-3 divide-y">
          {failures.map((failure) => (
            <li
              key={failure.run_id}
              className="flex flex-col gap-1 py-2 text-sm"
              data-testid={`devsecops-failure-${failure.run_id}`}
            >
              <span className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{t(`check.${failure.check_type}`)}</span>
                <Link
                  to={`/projects/${failure.project_id}?tab=devsecops`}
                  className="text-brand hover:underline focus-visible:underline"
                  data-testid={`devsecops-failure-link-${failure.run_id}`}
                >
                  {failure.project_name}
                </Link>
                <FailureReasonLabel reason={failure.reason} />
              </span>
              <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
                {failure.tool_name ? (
                  <span className="font-mono">
                    {failure.tool_name} {failure.tool_version ?? ""}
                  </span>
                ) : null}
                <span>{t(`trigger.${failure.trigger}`)}</span>
                {failure.ref ? <span className="break-all font-mono">{failure.ref}</span> : null}
                {(["critical", "high"] as const)
                  .filter((severity) => failure.counts[severity] > 0)
                  .map((severity) => (
                    <span key={severity} className="inline-flex items-center gap-1">
                      <SeverityBadge severity={severity} />
                      <span className="tabular-nums text-foreground">{failure.counts[severity]}</span>
                    </span>
                  ))}
                <RelativeTime value={failure.received_at} />
              </span>
            </li>
          ))}
        </ul>
      )}
      {dashboard.recent_failure_count > failures.length ? (
        <p className="mt-2 text-xs text-muted-foreground" data-testid="devsecops-failures-truncated">
          {t("portfolio.failures.truncated", {
            shown: failures.length,
            total: dashboard.recent_failure_count,
          })}
        </p>
      ) : null}
    </section>
  );
}

export function EvidenceSummary({ evidence }: { evidence: OrganizationEvidence }) {
  const { t } = useTranslation("devsecops");
  return (
    <section
      aria-labelledby="devsecops-evidence-title"
      className="rounded-md border bg-card p-4"
      data-testid="devsecops-evidence-summary"
    >
      <h2 id="devsecops-evidence-title" className="text-sm font-semibold">
        {t("portfolio.evidence.title")}
      </h2>
      <p className="mt-1 text-xs text-muted-foreground">
        {t("portfolio.evidence.note", { count: evidence.items.length })}
      </p>
      <dl className="mt-3 space-y-1.5 text-sm">
        {EVIDENCE_STATES.map((state) => (
          <div
            key={state}
            className="flex items-center justify-between gap-2"
            data-testid={`devsecops-evidence-total-${state}`}
          >
            <dt>
              <EvidenceStateLabel state={state} />
            </dt>
            <dd className="tabular-nums font-medium">{evidence.state_totals[state]}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-3">
        <EvidenceNoticeBanner notice={evidence.notice} compact />
      </div>
      <Link
        to="/devsecops/evidence"
        className="mt-3 inline-block text-sm text-brand hover:underline focus-visible:underline"
        data-testid="devsecops-evidence-open"
      >
        {t("portfolio.evidence.open")}
      </Link>
    </section>
  );
}
