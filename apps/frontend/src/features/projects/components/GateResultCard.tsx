// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  AlertIcon,
  ShieldCheckIcon,
  ShieldXIcon,
} from "@primer/octicons-react";
import type { ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";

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
import { useGateResult } from "@/features/projects/api/useGateResult";
import { projectErrorMessageKey } from "@/features/projects/lib/projectErrorMessage";
import type { GateResultResponse } from "@/features/projects/api/projectDetailApi";
import { cn } from "@/lib/utils";

/**
 * GateResultCard — v2.1 UI gap #1.
 *
 * Surfaces the build-blocking policy-gate verdict the CI pipeline computes,
 * evaluated against the project's most recent successful scan. Sits on the
 * Overview tab next to the risk gauge / distributions.
 *
 * The verdict pairs a color with an icon and a localized label so color is
 * never the only signal (CLAUDE.md "디자인 시스템" + accessibility rule):
 *   - pass → emerald `success` badge + ShieldCheckIcon
 *   - fail → red destructive badge + ShieldXIcon
 *
 * When the project has never had a successful scan the backend returns
 * `gate: "pass"` with `scan_id: null`; we render that as a neutral
 * "no scan yet" state instead of a misleading green pass.
 *
 * Loading = skeleton (no spinner); errors surface the RFC 7807 title/detail.
 */

export interface GateResultCardProps {
  projectId: string;
  /**
   * Pinned snapshot scan id (feature #28). When set, the gate verdict is
   * evaluated against that historical scan. Omit → latest succeeded scan.
   */
  scanId?: string;
}

export function GateResultCard({ projectId, scanId }: GateResultCardProps) {
  const { t } = useTranslation("project_detail");
  const query = useGateResult(projectId, scanId);

  if (query.isLoading) {
    return (
      <Card data-testid="gate-card-loading">
        <CardHeader>
          <CardTitle className="text-base">
            {t("overview.gate_card.title", { defaultValue: "Build gate" })}
          </CardTitle>
          <CardDescription>
            {t("overview.gate_card.subtitle", {
              defaultValue:
                "Build-blocking verdict from the latest successful scan.",
            })}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Skeleton className="h-7 w-24" />
          <Skeleton className="h-4 w-3/4" />
          <Skeleton className="h-12 w-full" />
        </CardContent>
      </Card>
    );
  }

  if (query.isError) {
    // BUG-002: map the RFC 7807 problem to a localized key instead of
    // rendering the backend's English `title`/`detail` (which leaked into the
    // KO locale). The structured count-based reason below covers the success
    // path; this covers the load-failure path.
    const title = t("overview.gate_card.error_title", {
      defaultValue: "Could not load the build gate",
    });
    const detail = t(
      projectErrorMessageKey(query.error, "overview.gate_card.errors"),
      { defaultValue: "Please try again." },
    );
    return (
      <Card data-testid="gate-card-error-wrap">
        <CardHeader>
          <CardTitle className="text-base">
            {t("overview.gate_card.title", { defaultValue: "Build gate" })}
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Alert variant="destructive" data-testid="gate-card-error">
            <AlertDescription>
              <div className="font-semibold">{title}</div>
              <div className="text-sm">{detail}</div>
            </AlertDescription>
          </Alert>
        </CardContent>
      </Card>
    );
  }

  const data = query.data;
  if (!data) return null;

  // No successful scan yet → backend convention is gate=pass / scan_id=null.
  // Render a neutral "nothing to gate on" state so we never imply a real pass.
  const noScan = data.scan_id == null;
  const passed = data.gate === "pass";
  // Only the two empty outcomes draw anything; an ordinary scan, an unknown
  // outcome (null) and a portal too old to send the field draw nothing.
  // On a failed gate the reason list already names every positive count
  // that blocked the build, so the matching tile below would repeat it. The
  // tiles that remain on a failure are the axes that held (a zero) and the
  // ones the reason list does not model.
  const listedAsReason = (count: number) => !passed && count > 0;
  const emptyOutcome =
    data.component_outcome === "empty_with_manifests" ||
    data.component_outcome === "empty_no_manifests"
      ? data.component_outcome
      : null;

  return (
    <Card
      data-testid="gate-card"
      data-gate={noScan ? "none" : data.gate}
    >
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="text-base">
            {t("overview.gate_card.title", { defaultValue: "Build gate" })}
          </CardTitle>
          {noScan ? (
            <Badge tone="info" data-testid="gate-badge-none">
              {t("overview.gate_card.no_scan_badge", {
                defaultValue: "No scan yet",
              })}
            </Badge>
          ) : passed ? (
            <Badge
              tone="success"
              className="gap-1.5"
              data-testid="gate-badge-pass"
            >
              <ShieldCheckIcon size={12} />
              {t("overview.gate_card.pass", { defaultValue: "Pass" })}
            </Badge>
          ) : (
            <Badge
              variant="destructive"
              className="gap-1.5"
              data-testid="gate-badge-fail"
            >
              <ShieldXIcon size={12} />
              {t("overview.gate_card.fail", { defaultValue: "Fail" })}
            </Badge>
          )}
        </div>
        <CardDescription>
          {t("overview.gate_card.subtitle", {
            defaultValue:
              "Build-blocking verdict from the latest successful scan.",
          })}
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-3">
        {noScan ? (
          <p
            className="text-sm text-muted-foreground"
            data-testid="gate-no-scan"
          >
            {t("overview.gate_card.no_scan_detail", {
              defaultValue:
                "Run a successful scan to evaluate the build gate.",
            })}
          </p>
        ) : (
          <>
            {!passed ? (
              <GateFailReason data={data} />
            ) : null}
            {emptyOutcome ? (
              /* The scan produced no components, so every count below is 0
                 for that reason. Display only: whether this fails the build
                 is the incomplete-scan axis's call, already in the verdict. */
              <Alert
                className="border-status-warning-border bg-status-warning-subtle text-status-warning-foreground"
                data-testid="gate-empty-scan"
                data-outcome={emptyOutcome}
              >
                <AlertIcon size={16} />
                <AlertDescription className="text-sm">
                  {t(`overview.gate_card.empty_scan_${emptyOutcome}`)}
                </AlertDescription>
              </Alert>
            ) : null}
            {passed && !emptyOutcome ? (
              <p
                className="text-sm text-muted-foreground"
                data-testid="gate-pass-detail"
              >
                {t("overview.gate_card.pass_detail", {
                  defaultValue:
                    "No critical CVEs or forbidden licenses block this build.",
                })}
              </p>
            ) : null}

            <dl className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {listedAsReason(data.critical_cve_count) ? null : (
                <GateMetric
                  label={t("overview.gate_card.critical_cves", {
                    defaultValue: "Critical CVEs",
                  })}
                  value={data.critical_cve_count}
                  emphasize={data.critical_cve_count > 0}
                  testid="gate-metric-critical"
                />
              )}
              {listedAsReason(data.forbidden_license_count) ? null : (
                <GateMetric
                  label={t("overview.gate_card.forbidden_licenses", {
                    defaultValue: "Forbidden licenses",
                  })}
                  value={data.forbidden_license_count}
                  emphasize={data.forbidden_license_count > 0}
                  testid="gate-metric-forbidden"
                />
              )}
              {listedAsReason(data.malicious_component_count) ? null : data.malicious_component_count > 0 ? (
                <GateMetric
                  label={t("overview.gate_card.malicious_packages", {
                    defaultValue: "Known-malicious packages",
                  })}
                  value={data.malicious_component_count}
                  emphasize
                  testid="gate-metric-malicious"
                />
              ) : !data.malicious_scan_assessed ? (
                /* A zero nobody computed. Rendering it as a metric would make
                   an unexamined scan look like a clean one, so it says which
                   it is instead. */
                <GateNote
                  term={t("overview.gate_card.malicious_packages", {
                    defaultValue: "Known-malicious packages",
                  })}
                  testid="gate-malicious-unassessed"
                >
                  {t("overview.gate_card.malicious_unassessed")}
                </GateNote>
              ) : null}
              {data.epss_threshold != null &&
              data.epss_outcome !== "no_data" &&
              !listedAsReason(data.epss_gate_count) ? (
                <GateMetric
                  label={t("overview.gate_card.epss_findings", {
                    defaultValue: "EPSS ≥ {{threshold}}",
                    threshold: data.epss_threshold,
                  })}
                  value={data.epss_gate_count}
                  emphasize={data.epss_gate_count > 0}
                  testid="gate-metric-epss"
                />
              ) : null}
              {data.epss_threshold != null &&
              data.epss_outcome === "no_data" ? (
                /* A threshold is set and nothing on this scan carries a score,
                   so the axis judged nothing. Rendering "EPSS ≥ 0.5 · 0" here
                   would say the opposite of what happened. */
                <GateNote
                  term={t("overview.gate_card.epss_findings", {
                    defaultValue: "EPSS ≥ {{threshold}}",
                    threshold: data.epss_threshold,
                  })}
                  testid="gate-epss-no-data"
                >
                  {t("overview.gate_card.epss_no_data", {
                    defaultValue:
                      "EPSS ≥ {{threshold}} was not evaluated: no finding on this scan has an EPSS score.",
                    threshold: data.epss_threshold,
                  })}
                </GateNote>
              ) : null}
              {data.epss_threshold != null &&
              data.epss_outcome === "partial" ? (
                <GateNote
                  term={t("overview.gate_card.epss_findings", {
                    defaultValue: "EPSS ≥ {{threshold}}",
                    threshold: data.epss_threshold,
                  })}
                  testid="gate-epss-partial"
                >
                  {t("overview.gate_card.epss_partial", {
                    defaultValue:
                      "Some findings on this scan have no EPSS score, so this count is not complete.",
                  })}
                </GateNote>
              ) : null}
              {data.kev_gate_enabled && data.kev_outcome !== "no_data" ? (
                <GateMetric
                  label={t("overview.gate_card.kev_findings", {
                    defaultValue: "Known-exploited (KEV)",
                  })}
                  value={data.kev_gate_count ?? 0}
                  emphasize={(data.kev_gate_count ?? 0) > 0}
                  testid="gate-metric-kev"
                />
              ) : null}
              {data.kev_gate_enabled && data.kev_outcome === "no_data" ? (
                /* Same reasoning as the EPSS branch above: the catalog never
                   synced, so a "0" here would report an all-clear for
                   something nobody checked. */
                <GateNote
                  term={t("overview.gate_card.kev_findings", {
                    defaultValue: "Known-exploited (KEV)",
                  })}
                  testid="gate-kev-no-data"
                >
                  {t("overview.gate_card.kev_no_data", {
                    defaultValue:
                      "Known-exploited was not evaluated: the KEV catalog has never synced on this portal.",
                  })}
                </GateNote>
              ) : null}
              {data.kev_gate_enabled && data.kev_outcome === "partial" ? (
                <GateNote
                  term={t("overview.gate_card.kev_findings", {
                    defaultValue: "Known-exploited (KEV)",
                  })}
                  testid="gate-kev-partial"
                >
                  {t("overview.gate_card.kev_partial", {
                    defaultValue:
                      "Some findings were discovered since the last KEV sync, so this count is not complete.",
                  })}
                </GateNote>
              ) : null}
              {data.eol_gate_enabled && data.eol_outcome !== "no_data" ? (
                <GateMetric
                  label={t("overview.gate_card.eol_findings", {
                    defaultValue: "Past end of life",
                  })}
                  value={data.eol_gate_count ?? 0}
                  emphasize={(data.eol_gate_count ?? 0) > 0}
                  testid="gate-metric-eol"
                />
              ) : null}
              {data.eol_gate_enabled && data.eol_outcome === "no_data" ? (
                <GateNote
                  term={t("overview.gate_card.eol_findings", {
                    defaultValue: "Past end of life",
                  })}
                  testid="gate-eol-no-data"
                >
                  {t("overview.gate_card.eol_no_data", {
                    defaultValue:
                      "End of life was not evaluated: no component on this scan has been checked against the lifecycle catalog.",
                  })}
                </GateNote>
              ) : null}
              {data.eol_gate_enabled && data.eol_outcome === "partial" ? (
                <GateNote
                  term={t("overview.gate_card.eol_findings", {
                    defaultValue: "Past end of life",
                  })}
                  testid="gate-eol-partial"
                >
                  {t("overview.gate_card.eol_partial", {
                    defaultValue:
                      "Some components are not covered by the lifecycle catalog, so this count is not complete.",
                  })}
                </GateNote>
              ) : null}
              {data.incomplete_scan_gate_enabled &&
              (data.incomplete_scan_outcome === "incomplete" ||
                data.incomplete_scan_outcome === "unknown") ? (
                <GateNote
                  term={t("overview.gate_card.incomplete_scan_term")}
                  testid="gate-incomplete-scan"
                  outcome={data.incomplete_scan_outcome}
                >
                  {t(
                    `overview.gate_card.incomplete_scan_${data.incomplete_scan_outcome}`,
                  )}
                </GateNote>
              ) : null}
            </dl>
          </>
        )}
      </CardContent>
    </Card>
  );
}

/**
 * GateFailReason — BUG-002.
 *
 * Composes a localized failure reason from the gate's structured counts
 * instead of rendering the backend's English `data.reason`. Each count > 0
 * contributes one ICU-pluralized clause (so KO renders Korean and EN renders
 * English). When no count is positive (e.g. a forward-compat fail reason the
 * frontend doesn't model yet) we fall back to a generic localized message and
 * still surface the metric grid below.
 */
function GateFailReason({ data }: { data: GateResultResponse }) {
  const { t } = useTranslation("project_detail");

  // Only the count carries the risk colour; the sentence around it stays in
  // the body colour so the card does not read as one block of red text.
  const countSlot = (
    <span className="font-mono font-semibold tabular-nums text-risk-critical-foreground" />
  );
  const clauses: { key: string; node: ReactNode }[] = [];
  function countClause(
    key: string,
    count: number,
    extra: Record<string, unknown> = {},
  ) {
    clauses.push({
      key,
      node: (
        <Trans
          t={t}
          i18nKey={`overview.gate_card.reason.${key}`}
          values={{ count, ...extra }}
          count={count}
          components={{ count: countSlot }}
        />
      ),
    });
  }

  // Malicious first, ahead of the CVE clause, the same order the Overview
  // chip uses. A CVE is a defect to schedule; this is an attack already in
  // the build, and the instruction it carries (remove, rotate credentials)
  // is not the one the other clauses imply.
  if (data.malicious_component_count > 0) {
    countClause("malicious", data.malicious_component_count);
  }
  if (data.critical_cve_count > 0) {
    countClause("critical_cve", data.critical_cve_count);
  }
  if (data.forbidden_license_count > 0) {
    countClause("forbidden_license", data.forbidden_license_count);
  }
  if (data.epss_threshold != null && data.epss_gate_count > 0) {
    countClause("epss", data.epss_gate_count, {
      threshold: data.epss_threshold,
    });
  }

  if (
    data.incomplete_scan_gate_enabled &&
    (data.incomplete_scan_outcome === "incomplete" ||
      (data.incomplete_scan_outcome === "unknown" &&
        data.incomplete_scan_on_unknown === "block"))
  ) {
    clauses.push({
      key: "incomplete_scan",
      node: t(
        `overview.gate_card.reason.incomplete_scan_${data.incomplete_scan_outcome}`,
      ),
    });
  }

  return (
    <div
      className="text-sm text-foreground"
      data-testid="gate-reason"
      data-reason-clauses={clauses.length}
      aria-live="polite"
    >
      {clauses.length > 0 ? (
        <>
          <p className="text-muted-foreground">
            {t("overview.gate_card.reason.intro")}
          </p>
          <ul className="mt-1 ml-4 list-disc space-y-0.5">
            {clauses.map((clause) => (
              <li key={clause.key} data-clause={clause.key}>
                {clause.node}
              </li>
            ))}
          </ul>
        </>
      ) : (
        <p>{t("overview.gate_card.reason.fallback")}</p>
      )}
    </div>
  );
}

interface GateMetricProps {
  label: string;
  value: number;
  emphasize: boolean;
  testid: string;
}

/**
 * A line in the metrics list that explains instead of counting. It is still a
 * term and its description, so the list stays a valid `<dl>`; the term is for
 * screen readers, since the sentence already names the axis on screen.
 */
function GateNote({
  term,
  testid,
  outcome,
  children,
}: {
  term: string;
  testid: string;
  outcome?: string;
  children: ReactNode;
}) {
  return (
    <div
      className="text-xs text-muted-foreground"
      data-testid={testid}
      data-outcome={outcome}
    >
      <dt className="sr-only">{term}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function GateMetric({ label, value, emphasize, testid }: GateMetricProps) {
  return (
    <div
      className="rounded-md border bg-muted/40 px-3 py-2"
      data-testid={testid}
      data-value={value}
    >
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "mt-0.5 font-mono text-lg font-semibold tabular-nums",
          emphasize ? "text-risk-critical-foreground" : "text-foreground",
        )}
      >
        {value}
      </dd>
    </div>
  );
}
