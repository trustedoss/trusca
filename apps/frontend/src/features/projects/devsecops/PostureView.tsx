// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  ChevronDownIcon,
  ChevronRightIcon,
  LinkExternalIcon,
} from "@primer/octicons-react";
import { Fragment, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { IconButton } from "@/components/primer/IconButton";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";
import { cn } from "@/lib/utils";

import {
  isProcessing,
  useRuleCounts,
  useRuns,
  useSetApplicability,
  type GateSummary,
  type SecurityCheckRun,
  type SecuritySummary,
} from "./api";
import { GateStateLabel, OutcomeLabel, ProcessingLabel } from "./labels";
import { MaturityBand } from "./MaturityBand";
import { ReasonDialog } from "./ReasonDialog";
import {
  ALWAYS_APPLICABLE,
  PIPELINE_STAGES,
  RECOMMENDED_STAGES,
  runsByStage,
  type CheckType,
} from "./vocabulary";

const SEVERITY_COLUMNS = ["critical", "high", "medium", "low"] as const;
const SEVERITIES = [...SEVERITY_COLUMNS, "info", "unknown"] as const;
const COLUMN_COUNT = 13;

function sampleUrl(language: string | undefined): string {
  const locale = language?.startsWith("ko") ? "" : "en/";
  return `https://trustedoss.github.io/${locale}devsecops/pipeline-design`;
}

export function PostureView({
  projectId,
  summary,
  canManage,
}: {
  projectId: string;
  summary: SecuritySummary;
  canManage: boolean;
}) {
  const { t, i18n } = useTranslation("devsecops");
  const [expanded, setExpanded] = useState<CheckType | null>(null);
  const [target, setTarget] = useState<GateSummary | null>(null);
  const applicability = useSetApplicability(projectId);
  const processing = summary.gates.some((g) => isProcessing(g.last_run));
  const noRuns = summary.gates.every((g) => g.last_run == null);
  const declared = summary.gates.filter((g) => g.not_applicable != null);

  function closeDialog() {
    setTarget(null);
    applicability.reset();
  }

  return (
    <div className="space-y-4" data-testid="devsecops-posture">
      <p className="text-xs text-muted-foreground">{t("reported_note")}</p>
      <MaturityBand maturity={summary.maturity} />
      {processing ? (
        <Notice data-testid="devsecops-processing">{t("processing_note")}</Notice>
      ) : null}
      {noRuns ? (
        <Notice data-testid="devsecops-no-runs">
          {t("no_runs.text")}{" "}
          <Link to={{ search: "?tab=devsecops&view=ci" }} className="underline">
            {t("no_runs.ci")}
          </Link>{" "}
          <a
            href={sampleUrl(i18n.resolvedLanguage)}
            target="_blank"
            rel="noreferrer"
            className="underline"
          >
            {t("no_runs.sample")}
          </a>
        </Notice>
      ) : null}

      <div className="overflow-x-auto rounded-md border bg-card">
        <table
          className="w-full min-w-[1040px] text-sm"
          data-testid="devsecops-gates"
        >
          <caption className="sr-only">{t("table.caption")}</caption>
          <thead>
            <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
              <th scope="col" className="w-10 px-2 py-2">
                <span className="sr-only">{t("table.expand")}</span>
              </th>
              {["check", "tool", "state", "last_run", "trigger", "outcome"].map(
                (column) => (
                  <th key={column} scope="col" className="px-2 py-2">
                    {t(`table.${column}`)}
                  </th>
                ),
              )}
              {SEVERITY_COLUMNS.map((severity) => (
                <th key={severity} scope="col" className="px-2 py-2 text-right">
                  {t(`project_detail:severity.${severity}`)}
                </th>
              ))}
              <th scope="col" className="px-2 py-2 text-right">
                {t("table.runs_30d")}
              </th>
              <th scope="col" className="px-2 py-2">
                {t("table.baseline_key")}
              </th>
            </tr>
          </thead>
          <tbody>
            {summary.gates.map((gate) => (
              <Fragment key={gate.check_type}>
                <GateRow
                  gate={gate}
                  open={expanded === gate.check_type}
                  onToggle={() =>
                    setExpanded((current) =>
                      current === gate.check_type ? null : gate.check_type,
                    )
                  }
                />
                {expanded === gate.check_type ? (
                  <tr className="border-b bg-muted/40">
                    <td colSpan={COLUMN_COUNT} className="px-4 py-3">
                      <GateDetail
                        projectId={projectId}
                        gate={gate}
                        canManage={canManage}
                        onDeclare={() => setTarget(gate)}
                      />
                    </td>
                  </tr>
                ) : null}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>

      <StageMatrix gates={summary.gates} />

      {declared.length > 0 ? (
        <section className="rounded-md border bg-card p-4">
          <h3 className="text-sm font-semibold">{t("declared.title")}</h3>
          <ul className="mt-2 space-y-2">
            {declared.map((gate) => (
              <li
                key={gate.check_type}
                className="text-sm"
                data-testid={`devsecops-declared-${gate.check_type}`}
              >
                <span className="font-medium">
                  {t(`check.${gate.check_type}`)}
                </span>
                <span className="block break-words">
                  {gate.not_applicable?.reason}
                </span>
                <span className="text-xs text-muted-foreground">
                  {gate.not_applicable?.declared_by_display_name ??
                    t("declared.unknown_person")}{" "}
                  <RelativeTime
                    value={gate.not_applicable?.declared_at}
                    display="absolute"
                  />
                </span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {target ? (
        <ReasonDialog
          title={t(
            target.not_applicable ? "declare.withdraw_title" : "declare.title",
            { check: t(`check.${target.check_type}`) },
          )}
          description={t(
            target.not_applicable
              ? "declare.withdraw_description"
              : "declare.description",
          )}
          confirmLabel={t(
            target.not_applicable ? "declare.withdraw" : "declare.confirm",
          )}
          submitting={applicability.isPending}
          error={applicability.error}
          onClose={closeDialog}
          onConfirm={(reason) =>
            applicability.mutate(
              {
                checkType: target.check_type,
                not_applicable: target.not_applicable == null,
                reason,
              },
              { onSuccess: closeDialog },
            )
          }
        />
      ) : null}
    </div>
  );
}

function GateRow({
  gate,
  open,
  onToggle,
}: {
  gate: GateSummary;
  open: boolean;
  onToggle: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const run = gate.last_run;
  const name = t(`check.${gate.check_type}`);
  const recent = Object.values(gate.runs_30d_by_trigger).reduce(
    (sum, n) => sum + n,
    0,
  );
  // Unknown is not zero: with no run, or a check that does not apply, the
  // number cells stay empty and the state says why.
  const counted = gate.counts_basis !== "none" && gate.state !== "not_applicable";
  return (
    <tr
      className="border-b align-top"
      data-testid={`devsecops-gate-${gate.check_type}`}
      data-state={gate.state}
    >
      <td className="px-2 py-1.5">
        <IconButton
          icon={open ? ChevronDownIcon : ChevronRightIcon}
          aria-label={t("table.details_for", { check: name })}
          aria-expanded={open}
          size="small"
          variant="invisible"
          onClick={onToggle}
          data-testid={`devsecops-expand-${gate.check_type}`}
        />
      </td>
      <th scope="row" className="px-2 py-2.5 text-left font-medium">
        {name}
      </th>
      <td className="px-2 py-2.5 font-mono text-xs">
        {/* `tool_name` is the newest upload that names a tool, so it must not
            stand next to a last run that was the portal's own scan. */}
        {run?.source === "self_scan"
          ? t("source.self_scan")
          : gate.tool_name
            ? `${gate.tool_name} ${gate.tool_version ?? ""}`
            : gate.last_success_source === "self_scan"
              ? t("source.self_scan")
              : null}
      </td>
      <td className="px-2 py-2">
        <GateStateLabel state={gate.state} />
      </td>
      <td className="px-2 py-2.5 text-xs">
        {run ? (
          <>
            <RelativeTime value={run.received_at} />
            {run.executed_at ? (
              <span className="block text-muted-foreground">
                {t("table.reported_time")}{" "}
                <RelativeTime value={run.executed_at} display="absolute" />
              </span>
            ) : null}
          </>
        ) : null}
      </td>
      <td className="px-2 py-2.5 text-xs">
        {run ? t(`trigger.${run.trigger}`) : null}
      </td>
      <td className="px-2 py-2">
        {run ? <OutcomeLabel outcome={run.reported_outcome} /> : null}
      </td>
      {SEVERITY_COLUMNS.map((severity) => (
        <td
          key={severity}
          className={cn(
            "px-2 py-2.5 text-right tabular-nums",
            gate.counts[severity] === 0 && "text-muted-foreground",
          )}
          data-testid={`devsecops-count-${gate.check_type}-${severity}`}
        >
          {counted ? gate.counts[severity] : null}
        </td>
      ))}
      <td className="px-2 py-2.5 text-right tabular-nums">
        {run ? recent : null}
      </td>
      <td className="px-2 py-2.5 text-xs">
        {gate.baseline_key_count > 0
          ? t("table.designated", { count: gate.baseline_key_count })
          : t("table.not_designated")}
      </td>
    </tr>
  );
}

function GateDetail({
  projectId,
  gate,
  canManage,
  onDeclare,
}: {
  projectId: string;
  gate: GateSummary;
  canManage: boolean;
  onDeclare: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const runs = useRuns(projectId, { check_type: gate.check_type, limit: 5 });
  const latest = runs.data?.items.find((r) => r.processing_status === "completed");
  const rules = useRuleCounts(projectId, latest?.run_id ?? null);
  const fixed = ALWAYS_APPLICABLE.includes(gate.check_type);
  const reasonId = `devsecops-declare-reason-${gate.check_type}`;
  const blocked = fixed ? "always_applies" : canManage ? null : "role";

  return (
    <div className="space-y-3" data-testid={`devsecops-detail-${gate.check_type}`}>
      <p className="text-xs text-muted-foreground">
        {gate.counts_basis === "last_run" ? t("detail.counts_last_run") : null}
        {gate.counts_basis === "baseline_runs"
          ? t("detail.counts_baseline", { count: gate.baseline_unit_count })
          : null}
        {gate.counts_basis === "none" ? t("detail.no_runs") : null}
        {gate.counts_basis !== "none"
          ? ` ${t("project_detail:severity.info")} ${gate.counts.info}, ${t("project_detail:severity.unknown")} ${gate.counts.unknown}`
          : null}
      </p>
      {gate.check_type === "secret_detection" ? (
        <p className="text-xs text-muted-foreground">{t("detail.no_original")}</p>
      ) : null}
      {gate.check_type === "sca" || gate.check_type === "container" ? (
        <Link
          to={{ search: "?tab=vulnerabilities" }}
          className="text-sm text-brand underline"
          data-testid={`devsecops-vulnerabilities-${gate.check_type}`}
        >
          {t("detail.vulnerabilities")}
        </Link>
      ) : null}

      {runs.isLoading ? <Skeleton className="h-16 w-full" /> : null}
      {runs.isError ? <Notice tone="error">{t("load_failed")}</Notice> : null}
      {runs.data && runs.data.items.length > 0 ? (
        <div>
          <h4 className="text-xs font-semibold">{t("detail.recent_runs")}</h4>
          <ul className="mt-1 space-y-1">
            {runs.data.items.map((run) => (
              <RunLine key={run.run_id} run={run} />
            ))}
          </ul>
        </div>
      ) : null}

      {rules.data && rules.data.items.length > 0 ? (
        <div>
          <h4 className="text-xs font-semibold">
            {t("detail.rules", {
              shown: rules.data.items.length,
              total: rules.data.total,
            })}
          </h4>
          <ul className="mt-1 space-y-1">
            {rules.data.items.map((rule) => (
              <li
                key={rule.rule_id}
                className="flex flex-wrap items-center gap-2 text-xs"
              >
                <span className="break-all font-mono">{rule.rule_id}</span>
                {SEVERITIES.filter((s) => rule.counts[s] > 0).map((severity) => (
                  <span key={severity} className="inline-flex items-center gap-1">
                    <SeverityBadge severity={severity} />
                    <span className="tabular-nums">{rule.counts[severity]}</span>
                  </span>
                ))}
                {rule.suppressed_count > 0 ? (
                  <span className="text-muted-foreground">
                    {t("detail.suppressed", { count: rule.suppressed_count })}
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          size="sm"
          variant="outline"
          aria-disabled={blocked != null}
          aria-describedby={blocked ? reasonId : undefined}
          className={cn(blocked != null && "cursor-not-allowed opacity-60")}
          onClick={() => {
            if (blocked == null) onDeclare();
          }}
          data-testid={`devsecops-declare-${gate.check_type}`}
        >
          {gate.not_applicable ? t("declare.withdraw") : t("declare.open")}
        </Button>
        {blocked ? (
          <span id={reasonId} className="text-xs text-muted-foreground">
            {t(`declare.blocked_${blocked}`)}
          </span>
        ) : null}
      </div>
    </div>
  );
}

function RunLine({ run }: { run: SecurityCheckRun }) {
  const { t } = useTranslation("devsecops");
  return (
    <li
      className="flex flex-wrap items-center gap-2 text-xs"
      data-testid="devsecops-run"
      data-run-id={run.run_id}
    >
      <RelativeTime value={run.received_at} display="absolute" />
      <ProcessingLabel status={run.processing_status} />
      <OutcomeLabel outcome={run.reported_outcome} />
      <span>{t(`trigger.${run.trigger}`)}</span>
      {run.ref ? <span className="font-mono">{run.ref}</span> : null}
      {run.processing_error ? (
        <span className="break-all text-status-danger-foreground">
          {run.processing_error}
        </span>
      ) : null}
      {run.truncated ? <span>{t("detail.truncated")}</span> : null}
      {run.ci_run_url?.startsWith("https://") ? (
        <a
          href={run.ci_run_url}
          target="_blank"
          rel="noreferrer noopener"
          className="inline-flex items-center gap-1 text-brand underline"
        >
          {t("detail.ci_run")}
          <LinkExternalIcon size={12} />
        </a>
      ) : null}
    </li>
  );
}

function StageMatrix({ gates }: { gates: GateSummary[] }) {
  const { t } = useTranslation("devsecops");
  return (
    <section className="overflow-x-auto rounded-md border bg-card">
      <h3 className="px-4 pt-3 text-sm font-semibold">{t("stage.title")}</h3>
      <p className="px-4 pb-2 text-xs text-muted-foreground">{t("stage.note")}</p>
      <table className="w-full min-w-[720px] text-xs" data-testid="devsecops-stages">
        <caption className="sr-only">{t("stage.title")}</caption>
        <thead>
          <tr className="border-y text-left font-semibold text-muted-foreground">
            <th scope="col" className="px-4 py-2">
              {t("table.check")}
            </th>
            {PIPELINE_STAGES.map((stage) => (
              <th key={stage} scope="col" className="px-2 py-2">
                {t(`stage.${stage}`)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {gates.map((gate) => {
            const ran = runsByStage(gate.check_type, gate.runs_30d_by_trigger);
            return (
              <tr key={gate.check_type} className="border-b last:border-0">
                <th scope="row" className="px-4 py-2 text-left font-medium">
                  {t(`check.${gate.check_type}`)}
                </th>
                {PIPELINE_STAGES.map((stage) => {
                  const recommended =
                    RECOMMENDED_STAGES[gate.check_type].includes(stage);
                  const cell =
                    gate.state === "not_applicable"
                      ? "not_applicable"
                      : ran[stage] > 0
                        ? "ran"
                        : !recommended
                          ? "not_recommended"
                          : stage === "pre_commit"
                            ? "not_uploaded"
                            : "no_record";
                  return (
                    <td
                      key={stage}
                      className={cn(
                        "px-2 py-2",
                        cell !== "ran" && "text-muted-foreground",
                      )}
                      data-testid={`devsecops-stage-${gate.check_type}-${stage}`}
                      data-cell={cell}
                    >
                      {t(`stage.cell.${cell}`, { count: ran[stage] })}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
