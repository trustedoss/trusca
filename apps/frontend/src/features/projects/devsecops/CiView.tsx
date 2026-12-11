// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Notice } from "@/components/primer/Notice";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import { CopyButton } from "@/components/primer/copy-button";
import { StatusPill } from "@/components/primer/status-pill";
import { displayApiBase } from "@/lib/apiBase";

import {
  useRuns,
  useUploadKeys,
  type SecuritySummary,
  type UploadKey,
} from "./api";
import { BaselineKeys } from "./BaselineKeys";
import { OutcomeLabel, ProcessingLabel } from "./labels";
import {
  CI_SYSTEMS,
  UPLOAD_EXAMPLES,
  type CiSystem,
} from "./uploadExamples";

/** A designated key this close to expiry is called out. */
const EXPIRY_WARNING_DAYS = 14;

function expiresSoon(key: UploadKey): boolean {
  return (
    key.expires_at != null &&
    new Date(key.expires_at).getTime() - Date.now() <
      EXPIRY_WARNING_DAYS * 86_400_000
  );
}

export function CiView({
  projectId,
  summary,
  defaultBranch,
  canSeeKeys,
  canManage,
}: {
  projectId: string;
  summary: SecuritySummary;
  defaultBranch: string | null;
  canSeeKeys: boolean;
  canManage: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const keys = useUploadKeys(projectId, canSeeKeys);
  const [system, setSystem] = useState<CiSystem>("github");
  const apiBase = displayApiBase() || window.location.origin;
  const values: [string, string | null][] = [
    ["TRUSTEDOSS_API_URL", apiBase],
    ["TRUSTEDOSS_PROJECT_ID", projectId],
    ["TRUSTEDOSS_API_KEY", null],
  ];

  const expiring = (keys.data?.items ?? []).filter(
    (k) => k.baseline_check_types.length > 0 && expiresSoon(k),
  );
  const offBranch = summary.gates.filter(
    (gate) =>
      defaultBranch != null &&
      gate.baseline_units.some((u) => u.ref != null && u.ref !== defaultBranch),
  );
  const noRuleList = summary.gates.filter(
    (gate) => gate.last_run?.rules_listing === "absent",
  );
  const units = summary.gates.flatMap((gate) =>
    gate.baseline_units.map((unit) => ({ ...unit, check: gate.check_type })),
  );

  return (
    <div className="space-y-4" data-testid="devsecops-ci">
      {expiring.map((key) => (
        <Notice tone="warning" key={key.id} data-testid="devsecops-warning-expiry">
          {t("ci.warn_expiry", { key: key.name })}
        </Notice>
      ))}
      {offBranch.map((gate) => (
        <Notice
          tone="warning"
          key={gate.check_type}
          data-testid="devsecops-warning-branch"
        >
          {t("ci.warn_branch", {
            check: t(`check.${gate.check_type}`),
            branch: defaultBranch,
          })}
        </Notice>
      ))}
      {summary.gates.flatMap((gate) =>
        gate.baseline_unit_warnings.map((warning) => (
          <Notice
            tone="warning"
            key={`${gate.check_type}-${warning}`}
            data-testid="devsecops-warning-targets"
          >
            {t(`ci.warn_${warning}`, {
              check: t(`check.${gate.check_type}`),
              total: gate.baseline_unit_count,
            })}
          </Notice>
        )),
      )}
      {noRuleList.map((gate) => (
        <Notice tone="warning" key={gate.check_type}>
          {t("ci.warn_rules", { check: t(`check.${gate.check_type}`) })}
        </Notice>
      ))}

      <section className="space-y-2 rounded-md border bg-card p-4">
        <h3 className="text-sm font-semibold">{t("ci.values")}</h3>
        <dl className="space-y-1 text-sm">
          {values.map(([name, value]) => (
            <div key={name} className="flex flex-wrap items-center gap-2">
              <dt className="w-56 shrink-0 font-mono text-xs">{name}</dt>
              <dd className="flex min-w-0 items-center gap-1">
                {value == null ? (
                  <Link to="/integrations" className="text-brand underline">
                    {t("ci.key_from_integrations")}
                  </Link>
                ) : (
                  <>
                    <code
                      className="break-all font-mono text-xs"
                      data-testid={`devsecops-value-${name}`}
                    >
                      {value}
                    </code>
                    <CopyButton value={value} label={name} />
                  </>
                )}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      {canSeeKeys ? (
        <section className="space-y-2 rounded-md border bg-card p-4">
          <h3 className="text-sm font-semibold">{t("keys.title")}</h3>
          <p className="text-xs text-muted-foreground">
            {t("keys.rejection_help")}{" "}
            <Link to="/integrations" className="text-brand underline">
              {t("keys.manage")}
            </Link>
          </p>
          {keys.isLoading ? <Skeleton className="h-20 w-full" /> : null}
          {keys.isError ? <Notice tone="error">{t("load_failed")}</Notice> : null}
          {keys.data && keys.data.items.length === 0 ? (
            <p className="text-sm">{t("keys.empty")}</p>
          ) : null}
          {keys.data?.truncated ? <Notice>{t("keys.truncated")}</Notice> : null}
          {keys.data && keys.data.items.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-xs" data-testid="devsecops-keys">
                <caption className="sr-only">{t("keys.title")}</caption>
                <thead>
                  <tr className="border-b text-left font-semibold text-muted-foreground">
                    {["name", "scope", "can_upload", "baseline", "expires", "rejections"].map(
                      (column) => (
                        <th key={column} scope="col" className="px-2 py-2">
                          {t(`keys.${column}`)}
                        </th>
                      ),
                    )}
                  </tr>
                </thead>
                <tbody>
                  {keys.data.items.map((key) => (
                    <tr
                      key={key.id}
                      className="border-b align-top last:border-0"
                      data-testid="devsecops-key"
                      data-key-prefix={key.key_prefix}
                    >
                      <th scope="row" className="px-2 py-2 text-left font-medium">
                        {key.name}
                        <span className="block font-mono font-normal text-muted-foreground">
                          {key.key_prefix}…
                        </span>
                      </th>
                      <td className="px-2 py-2">
                        {t(`keys.scope_${key.scope}`)}
                        <span className="block text-muted-foreground">
                          {t(`keys.${key.permission_breadth}`)}
                        </span>
                      </td>
                      <td className="px-2 py-2">
                        <StatusPill tone={key.can_upload ? "success" : "neutral"}>
                          {t(key.can_upload ? "keys.yes" : "keys.no")}
                        </StatusPill>
                      </td>
                      <td className="px-2 py-2">
                        {key.baseline_check_types
                          .map((type) => t(`check.${type}`))
                          .join(", ")}
                      </td>
                      <td className="px-2 py-2">
                        {key.expires_at ? (
                          <RelativeTime value={key.expires_at} display="absolute" />
                        ) : (
                          t("keys.never_expires")
                        )}
                      </td>
                      <td className="px-2 py-2" data-testid="devsecops-key-rejections">
                        {key.rejections_24h.map((r) => (
                          <span
                            key={`${r.status_code}-${r.problem_type}`}
                            className="block"
                          >
                            <span className="font-mono">
                              {r.status_code} {r.problem_type.split("/").pop()}
                            </span>{" "}
                            {t("keys.times", { count: r.count })}
                          </span>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : (
        <Notice data-testid="devsecops-keys-hidden">{t("keys.hidden")}</Notice>
      )}

      {canSeeKeys ? (
        <BaselineKeys
          projectId={projectId}
          keys={keys.data?.items ?? []}
          canManage={canManage}
        />
      ) : null}

      <section className="space-y-2 rounded-md border bg-card p-4">
        <h3 className="text-sm font-semibold">{t("ci.example")}</h3>
        <p className="text-xs text-muted-foreground">{t("ci.example_note")}</p>
        <SegmentedControl
          aria-label={t("ci.example")}
          size="small"
          value={system}
          onChange={setSystem}
          options={CI_SYSTEMS.map((name) => ({
            value: name,
            label: t(`ci.system.${name}`),
          }))}
        />
        <div className="flex items-start gap-2">
          <pre
            className="min-w-0 flex-1 overflow-x-auto rounded bg-muted p-3 font-mono text-xs"
            tabIndex={0}
          >
            {UPLOAD_EXAMPLES[system]}
          </pre>
          <CopyButton value={UPLOAD_EXAMPLES[system]} label={t("ci.example")} />
        </div>
      </section>

      {units.length > 0 ? (
        <section className="space-y-2 rounded-md border bg-card p-4">
          <h3 className="text-sm font-semibold">{t("ci.units")}</h3>
          <ul className="space-y-1" data-testid="devsecops-units">
            {units.map((unit) => (
              <li key={unit.run_id} className="flex flex-wrap gap-2 text-xs">
                <span className="font-medium">{t(`check.${unit.check}`)}</span>
                <span className="font-mono">{unit.tool_family}</span>
                {unit.scan_target ? (
                  <span className="break-all font-mono">{unit.scan_target}</span>
                ) : null}
                {unit.ref ? <span className="font-mono">{unit.ref}</span> : null}
                {unit.commit_sha ? (
                  <span className="font-mono">{unit.commit_sha.slice(0, 8)}</span>
                ) : null}
                <RelativeTime value={unit.received_at} display="absolute" />
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <RecentUploads projectId={projectId} />
    </div>
  );
}

function RecentUploads({ projectId }: { projectId: string }) {
  const { t } = useTranslation("devsecops");
  const runs = useRuns(projectId, { limit: 20 });
  return (
    <section className="space-y-2 rounded-md border bg-card p-4">
      <h3 className="text-sm font-semibold">{t("uploads.title")}</h3>
      <p className="text-xs text-muted-foreground">{t("uploads.note")}</p>
      {runs.isLoading ? <Skeleton className="h-20 w-full" /> : null}
      {runs.isError ? <Notice tone="error">{t("load_failed")}</Notice> : null}
      {runs.data && runs.data.items.length === 0 ? (
        <p className="text-sm" data-testid="devsecops-uploads-empty">
          {t("uploads.empty")}
        </p>
      ) : null}
      {runs.data && runs.data.items.length > 0 ? (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-xs" data-testid="devsecops-uploads">
            <caption className="sr-only">{t("uploads.title")}</caption>
            <thead>
              <tr className="border-b text-left font-semibold text-muted-foreground">
                {["received", "check", "tool", "processing", "outcome", "evidence"].map(
                  (column) => (
                    <th key={column} scope="col" className="px-2 py-2">
                      {t(`uploads.${column}`)}
                    </th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {runs.data.items.map((run) => (
                <tr
                  key={run.run_id}
                  className="border-b align-top last:border-0"
                  data-testid="devsecops-upload"
                  data-run-id={run.run_id}
                >
                  <td className="px-2 py-2">
                    <RelativeTime value={run.received_at} display="absolute" />
                  </td>
                  <td className="px-2 py-2">{t(`check.${run.check_type}`)}</td>
                  <td className="px-2 py-2 font-mono">
                    {run.source === "self_scan"
                      ? t("source.self_scan")
                      : (run.tool_name ?? "")}
                  </td>
                  <td className="px-2 py-2">
                    <ProcessingLabel status={run.processing_status} />
                    {run.processing_error ? (
                      <span className="block break-all">{run.processing_error}</span>
                    ) : null}
                  </td>
                  <td className="px-2 py-2">
                    <OutcomeLabel outcome={run.reported_outcome} />
                  </td>
                  <td className="px-2 py-2" data-testid="devsecops-upload-evidence">
                    {run.baseline_eligible == null
                      ? t("uploads.undecided")
                      : t(run.baseline_eligible ? "uploads.yes" : "uploads.no")}
                    {run.baseline_ineligible_reasons.map((reason) => (
                      <span key={reason} className="block text-muted-foreground">
                        {t(`reason.${reason}`, { defaultValue: reason })}
                      </span>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}
