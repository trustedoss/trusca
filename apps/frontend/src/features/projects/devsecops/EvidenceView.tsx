// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Skeleton } from "@/components/primer/Skeleton";
import { useProjectEvidence } from "@/features/devsecops/api";
import {
  EvidenceItemsTable,
  EvidenceNoticeBanner,
  OtherChecks,
} from "@/features/devsecops/EvidenceItems";
import { LoadError } from "@/features/devsecops/LoadError";

/**
 * The evidence view of the DevSecOps tab: each ISO/IEC 18974 item for this
 * project, with links to the tabs that hold its records.
 */
export function EvidenceView({ projectId }: { projectId: string }) {
  const { t } = useTranslation("devsecops");
  const query = useProjectEvidence(projectId);
  const evidence = query.data;

  if (query.isPending) {
    return (
      <div className="space-y-2" aria-busy="true" data-testid="devsecops-evidence-loading">
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-96 w-full" />
      </div>
    );
  }
  if (query.isError || !evidence) {
    return (
      <LoadError
        error={query.error}
        action="evidence.load_failed"
        onRetry={() => void query.refetch()}
        testId="devsecops-evidence-error"
      />
    );
  }
  const records = evidence.records;
  return (
    <div className="space-y-4" data-testid="devsecops-evidence">
      <EvidenceNoticeBanner notice={evidence.notice} />
      <dl
        className="grid gap-x-6 gap-y-1 rounded-md border bg-card px-4 py-3 text-xs sm:grid-cols-2 xl:grid-cols-4"
        data-testid="devsecops-evidence-records"
      >
        <div>
          <dt className="text-muted-foreground">{t("evidence.records.schedule")}</dt>
          <dd>
            {records.schedule_active
              ? t("evidence.records.schedule_on")
              : t("evidence.records.schedule_off")}
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("evidence.records.releases")}</dt>
          <dd className="tabular-nums">
            {t("evidence.records.release_count", {
              count: records.release_snapshot_count,
            })}
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("evidence.records.rematched")}</dt>
          <dd>
            {records.last_rematched_at ? (
              <RelativeTime value={records.last_rematched_at} display="absolute" />
            ) : (
              t("evidence.records.never")
            )}
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("evidence.records.analyzed")}</dt>
          <dd>
            {records.last_analyzed_at ? (
              <RelativeTime value={records.last_analyzed_at} display="absolute" />
            ) : (
              t("evidence.records.never")
            )}
          </dd>
        </div>
      </dl>
      <EvidenceItemsTable mode="project" items={evidence.items} projectId={projectId} />
      <OtherChecks mode="project" checks={evidence.other_checks} />
    </div>
  );
}
