// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/devsecops/evidence`: for each ISO/IEC 18974 item, how many of the
 * visible projects have records in the portal. A map of records, not a
 * verdict; the notice above the table says so.
 */
import { useTranslation } from "react-i18next";

import { Skeleton } from "@/components/primer/Skeleton";
import { useDocumentTitle } from "@/hooks/useDocumentTitle";

import { useOrganizationEvidence } from "./api";
import { DevSecOpsLayout } from "./DevSecOpsLayout";
import { EvidenceItemsTable, EvidenceNoticeBanner, OtherChecks } from "./EvidenceItems";
import { EvidenceStateLabel } from "./labels";
import { LoadError } from "./LoadError";
import { EVIDENCE_STATES } from "./vocabulary";

export function EvidencePage() {
  const { t } = useTranslation("devsecops");
  useDocumentTitle(t("evidence.title"));
  const query = useOrganizationEvidence();
  const evidence = query.data;

  let body;
  if (query.isPending) {
    body = (
      <div className="space-y-4" aria-busy="true" data-testid="evidence-page-loading">
        <Skeleton className="h-12 w-full" />
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((index) => (
            <Skeleton key={index} className="h-20" />
          ))}
        </div>
        <Skeleton className="h-96 w-full" />
      </div>
    );
  } else if (query.isError || !evidence) {
    // Without the catalog there is nothing honest to draw: no state is
    // guessed for an item the screen could not read.
    body = (
      <LoadError
        error={query.error}
        action="evidence.load_failed"
        onRetry={() => void query.refetch()}
        testId="evidence-page-error"
      />
    );
  } else {
    body = (
      <>
        <EvidenceNoticeBanner notice={evidence.notice} />
        <p className="text-xs text-muted-foreground" data-testid="evidence-page-scope">
          {t("evidence.scope", {
            count: evidence.project_count,
            version: evidence.catalog_version,
          })}
        </p>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {EVIDENCE_STATES.map((state) => (
            <div
              key={state}
              className="rounded-md border bg-card px-4 py-3"
              data-testid={`evidence-total-${state}`}
            >
              <EvidenceStateLabel state={state} />
              <p className="mt-2 text-2xl font-semibold tabular-nums">
                {t("evidence.items_count", { count: evidence.state_totals[state] })}
              </p>
            </div>
          ))}
        </div>
        <EvidenceItemsTable mode="organization" items={evidence.items} />
        <OtherChecks mode="organization" checks={evidence.other_checks} />
      </>
    );
  }

  return (
    <DevSecOpsLayout testId="evidence-page">
      {body}
    </DevSecOpsLayout>
  );
}
