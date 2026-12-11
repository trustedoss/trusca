// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { cn } from "@/lib/utils";

import { useSecuritySummary, type Maturity } from "./api";

/** Level 4 has no rule yet, so the meter's last segment is never filled. */
const SEGMENTS = [1, 2, 3, 4] as const;

function MaturityContent({ maturity }: { maturity: Maturity }) {
  const { t, i18n } = useTranslation("devsecops");
  const list = new Intl.ListFormat(i18n.resolvedLanguage, {
    type: "unit",
    style: "short",
  });
  const names = (types: string[]) =>
    list.format(types.map((type) => t(`check.${type}`)));
  return (
    <>
      <span aria-hidden className="flex gap-1">
        {SEGMENTS.map((segment) => (
          <span
            key={segment}
            className={cn(
              "h-2 w-6 rounded-sm",
              segment <= maturity.level ? "bg-brand" : "bg-muted",
            )}
          />
        ))}
      </span>
      <span className="font-semibold" data-testid="devsecops-maturity-level">
        {t(`maturity.level_${maturity.level}`)}
        {maturity.not_applicable_in_level.length > 0
          ? ` ${t("maturity.with_not_applicable", {
              count: maturity.not_applicable_in_level.length,
            })}`
          : null}
      </span>
      <span
        className="text-muted-foreground"
        data-testid="devsecops-maturity-next"
      >
        {maturity.next_level_decided
          ? t("maturity.missing", {
              level: maturity.level + 1,
              checks: names(maturity.missing_for_next_level),
            })
          : t("maturity.next_pending")}
      </span>
    </>
  );
}

export function MaturityBand({ maturity }: { maturity: Maturity }) {
  const { t } = useTranslation("devsecops");
  return (
    <section
      aria-label={t("maturity.title")}
      className="flex flex-wrap items-center gap-3 rounded-md border bg-card px-4 py-3 text-sm"
      data-testid="devsecops-maturity"
    >
      <MaturityContent maturity={maturity} />
    </section>
  );
}

/**
 * The same band on the Overview tab, with a way into the tab. It renders
 * nothing while loading or on failure: Overview does not depend on it.
 */
export function OverviewMaturityBand({ projectId }: { projectId: string }) {
  const { t } = useTranslation("devsecops");
  const summary = useSecuritySummary(projectId);
  if (!summary.data) return null;
  return (
    <section
      aria-label={t("maturity.title")}
      className="flex flex-wrap items-center gap-3 rounded-md border bg-card px-4 py-3 text-sm"
      data-testid="overview-devsecops-maturity"
    >
      <MaturityContent maturity={summary.data.maturity} />
      <Link
        to={{ search: "?tab=devsecops" }}
        className="ml-auto text-brand hover:underline focus-visible:underline"
      >
        {t("maturity.open_tab")}
      </Link>
    </section>
  );
}
