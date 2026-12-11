// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";

import { Input } from "@/components/primer/Input";
import {
  DISTRIBUTION_MODELS,
  UNSET_DISTRIBUTION_MODEL,
} from "@/lib/projectConstants";
import { cn } from "@/lib/utils";

/**
 * ProjectListToolbar — Phase 2 PR #9 task 2.11.
 *
 * Inline filter row above the virtualized list (CLAUDE.md "디자인 시스템" —
 * filters appear inline at the top of lists, no modal filter dialogs). The
 * toolbar is purely controlled: it exposes the current filter values and
 * dispatches change events upward; the parent owns all filter state.
 */

/**
 * The field labels are visible from `xl`. Below it they stay as the accessible
 * name only, and each "all" option names its field ("All statuses"), so the
 * row is one line at 1024 px instead of three.
 */
const LABEL = "sr-only whitespace-nowrap text-xs font-medium text-muted-foreground xl:not-sr-only";

export type ProjectStatusFilter =
  | "all"
  | "queued"
  | "running"
  | "succeeded"
  | "failed"
  | "idle";

export type ProjectSortKey = "name" | "latest_scan" | "risk";

const STATUS_OPTIONS: ProjectStatusFilter[] = [
  "all",
  "queued",
  "running",
  "succeeded",
  "failed",
  "idle",
];

const SORT_OPTIONS: ProjectSortKey[] = ["name", "latest_scan", "risk"];

export interface ProjectListToolbarProps {
  query: string;
  onQueryChange: (value: string) => void;
  status: ProjectStatusFilter;
  onStatusChange: (value: ProjectStatusFilter) => void;
  sort: ProjectSortKey;
  onSortChange: (value: ProjectSortKey) => void;
  /** Null means no filter, which keeps every project including the unset ones. */
  distribution: string | null;
  onDistributionChange: (value: string | null) => void;
  /**
   * The teams represented in the currently loaded page, `{id, name}`. Fewer
   * than two entries means every visible row already shares one team (the
   * common case for a team-scoped Developer/Team Admin), so the control adds
   * nothing there: the toolbar renders no team filter at all rather than a
   * useless one-option dropdown.
   */
  teamOptions: { id: string; name: string }[];
  /** Null means no filter, which keeps every team's projects in. */
  team: string | null;
  onTeamChange: (value: string | null) => void;
  className?: string;
}

export function ProjectListToolbar({
  query,
  onQueryChange,
  status,
  onStatusChange,
  sort,
  onSortChange,
  distribution,
  onDistributionChange,
  teamOptions,
  team,
  onTeamChange,
  className,
}: ProjectListToolbarProps) {
  const { t } = useTranslation("projects");
  return (
    <div
      className={cn(
        // W11-B polish — Vercel-style horizontal toolbar: bg shifts to the
        // off-white canvas so the surrounding white cards visually pop, and
        // the inner spacing standardises on the 12 / 16 / 24 px scale (gap-3,
        // px-6, py-3). Inputs get `shadow-sm` so the row reads as raised.
        "flex flex-col gap-3 border-b bg-background px-6 py-3 md:flex-row md:flex-wrap md:items-center md:gap-x-3 md:gap-y-2",
        className,
      )}
      data-testid="project-list-toolbar"
    >
      <div className="min-w-[14rem] flex-1">
        <label htmlFor="project-search" className="sr-only">
          {t("toolbar.search_placeholder")}
        </label>
        <Input
          id="project-search"
          type="search"
          value={query}
          onChange={(event) => onQueryChange(event.target.value)}
          placeholder={t("toolbar.search_placeholder")}
          data-testid="project-search"
          className="h-8 shadow-sm"
        />
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <label
          htmlFor="project-sort"
          className={LABEL}
        >
          {t("toolbar.sort_label")}
        </label>
        <Select
          id="project-sort"
          value={sort}
          onChange={(event) =>
            onSortChange(event.target.value as ProjectSortKey)
          }
          data-testid="project-sort"
        >
          {SORT_OPTIONS.map((key) => (
            <option key={key} value={key}>
              {t(`toolbar.sort_by_${key}`)}
            </option>
          ))}
        </Select>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <label
          htmlFor="project-status-filter"
          className={LABEL}
        >
          {t("toolbar.filter_status_label")}
        </label>
        <Select
          id="project-status-filter"
          value={status}
          onChange={(event) =>
            onStatusChange(event.target.value as ProjectStatusFilter)
          }
          data-testid="project-status-filter"
        >
          {STATUS_OPTIONS.map((opt) => (
            <option key={opt} value={opt}>
              {opt === "all"
                ? t("toolbar.filter_status_all_option")
                : t(`status.${opt}`)}
            </option>
          ))}
        </Select>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <label
          htmlFor="project-distribution-filter"
          className={LABEL}
        >
          {t("toolbar.filter_distribution_label")}
        </label>
        <Select
          id="project-distribution-filter"
          value={distribution ?? ""}
          onChange={(event) =>
            // Empty back to null rather than an empty string: the two mean the
            // same thing to the server, but null is what the URL and the query
            // key read as "no filter", and mixing them would make two cache
            // entries for one view.
            onDistributionChange(event.target.value || null)
          }
          data-testid="project-distribution-filter"
        >
          <option value="">{t("toolbar.filter_distribution_all_option")}</option>
          {DISTRIBUTION_MODELS.map((model) => (
            <option key={model} value={model}>
              {t(`toolbar.filter_distribution_option.${model}`)}
            </option>
          ))}
          <option value={UNSET_DISTRIBUTION_MODEL}>
            {t("toolbar.filter_distribution_unset")}
          </option>
        </Select>
      </div>

      {teamOptions.length > 1 ? (
        <div className="flex shrink-0 items-center gap-2">
          <label
            htmlFor="project-team-filter"
            className={LABEL}
          >
            {t("toolbar.filter_team_label")}
          </label>
          <Select
            id="project-team-filter"
            value={team ?? ""}
            onChange={(event) => onTeamChange(event.target.value || null)}
            data-testid="project-team-filter"
          >
            <option value="">{t("toolbar.filter_team_all")}</option>
            {teamOptions.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.name}
              </option>
            ))}
          </Select>
        </div>
      ) : null}

    </div>
  );
}
