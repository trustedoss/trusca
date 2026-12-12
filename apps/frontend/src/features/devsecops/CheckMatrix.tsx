// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Projects by the six checks, grouped by team. Each cell is the check's
 * applicability state with its icon and label, so no state is told by
 * colour alone. Filters narrow what the response already holds; the
 * response is capped server-side and the page says so above the table.
 */
import { Select } from "@primer/react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { GateStateLabel } from "@/features/projects/devsecops/labels";
import { CHECK_TYPES } from "@/features/projects/devsecops/vocabulary";
import { cn } from "@/lib/utils";

import type { DashboardProject, DashboardTeam } from "./api";
import { APPLICABILITY_STATES } from "./vocabulary";

const SEGMENTS = [1, 2, 3, 4] as const;
const COLUMN_COUNT = 3 + CHECK_TYPES.length;

/** A four segment meter and the level name; the meter is decoration. */
export function MaturityCell({ maturity }: { maturity: DashboardProject["maturity"] }) {
  const { t } = useTranslation("devsecops");
  const na = maturity.not_applicable_in_level.length;
  return (
    <span className="flex flex-col gap-1">
      <span aria-hidden className="flex gap-0.5">
        {SEGMENTS.map((segment) => (
          <span
            key={segment}
            className={cn(
              "h-1.5 w-4 rounded-sm",
              segment <= maturity.level ? "bg-brand" : "bg-muted",
            )}
          />
        ))}
      </span>
      <span className="text-xs" data-testid="devsecops-matrix-level">
        {t(`maturity.level_${maturity.level}`)}
        {na > 0 ? (
          <span className="block text-muted-foreground">
            {t("maturity.with_not_applicable", { count: na })}
          </span>
        ) : null}
      </span>
    </span>
  );
}

function newestSuccess(project: DashboardProject): string | null {
  let newest: string | null = null;
  for (const cell of project.cells) {
    if (cell.last_success_at && (!newest || cell.last_success_at > newest)) {
      newest = cell.last_success_at;
    }
  }
  return newest;
}

type MaturityFilter = "all" | "1" | "2" | "3";
type StateFilter = "all" | (typeof APPLICABILITY_STATES)[number];

export function CheckMatrix({
  teams,
  appliedWindowDays,
}: {
  teams: DashboardTeam[];
  appliedWindowDays: number;
}) {
  const { t } = useTranslation("devsecops");
  const [query, setQuery] = useState("");
  const [teamId, setTeamId] = useState("all");
  const [level, setLevel] = useState<MaturityFilter>("all");
  const [state, setState] = useState<StateFilter>("all");

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return teams
      .filter((team) => teamId === "all" || team.team_id === teamId)
      .map((team) => ({
        team,
        projects: team.projects.filter(
          (project) =>
            (!needle || project.project_name.toLowerCase().includes(needle)) &&
            (level === "all" || String(project.maturity.level) === level) &&
            (state === "all" || project.cells.some((cell) => cell.state === state)),
        ),
      }))
      .filter((group) => group.projects.length > 0);
  }, [teams, query, teamId, level, state]);

  const shown = filtered.reduce((sum, group) => sum + group.projects.length, 0);
  const filtering = query.trim() !== "" || teamId !== "all" || level !== "all" || state !== "all";

  return (
    <section
      aria-labelledby="devsecops-matrix-title"
      className="rounded-md border bg-card"
      data-testid="devsecops-matrix-section"
    >
      <div className="px-4 pt-3">
        <h2 id="devsecops-matrix-title" className="text-sm font-semibold">
          {t("portfolio.matrix.title")}
        </h2>
        <p className="text-xs text-muted-foreground">{t("portfolio.matrix.basis", { days: appliedWindowDays })}</p>
      </div>

      <div className="flex flex-wrap items-end gap-3 px-4 py-3">
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-query" className="text-xs text-muted-foreground">
            {t("portfolio.filter.query")}
          </Label>
          <Input
            id="devsecops-filter-query"
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="w-44"
            data-testid="devsecops-filter-query"
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-team" className="text-xs text-muted-foreground">
            {t("portfolio.filter.team")}
          </Label>
          <Select
            id="devsecops-filter-team"
            value={teamId}
            onChange={(event) => setTeamId(event.target.value)}
            data-testid="devsecops-filter-team"
          >
            <Select.Option value="all">{t("portfolio.filter.all_teams")}</Select.Option>
            {teams.map((team) => (
              <Select.Option key={team.team_id} value={team.team_id}>
                {team.team_name}
              </Select.Option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-level" className="text-xs text-muted-foreground">
            {t("portfolio.filter.level")}
          </Label>
          <Select
            id="devsecops-filter-level"
            value={level}
            onChange={(event) => setLevel(event.target.value as MaturityFilter)}
            data-testid="devsecops-filter-level"
          >
            <Select.Option value="all">{t("portfolio.filter.all_levels")}</Select.Option>
            {(["1", "2", "3"] as const).map((value) => (
              <Select.Option key={value} value={value}>
                {t(`maturity.level_${value}`)}
              </Select.Option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-state" className="text-xs text-muted-foreground">
            {t("portfolio.filter.state")}
          </Label>
          <Select
            id="devsecops-filter-state"
            value={state}
            onChange={(event) => setState(event.target.value as StateFilter)}
            data-testid="devsecops-filter-state"
          >
            <Select.Option value="all">{t("portfolio.filter.all_states")}</Select.Option>
            {APPLICABILITY_STATES.map((value) => (
              <Select.Option key={value} value={value}>
                {t("portfolio.filter.has_state", { state: t(`state.${value}`) })}
              </Select.Option>
            ))}
          </Select>
        </div>
        <span
          className="flex h-8 items-center text-xs text-muted-foreground"
          data-testid="devsecops-matrix-count"
          aria-live="polite"
        >
          {t("portfolio.filter.count", { count: shown })}
        </span>
      </div>

      <p className="px-4 pb-2 text-xs text-muted-foreground" data-testid="devsecops-legend">
        {t("portfolio.matrix.legend")}
      </p>

      <div className="overflow-x-auto border-t">
        <table className="w-full min-w-[1040px] text-sm" data-testid="devsecops-matrix">
          <caption className="sr-only">{t("portfolio.matrix.caption")}</caption>
          <thead>
            <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
              <th scope="col" className="sticky left-0 z-10 bg-card px-3 py-2">
                {t("portfolio.matrix.project")}
              </th>
              <th scope="col" className="px-3 py-2">
                {t("portfolio.matrix.maturity")}
              </th>
              {CHECK_TYPES.map((check) => (
                <th key={check} scope="col" className="px-2 py-2">
                  {t(`check.${check}`)}
                </th>
              ))}
              <th scope="col" className="px-3 py-2">
                {t("portfolio.matrix.last_success")}
              </th>
            </tr>
          </thead>
          {filtered.map(({ team, projects }) => (
            <tbody key={team.team_id} data-testid={`devsecops-team-${team.team_id}`}>
              <tr className="border-b bg-muted/40">
                <th
                  scope="rowgroup"
                  colSpan={COLUMN_COUNT}
                  className="px-3 py-2 text-left text-xs font-semibold"
                >
                  {team.team_name}{" "}
                  <span className="font-normal text-muted-foreground">
                    {t("portfolio.matrix.team_projects", { count: team.project_count })}
                  </span>
                  {!filtering && team.projects.length < team.project_count ? (
                    <span
                      className="ml-2 font-normal text-muted-foreground"
                      data-testid={`devsecops-team-truncated-${team.team_id}`}
                    >
                      {t("portfolio.matrix.team_truncated", {
                        shown: team.projects.length,
                        total: team.project_count,
                      })}
                    </span>
                  ) : null}
                </th>
              </tr>
              {projects.map((project) => (
                <MatrixRow key={project.project_id} project={project} />
              ))}
            </tbody>
          ))}
        </table>
        {filtered.length === 0 ? (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground" data-testid="devsecops-matrix-no-match">
            {t("portfolio.filter.no_match")}
          </p>
        ) : null}
      </div>
    </section>
  );
}

function MatrixRow({ project }: { project: DashboardProject }) {
  const { t } = useTranslation("devsecops");
  const newest = newestSuccess(project);
  const byCheck = new Map(project.cells.map((cell) => [cell.check_type, cell]));
  return (
    <tr
      className="h-10 border-b last:border-0"
      data-testid={`devsecops-row-${project.project_id}`}
      data-level={project.maturity.level}
    >
      <th scope="row" className="sticky left-0 z-10 bg-card px-3 py-2 text-left font-medium">
        <Link
          to={`/projects/${project.project_id}?tab=devsecops`}
          className="hover:underline focus-visible:underline"
        >
          {project.project_name}
        </Link>
      </th>
      <td className="px-3 py-2">
        <MaturityCell maturity={project.maturity} />
      </td>
      {CHECK_TYPES.map((check) => {
        const cell = byCheck.get(check);
        return (
          <td
            key={check}
            className="px-2 py-2"
            data-testid={`devsecops-cell-${project.project_id}-${check}`}
            data-state={cell?.state}
          >
            {cell ? <GateStateLabel state={cell.state} /> : null}
          </td>
        );
      })}
      <td className="px-3 py-2 text-xs">
        {newest ? <RelativeTime value={newest} /> : (
          <span className="text-muted-foreground">{t("portfolio.matrix.no_success")}</span>
        )}
      </td>
    </tr>
  );
}
