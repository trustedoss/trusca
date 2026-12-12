// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The company-wide DevSecOps API and the ISO/IEC 18974 evidence API
 * (`apps/backend/api/v1/dashboard.py`, `api/v1/project_evidence.py`), with
 * their query hooks. Shapes mirror `schemas/devsecops_dashboard.py` and
 * `schemas/iso18974_evidence.py`.
 *
 * Two fields carry meaning that is easy to lose on screen:
 * - `truncated` on the dashboard: the matrix is capped, the totals are not.
 *   The screen has to say what it left out, or the rows not shown read as
 *   fine.
 * - `notice` on every evidence answer: this is a map of records, not a
 *   certification. The screen shows it above the items.
 */
import { useQuery } from "@tanstack/react-query";

import type { SeverityCounts } from "@/features/projects/devsecops/api";
import type { CheckType, Trigger } from "@/features/projects/devsecops/vocabulary";
import { api } from "@/lib/api";

import type {
  ApplicabilityState,
  EvidenceLinkKind,
  EvidenceState,
  FailureReason,
  OtherCheckCategory,
} from "./vocabulary";

export interface StateCounts {
  covered: number;
  stale: number;
  failed: number;
  never: number;
  not_applicable: number;
}

export interface DashboardTotals {
  project_count: number;
  cell_count: number;
  not_applicable_cell_count: number;
  applicable_cell_count: number;
  applied_cell_count: number;
  state_counts: StateCounts;
  level_three_or_above_count: number;
}

export interface MaturityBucket {
  level: 1 | 2 | 3;
  includes_not_applicable: boolean;
  project_count: number;
}

export interface DashboardCell {
  check_type: CheckType;
  state: ApplicabilityState;
  last_success_at: string | null;
}

export interface DashboardProject {
  project_id: string;
  project_name: string;
  maturity: {
    level: 1 | 2 | 3;
    missing_for_next_level: CheckType[];
    not_applicable_in_level: CheckType[];
    next_level_decided: boolean;
  };
  cells: DashboardCell[];
}

export interface DashboardTeam {
  team_id: string;
  team_name: string;
  project_count: number;
  projects: DashboardProject[];
}

export interface RecentFailure {
  run_id: string;
  project_id: string;
  project_name: string;
  team_id: string;
  check_type: CheckType;
  reason: FailureReason;
  processing_status: string;
  tool_name: string | null;
  tool_version: string | null;
  trigger: Trigger;
  ref: string | null;
  received_at: string;
  counts: SeverityCounts;
  processing_error: string | null;
}

export interface EvidenceNotice {
  code: "not_a_certification";
  en: string;
  ko: string;
}

export interface OrganizationDocument {
  agent: string;
  path: string;
}

export interface OrganizationEvidenceItem {
  id: string;
  summary: string;
  rule: string;
  state: EvidenceState;
  recorded_project_count: number | null;
  partial_project_count: number | null;
  target_project_count: number | null;
  organization_documents: OrganizationDocument[];
}

export interface OrganizationOtherCheck {
  check_type: CheckType;
  category: OtherCheckCategory;
  applied_project_count: number;
  project_count: number;
}

export interface EvidenceStateTotals {
  recorded: number;
  partial: number;
  none: number;
  out_of_scope: number;
}

export interface OrganizationEvidence {
  standard: "ISO/IEC 18974";
  catalog_version: number;
  generated_at: string;
  notice: EvidenceNotice;
  project_count: number;
  state_totals: EvidenceStateTotals;
  items: OrganizationEvidenceItem[];
  other_checks: OrganizationOtherCheck[];
}

export interface DevSecOpsDashboard {
  generated_at: string;
  applied_window_days: number;
  failure_window_days: number;
  totals: DashboardTotals;
  maturity_distribution: MaturityBucket[];
  level_four_decided: boolean;
  teams: DashboardTeam[];
  team_count: number;
  shown_team_count: number;
  project_count: number;
  shown_project_count: number;
  truncated: boolean;
  recent_failures: RecentFailure[];
  recent_failure_count: number;
  evidence: OrganizationEvidence;
}

export interface EvidenceLink {
  kind: EvidenceLinkKind;
  href: string;
  check_type: CheckType | null;
}

export interface ProjectEvidenceItem {
  id: string;
  summary: string;
  rule: string;
  state: EvidenceState;
  links: EvidenceLink[];
  organization_documents: OrganizationDocument[];
}

export interface ProjectOtherCheck {
  check_type: CheckType;
  category: OtherCheckCategory;
  state: ApplicabilityState;
}

export interface ProjectEvidence {
  project_id: string;
  standard: "ISO/IEC 18974";
  catalog_version: number;
  generated_at: string;
  notice: EvidenceNotice;
  records: {
    sca_state: ApplicabilityState;
    container_state: ApplicabilityState;
    schedule_active: boolean;
    release_snapshot_count: number;
    latest_scan_at: string | null;
    last_rematched_at: string | null;
    last_analyzed_at: string | null;
  };
  items: ProjectEvidenceItem[];
  other_checks: ProjectOtherCheck[];
}

/** The aggregates read every visible project; nothing here needs polling. */
const STALE_MS = 60_000;

export const DEVSECOPS_DASHBOARD_KEY = ["dashboard", "devsecops"] as const;
export const ORGANIZATION_EVIDENCE_KEY = [
  "dashboard",
  "evidence",
  "iso-18974",
] as const;

export function useDevSecOpsDashboard(days: number) {
  return useQuery({
    queryKey: [...DEVSECOPS_DASHBOARD_KEY, { days }],
    queryFn: async () =>
      (
        await api.get<DevSecOpsDashboard>("/v1/dashboard/devsecops", {
          params: { days },
        })
      ).data,
    staleTime: STALE_MS,
    placeholderData: (previous) => previous,
  });
}

export function useOrganizationEvidence() {
  return useQuery({
    queryKey: ORGANIZATION_EVIDENCE_KEY,
    queryFn: async () =>
      (await api.get<OrganizationEvidence>("/v1/dashboard/evidence/iso-18974"))
        .data,
    staleTime: STALE_MS,
  });
}

/**
 * Under the project tab's `["security-checks", projectId]` prefix, so a
 * declaration on the posture view refreshes the evidence too.
 */
export function useProjectEvidence(projectId: string) {
  return useQuery({
    queryKey: ["security-checks", projectId, "evidence"],
    queryFn: async () =>
      (
        await api.get<ProjectEvidence>(
          `/v1/projects/${projectId}/evidence/iso-18974`,
        )
      ).data,
    staleTime: STALE_MS,
  });
}
