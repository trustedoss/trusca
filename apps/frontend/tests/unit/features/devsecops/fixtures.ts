import type {
  DashboardProject,
  DevSecOpsDashboard,
  OrganizationEvidence,
  ProjectEvidence,
} from "@/features/devsecops/api";
import type { ApplicabilityState } from "@/features/devsecops/vocabulary";
import { CHECK_TYPES } from "@/features/projects/devsecops/vocabulary";

export const NONE = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };

export const NOTICE = {
  code: "not_a_certification" as const,
  en: "This view lists records the portal keeps for each ISO/IEC 18974 item. It is not a certification.",
  ko: "이 화면은 ISO/IEC 18974 항목마다 포털에 남은 기록을 보여 줍니다. 인증이 아닙니다.",
};

export function project(
  id: string,
  name: string,
  states: ApplicabilityState[],
  level: 1 | 2 | 3 = 1,
  notApplicable: string[] = [],
): DashboardProject {
  return {
    project_id: id,
    project_name: name,
    maturity: {
      level,
      missing_for_next_level: [],
      not_applicable_in_level: notApplicable as DashboardProject["maturity"]["not_applicable_in_level"],
      next_level_decided: level < 3,
    },
    cells: CHECK_TYPES.map((check_type, index) => ({
      check_type,
      state: states[index] ?? "never",
      last_success_at:
        states[index] === "covered" ? `2026-12-1${index}T00:00:00Z` : null,
    })),
  };
}

export function organizationEvidence(
  patch: Partial<OrganizationEvidence> = {},
): OrganizationEvidence {
  return {
    standard: "ISO/IEC 18974",
    catalog_version: 1,
    generated_at: "2026-12-12T03:00:00Z",
    notice: NOTICE,
    project_count: 3,
    state_totals: { recorded: 1, partial: 2, none: 3, out_of_scope: 5 },
    items: [
      {
        id: "4.1.1",
        summary: "A documented open source security assurance policy",
        rule: "organization_document",
        state: "out_of_scope",
        recorded_project_count: null,
        partial_project_count: null,
        target_project_count: null,
        organization_documents: [
          { agent: "03-policy-generator", path: "output/policy/oss-policy.md" },
        ],
      },
      {
        id: "4.3.2.1",
        summary: "A procedure for detecting and resolving known vulnerabilities",
        rule: "vulnerability_detection_history",
        state: "partial",
        recorded_project_count: 1,
        partial_project_count: 1,
        target_project_count: 3,
        organization_documents: [],
      },
    ],
    other_checks: [
      { check_type: "secret_detection", category: "no_linked_item", applied_project_count: 2, project_count: 3 },
      { check_type: "sast", category: "beyond_standard", applied_project_count: 1, project_count: 3 },
      { check_type: "iac", category: "beyond_standard", applied_project_count: 0, project_count: 3 },
      { check_type: "dast", category: "beyond_standard", applied_project_count: 0, project_count: 3 },
    ],
    ...patch,
  };
}

export function dashboard(patch: Partial<DevSecOpsDashboard> = {}): DevSecOpsDashboard {
  return {
    generated_at: "2026-12-12T03:00:00Z",
    applied_window_days: 30,
    failure_window_days: 7,
    totals: {
      project_count: 3,
      cell_count: 18,
      not_applicable_cell_count: 2,
      applicable_cell_count: 16,
      applied_cell_count: 8,
      state_counts: { covered: 7, stale: 1, failed: 1, never: 7, not_applicable: 2 },
      level_three_or_above_count: 1,
    },
    maturity_distribution: [
      { level: 1, includes_not_applicable: false, project_count: 1 },
      { level: 2, includes_not_applicable: false, project_count: 1 },
      { level: 3, includes_not_applicable: false, project_count: 0 },
      { level: 3, includes_not_applicable: true, project_count: 1 },
    ],
    level_four_decided: false,
    teams: [
      {
        team_id: "t1",
        team_name: "Payments",
        project_count: 2,
        projects: [
          project("p1", "payment-api", ["never", "never", "covered", "failed", "never", "never"], 1),
          project(
            "p2",
            "ledger",
            ["covered", "not_applicable", "covered", "covered", "not_applicable", "stale"],
            3,
            ["sast", "iac"],
          ),
        ],
      },
      {
        team_id: "t2",
        team_name: "Mobile",
        project_count: 1,
        projects: [
          project("p3", "mobile-bff", ["covered", "covered", "covered", "never", "never", "never"], 2),
        ],
      },
    ],
    team_count: 2,
    shown_team_count: 2,
    project_count: 3,
    shown_project_count: 3,
    truncated: false,
    recent_failures: [
      {
        run_id: "r1",
        project_id: "p1",
        project_name: "payment-api",
        team_id: "t1",
        check_type: "container",
        reason: "reported_failed",
        processing_status: "completed",
        tool_name: "Trivy",
        tool_version: "0.57.1",
        trigger: "push",
        ref: "main",
        received_at: "2026-12-11T00:00:00Z",
        counts: { ...NONE, critical: 2 },
        processing_error: null,
      },
    ],
    recent_failure_count: 1,
    evidence: organizationEvidence(),
    ...patch,
  };
}

export function projectEvidence(patch: Partial<ProjectEvidence> = {}): ProjectEvidence {
  return {
    project_id: "p1",
    standard: "ISO/IEC 18974",
    catalog_version: 1,
    generated_at: "2026-12-12T03:00:00Z",
    notice: NOTICE,
    records: {
      sca_state: "covered",
      container_state: "never",
      schedule_active: true,
      release_snapshot_count: 1,
      latest_scan_at: "2026-12-11T22:00:00Z",
      last_rematched_at: "2026-12-12T01:00:00Z",
      last_analyzed_at: null,
    },
    items: [
      {
        id: "4.1.1",
        summary: "A documented open source security assurance policy",
        rule: "organization_document",
        state: "out_of_scope",
        links: [],
        organization_documents: [
          { agent: "03-policy-generator", path: "output/policy/oss-policy.md" },
        ],
      },
      {
        id: "4.3.1.1",
        summary: "A procedure that keeps a SBOM of supplied software throughout its lifecycle",
        rule: "sbom_continuity",
        state: "partial",
        links: [
          { kind: "scan_schedule", href: "/v1/projects/p1/scan-schedule", check_type: null },
          { kind: "release_snapshots", href: "/v1/projects/p1/releases", check_type: null },
        ],
        organization_documents: [],
      },
      {
        id: "4.3.2.1",
        summary: "A procedure for detecting and resolving known vulnerabilities",
        rule: "vulnerability_detection_history",
        state: "recorded",
        links: [
          {
            kind: "security_check_runs",
            href: "/v1/projects/p1/security-checks/runs?check_type=sca",
            check_type: "sca",
          },
        ],
        organization_documents: [],
      },
    ],
    other_checks: [
      { check_type: "secret_detection", category: "no_linked_item", state: "covered" },
      { check_type: "sast", category: "beyond_standard", state: "never" },
      { check_type: "iac", category: "beyond_standard", state: "not_applicable" },
      { check_type: "dast", category: "beyond_standard", state: "never" },
    ],
    ...patch,
  };
}
