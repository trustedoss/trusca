/**
 * Hand-made data bundle for the static demo check. Small on purpose: enough
 * for the screens the check visits, typed against the API shapes the app
 * reads so it cannot drift from them silently. Requests it leaves out get the
 * adapter's 404 and a console error, which this check does not count; the
 * zero-console-error check belongs to the real capture.
 */
import type { DashboardSummary } from "../../src/features/dashboard/api/summary";
import type { OAuthIdentitiesPage } from "../../src/features/profile/api/oauthIdentitiesApi";
import type { ProjectGovernance } from "../../src/features/projects/api/governance";
import type {
  ComponentListResponse,
  ProjectOverviewResponse,
} from "../../src/features/projects/api/projectDetailApi";
import type { ReleaseListResponse } from "../../src/features/projects/api/releasesApi";
import type { StoredResponse } from "../../src/lib/demoStatic/adapter";
import type {
  ProjectListResponse,
  ProjectPublic,
  ScanListResponse,
  ScanPublic,
} from "../../src/lib/projectsApi";

export interface FixtureEntry {
  /** GET path relative to the API base, with its query string. */
  path: string;
  response: StoredResponse;
}

export const EXPLORE_USER_ID = "0d9a1a3e-0000-4000-8000-000000000001";
export const DEV_USER_ID = "0d9a1a3e-0000-4000-8000-000000000002";
export const TEAM_ID = "0d9a1a3e-0000-4000-8000-0000000000aa";
export const PROJECT_ID = "0d9a1a3e-0000-4000-8000-0000000000b1";
export const PROJECT_NAME = "storefront-web";
export const SCAN_ID = "0d9a1a3e-0000-4000-8000-0000000000c1";
export const SCAN_LOG = "cdxgen: resolved 12 packages\ntrivy: 3 vulnerabilities\n";

const AT = "2026-12-01T09:00:00Z";

function ok(body: unknown): StoredResponse {
  return { status: 200, headers: { "content-type": "application/json" }, body };
}

function me(id: string, email: string, superuser: boolean): StoredResponse {
  return ok({
    id,
    email,
    full_name: superuser ? "Demo Explorer" : "Demo Developer",
    is_active: true,
    is_superuser: superuser,
    created_at: "2026-01-05T09:00:00Z",
    mfa_enabled: false,
    memberships: [{ team_id: TEAM_ID, team_name: "Frontend", role: "developer" }],
  });
}

const project: ProjectPublic = {
  id: PROJECT_ID,
  team_id: TEAM_ID,
  name: PROJECT_NAME,
  slug: PROJECT_NAME,
  description: "Customer-facing web shop.",
  git_url: "https://git.example.com/frontend/storefront-web.git",
  default_branch: "main",
  declared_license: "Apache-2.0",
  ai_usage_context: null,
  business_unit: null,
  owner_contact: null,
  distribution_model: null,
  visibility: "team",
  archived_at: null,
  created_by_user_id: EXPLORE_USER_ID,
  latest_scan_id: SCAN_ID,
  latest_scan_status: "succeeded",
  severity_summary: { critical: 1, high: 1, medium: 1, low: 0 },
  license_category_summary: { forbidden: 0, conditional: 1, allowed: 11, unknown: 0 },
  created_by_user_name: "Demo Explorer",
  team_name: "Frontend",
  has_git_credential: false,
  scan_count: 1,
  release_count: 1,
  last_scan_at: AT,
  created_at: "2026-11-20T09:00:00Z",
  updated_at: AT,
};

const scan: ScanPublic = {
  id: SCAN_ID,
  project_id: PROJECT_ID,
  kind: "source",
  status: "succeeded",
  progress_percent: 100,
  current_step: "succeeded",
  started_at: "2026-12-01T08:55:00Z",
  completed_at: AT,
  error_message: null,
  requested_by_user_id: EXPLORE_USER_ID,
  celery_task_id: null,
  metadata: {},
  release: "v1.4.0",
  project_name: PROJECT_NAME,
  project_slug: PROJECT_NAME,
  created_at: "2026-12-01T08:55:00Z",
  updated_at: AT,
};

const summary: DashboardSummary = {
  project_count: 1,
  scan_status_counts: { queued: 0, running: 0, succeeded: 1, failed: 0 },
  vulnerability_severity_counts: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
  license_category_counts: { prohibited: 0, conditional: 1, permissive: 11, unknown: 0 },
  project_severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0, none: 0 },
  project_license_counts: { forbidden: 0, conditional: 1, allowed: 0, unknown: 0 },
  pending_approvals_count: 0,
  recent_scans: [],
};

const projects: ProjectListResponse = { items: [project], total: 1, page: 1, size: 100 };
const scans: ScanListResponse = { items: [scan], total: 1, page: 1, size: 10 };
const noScans: ScanListResponse = { items: [], total: 0, page: 1, size: 1 };

/** The overview carries the caller's role in the project's team. */
const overview = (role: ProjectOverviewResponse["current_user_role"]): ProjectOverviewResponse => ({
  project_id: PROJECT_ID,
  project_name: PROJECT_NAME,
  total_components: 12,
  eol_count: 0,
  outdated_count: 0,
  malicious_count: 0,
  severity_distribution: { critical: 1, high: 1, medium: 1 },
  license_distribution: { allowed: 11, conditional: 1 },
  risk_score: 80,
  security_score: 80,
  license_score: 30,
  recent_scans: [],
  last_scan_at: AT,
  last_succeeded_scan_at: AT,
  component_outcome: null,
  license_lookup_gap: null,
  scancode_skipped_reason: null,
  degraded_stages: [],
  current_user_role: role,
  has_git_credential: false,
});

const governance: ProjectGovernance = {
  project_id: PROJECT_ID,
  scanned: true,
  risk_score: 80,
  gate: {
    status: "fail",
    critical_cve_count: 1,
    forbidden_license_count: 0,
    epss_gate_count: 0,
    malicious_component_count: 0,
    scan_id: SCAN_ID,
  },
  kev_sla: { overdue: 0, due_soon: 0 },
  pending_approvals: 0,
  trend: [],
};

const components: ComponentListResponse = { items: [], total: 0, limit: 100, offset: 0 };
const releases: ReleaseListResponse = { items: [], total: 0, page: 1, size: 50 };
const identities: OAuthIdentitiesPage = { items: [], has_password: true };

/** Responses both roles see the same way. */
const common: FixtureEntry[] = [
  { path: "/v1/dashboard/summary", response: ok(summary) },
  { path: "/v1/projects?page=1&size=100", response: ok(projects) },
  { path: "/v1/scans?page=1&size=10", response: ok(scans) },
  { path: "/v1/scans?page=1&size=1&status=running", response: ok(noScans) },
  { path: "/v1/scans?page=1&size=1&status=queued", response: ok(noScans) },
  { path: "/v1/notifications/unread-count", response: ok({ count: 0 }) },
  { path: `/v1/projects/${PROJECT_ID}`, response: ok(project) },
  { path: `/v1/projects/${PROJECT_ID}/governance`, response: ok(governance) },
  {
    path: `/v1/projects/${PROJECT_ID}/components?limit=100&offset=0&order=asc&sort=name`,
    response: ok(components),
  },
  { path: `/v1/projects/${PROJECT_ID}/releases?page=1&size=50`, response: ok(releases) },
  { path: `/v1/projects/${PROJECT_ID}/releases?page=1&size=1`, response: ok({ ...releases, size: 1 }) },
  { path: `/v1/scans/${SCAN_ID}`, response: ok(scan) },
  {
    path: `/v1/scans/${SCAN_ID}/log`,
    response: {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8" },
      body_text: SCAN_LOG,
    },
  },
  { path: "/v1/users/me/oauth-identities", response: ok(identities) },
];

export const FIXTURE: Record<"explore" | "dev", FixtureEntry[]> = {
  explore: [
    { path: "/auth/me", response: me(EXPLORE_USER_ID, "explore@demo.trustedoss.dev", true) },
    { path: `/v1/projects/${PROJECT_ID}/overview`, response: ok(overview("super_admin")) },
    ...common,
  ],
  dev: [
    { path: "/auth/me", response: me(DEV_USER_ID, "dev@demo.trustedoss.dev", false) },
    { path: `/v1/projects/${PROJECT_ID}/overview`, response: ok(overview("developer")) },
    ...common,
  ],
};
