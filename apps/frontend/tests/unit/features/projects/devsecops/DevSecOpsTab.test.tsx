import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { KeyUploadInfo } from "@/features/integrations/KeyUploadInfo";
import type {
  GateSummary,
  SecurityCheckRun,
  SecuritySummary,
} from "@/features/projects/devsecops/api";
import { DevSecOpsTab } from "@/features/projects/devsecops/DevSecOpsTab";
import { OverviewMaturityBand } from "@/features/projects/devsecops/MaturityBand";
import {
  CHECK_TYPES,
  runsByStage,
  type CheckType,
} from "@/features/projects/devsecops/vocabulary";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

const NONE = {
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
  unknown: 0,
};
const NO_RUNS = {
  pull_request: 0,
  push: 0,
  schedule: 0,
  manual: 0,
  other: 0,
};

function run(patch: Partial<SecurityCheckRun> = {}): SecurityCheckRun {
  return {
    run_id: "run-1",
    check_type: "sast",
    source: "sarif_upload",
    tool_name: "Semgrep",
    tool_version: "1.90.0",
    tool_family: "semgrep",
    scan_target: "",
    trigger: "push",
    ref: "release",
    commit_sha: "abcdef0123456789",
    ci_run_url: "https://ci.example.test/1",
    reported_outcome: "failed",
    executed_at: "2026-12-01T00:00:00Z",
    received_at: "2026-12-01T00:01:00Z",
    processing_status: "completed",
    processing_error: null,
    baseline_eligible: false,
    baseline_ineligible_reasons: ["not_designated_key"],
    tool_execution_failed: false,
    truncated: true,
    rules_listing: "absent",
    result_count: 3,
    counts: { ...NONE, high: 3 },
    ...patch,
  };
}

function gate(
  check_type: CheckType,
  patch: Partial<GateSummary> = {},
): GateSummary {
  return {
    check_type,
    state: "never",
    last_success_at: null,
    last_success_source: null,
    last_failure_at: null,
    not_applicable: null,
    tool_name: null,
    tool_version: null,
    last_run: null,
    runs_30d_by_trigger: NO_RUNS,
    counts: NONE,
    counts_basis: "none",
    baseline_unit_count: 0,
    baseline_units: [],
    baseline_unit_warnings: [],
    baseline_key_count: 0,
    ...patch,
  };
}

function summary(gates: Partial<Record<CheckType, Partial<GateSummary>>> = {}) {
  const value: SecuritySummary = {
    project_id: "p1",
    applied_window_days: 30,
    maturity: {
      level: 2,
      missing_for_next_level: ["dast"],
      not_applicable_in_level: ["iac"],
      next_level_decided: true,
    },
    gates: CHECK_TYPES.map((type) => gate(type, gates[type])),
  };
  return value;
}

const SAST: Partial<GateSummary> = {
  state: "covered",
  tool_name: "Semgrep",
  tool_version: "1.90.0",
  last_run: run(),
  runs_30d_by_trigger: { ...NO_RUNS, push: 4 },
  counts: { ...NONE, high: 3 },
  counts_basis: "baseline_runs",
  baseline_unit_count: 1,
  baseline_unit_warnings: ["many_new_targets"],
  baseline_units: [
    {
      tool_family: "semgrep",
      scan_target: "",
      run_id: "run-1",
      ref: "release",
      commit_sha: "abcdef0123456789",
      received_at: "2026-12-01T00:01:00Z",
    },
  ],
  baseline_key_count: 1,
};

let responses: Record<string, unknown>;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  responses = {
    "/v1/projects/p1/security-checks": summary({
      sast: SAST,
      iac: {
        state: "not_applicable",
        not_applicable: {
          reason: "No infrastructure code",
          declared_by_display_name: "Kim",
          declared_at: "2026-12-01T00:00:00Z",
        },
      },
    }),
    "/v1/projects/p1/security-checks/runs": {
      items: [run()],
      next_cursor: null,
    },
    "/v1/projects/p1/security-checks/runs/run-1/rules": {
      items: [
        {
          rule_id: "python.eval",
          result_count: 3,
          counts: { ...NONE, high: 3 },
          suppressed_count: 1,
          description: null,
        },
      ],
      total: 1,
    },
    "/v1/projects/p1/security-checks/upload-keys": {
      truncated: false,
      items: [
        {
          id: "k1",
          key_prefix: "tos_aaaa",
          name: "baseline",
          scope: "project",
          permission_breadth: "read_write",
          expires_at: "2000-01-01T00:00:00Z",
          can_upload: true,
          baseline_check_types: ["sast"],
          rejections_24h: [
            {
              status_code: 403,
              problem_type: "https://x/problems/forbidden",
              count: 2,
              last_rejected_at: "2026-12-01T00:00:00Z",
            },
          ],
        },
        {
          id: "k2",
          key_prefix: "tos_bbbb",
          name: "second",
          scope: "team",
          permission_breadth: "read_write",
          expires_at: null,
          can_upload: true,
          baseline_check_types: [],
          rejections_24h: [],
        },
      ],
    },
    "/v1/projects/p1/security-checks/secret_detection/baseline-keys": {
      total: 1,
      items: [
        {
          id: "b1",
          check_type: "secret_detection",
          api_key_id: "k1",
          key_prefix: "tos_aaaa",
          key_name: "baseline",
          declaration_note: null,
          designated_at: "2026-12-01T00:00:00Z",
          revoked_at: null,
          revoke_reason: null,
          revoke_note: null,
          active: true,
          valid: false,
        },
      ],
    },
  };
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    if (!(url in responses)) throw new Error(`unexpected GET ${url}`);
    return { data: responses[url] };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function renderUi(ui: React.ReactNode, search = "?tab=devsecops") {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/projects/p1${search}`]}>
        {ui}
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const tab = (role: "group_admin" | "developer" | "viewer", search?: string) =>
  renderUi(
    <DevSecOpsTab projectId="p1" role={role} defaultBranch="main" />,
    search,
  );

describe("status view", () => {
  it("prints no number for a check that never ran or does not apply", async () => {
    tab("developer");
    await screen.findByTestId("devsecops-gates");
    expect(screen.getByTestId("devsecops-count-sast-high")).toHaveTextContent(
      "3",
    );
    expect(screen.getByTestId("devsecops-count-sast-low")).toHaveTextContent("0");
    expect(
      screen.getByTestId("devsecops-count-dast-high"),
    ).toBeEmptyDOMElement();
    expect(screen.getByTestId("devsecops-count-iac-high")).toBeEmptyDOMElement();
    expect(screen.getByTestId("devsecops-maturity-level")).toHaveTextContent(
      "Level 2: basic (including 1 not applicable)",
    );
    expect(screen.getByTestId("devsecops-declared-iac")).toHaveTextContent(
      "No infrastructure code",
    );
  });

  it("names the tool of the last run, not of an older upload", async () => {
    responses["/v1/projects/p1/security-checks"] = summary({
      sca: {
        state: "covered",
        tool_name: "Grype",
        tool_version: "0.80.0",
        last_run: run({
          check_type: "sca",
          source: "self_scan",
          tool_name: null,
          tool_version: null,
        }),
      },
      sast: SAST,
    });
    tab("developer");
    await screen.findByTestId("devsecops-gates");
    const sca = screen.getByTestId("devsecops-gate-sca");
    expect(sca).toHaveTextContent("BomLens Portal scan");
    expect(sca).not.toHaveTextContent("Grype");
    expect(screen.getByTestId("devsecops-gate-sast")).toHaveTextContent(
      "Semgrep 1.90.0",
    );
  });

  it("places 30-day runs on the pipeline stages", async () => {
    tab("developer");
    await screen.findByTestId("devsecops-stages");
    const cell = (id: string) =>
      screen.getByTestId(`devsecops-stage-${id}`).getAttribute("data-cell");
    expect(cell("sast-build")).toBe("ran");
    expect(cell("sast-pull_request")).toBe("no_record");
    expect(cell("sast-pre_commit")).toBe("not_recommended");
    expect(cell("secret_detection-pre_commit")).toBe("not_uploaded");
    expect(cell("iac-pull_request")).toBe("not_applicable");
  });

  it("shows runs and rules in the expanded row", async () => {
    tab("developer");
    await userEvent.click(await screen.findByTestId("devsecops-expand-sast"));
    expect(await screen.findByText("python.eval")).toBeInTheDocument();
    expect(screen.getByTestId("devsecops-run")).toHaveTextContent(
      "Only part of the results was stored",
    );
  });

  it("lets a team admin declare, and sends the reason", async () => {
    const put = vi.spyOn(api, "put").mockResolvedValue({ data: {} });
    tab("group_admin");
    await userEvent.click(await screen.findByTestId("devsecops-expand-dast"));
    await userEvent.click(screen.getByTestId("devsecops-declare-dast"));
    const confirm = screen.getByTestId("devsecops-reason-confirm");
    expect(confirm).toBeDisabled();
    await userEvent.type(
      screen.getByTestId("devsecops-reason-input"),
      "  nothing deployed ",
    );
    await userEvent.click(confirm);
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith(
        "/v1/projects/p1/security-checks/dast/settings",
        { not_applicable: true, reason: "nothing deployed" },
      ),
    );
  });

  it.each([
    ["developer", "dast"],
    ["group_admin", "sca"],
  ] as const)(
    "keeps the declaration closed (%s, %s) and says why",
    async (role, check) => {
      tab(role);
      await userEvent.click(
        await screen.findByTestId(`devsecops-expand-${check}`),
      );
      const button = screen.getByTestId(`devsecops-declare-${check}`);
      expect(button).toHaveAttribute("aria-disabled", "true");
      expect(button).toHaveAccessibleDescription(/./);
      await userEvent.click(button);
      expect(screen.queryByTestId("devsecops-reason-dialog")).toBeNull();
    },
  );
});

describe("CI view", () => {
  const CI = "?tab=devsecops&view=ci";

  it("shows keys, rejections and the three warnings to a developer", async () => {
    tab("developer", CI);
    const keys = await screen.findByTestId("devsecops-keys");
    expect(keys).toHaveTextContent("403 forbidden Count: 2");
    expect(screen.getByTestId("devsecops-warning-expiry")).toBeInTheDocument();
    expect(screen.getByTestId("devsecops-warning-targets")).toHaveTextContent(
      "SAST gained several new scan targets",
    );
    expect(screen.getByTestId("devsecops-warning-branch")).toHaveTextContent(
      "main",
    );
    expect(await screen.findByTestId("devsecops-uploads")).toHaveTextContent(
      "The key is not designated",
    );
    expect(screen.getByTestId("devsecops-designate-key")).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    expect(screen.queryByTestId("devsecops-revoke-key")).toBeNull();
  });

  it("shows a viewer the values and no key", async () => {
    tab("viewer", CI);
    await screen.findByTestId("devsecops-keys-hidden");
    expect(
      screen.getByTestId("devsecops-value-TRUSTEDOSS_PROJECT_ID"),
    ).toHaveTextContent("p1");
    expect(screen.queryByTestId("devsecops-baseline")).toBeNull();
    expect(
      vi.mocked(api.get).mock.calls.map(([url]) => url),
    ).not.toContain("/v1/projects/p1/security-checks/upload-keys");
  });

  it("designates only with all three declarations", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({ data: {} });
    tab("group_admin", CI);
    await userEvent.click(await screen.findByTestId("devsecops-replace-key"));
    const dialog = screen.getByTestId("devsecops-designate-dialog");
    const confirm = screen.getByTestId("devsecops-designate-confirm");
    await userEvent.click(
      within(dialog).getByTestId("devsecops-designate-option-tos_bbbb"),
    );
    await userEvent.click(
      within(dialog).getByTestId("devsecops-declare-default_branch"),
    );
    await userEvent.click(
      within(dialog).getByTestId("devsecops-declare-full_scope"),
    );
    expect(confirm).toBeDisabled();
    await userEvent.click(
      within(dialog).getByTestId("devsecops-declare-unfiltered"),
    );
    await userEvent.click(confirm);
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(
        "/v1/projects/p1/security-checks/secret_detection/baseline-keys",
        expect.objectContaining({ api_key_id: "k2", replaces: "b1" }),
      ),
    );
  });

  it("explains why the server refused a key", async () => {
    vi.spyOn(api, "post").mockRejectedValue(
      new ProblemError("no", {
        status: 422,
        title: "no",
        detail: "no",
        problem: {
          type: "t",
          title: "no",
          status: 422,
          detail: "no",
          reason_code: "issuer_role_insufficient",
        },
      }),
    );
    tab("group_admin", CI);
    await userEvent.click(await screen.findByTestId("devsecops-replace-key"));
    const dialog = screen.getByTestId("devsecops-designate-dialog");
    await userEvent.click(
      within(dialog).getByTestId("devsecops-designate-option-tos_bbbb"),
    );
    for (const name of ["default_branch", "full_scope", "unfiltered"]) {
      await userEvent.click(
        within(dialog).getByTestId(`devsecops-declare-${name}`),
      );
    }
    await userEvent.click(
      screen.getByTestId("devsecops-designate-confirm"),
    );
    expect(
      await within(dialog).findByText(/Choose a service account key/),
    ).toBeInTheDocument();
  });

  it("revokes a designation with a reason", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({ data: {} });
    tab("group_admin", CI);
    await userEvent.click(await screen.findByTestId("devsecops-revoke-key"));
    await userEvent.type(
      screen.getByTestId("devsecops-reason-input"),
      "rotated",
    );
    await userEvent.click(screen.getByTestId("devsecops-reason-confirm"));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(
        "/v1/projects/p1/security-checks/secret_detection/baseline-keys/b1/revoke",
        { reason: "rotated" },
      ),
    );
  });
});

describe("around the tab", () => {
  it("shows the maturity band on Overview with a link to the tab", async () => {
    renderUi(<OverviewMaturityBand projectId="p1" />, "");
    const band = await screen.findByTestId("overview-devsecops-maturity");
    expect(within(band).getByRole("link")).toHaveAttribute(
      "href",
      "/projects/p1?tab=devsecops",
    );
  });

  it("shows designations and refused uploads under a key", async () => {
    responses["/v1/api-keys/k1/upload-rejections"] = {
      api_key_id: "k1",
      window_hours: 24,
      total: 2,
      items: [
        {
          status_code: 403,
          problem_type: "https://x/problems/forbidden",
          count: 2,
          last_rejected_at: "2026-12-01T00:00:00Z",
        },
      ],
    };
    renderUi(
      <KeyUploadInfo
        apiKey={
          {
            id: "k1",
            revoked_at: null,
            baseline_designations: [
              { project_id: "p1", project_name: "Shop", check_type: "sast" },
            ],
          } as never
        }
      />,
    );
    expect(
      screen.getByTestId("integrations-key-baseline"),
    ).toHaveTextContent("Shop SAST");
    await userEvent.click(
      await screen.findByTestId("integrations-key-rejections"),
    );
    expect(
      screen.getByTestId("integrations-key-rejection-list"),
    ).toHaveTextContent("403 forbidden, count 2");
  });

  it("counts DAST runs after deployment whatever triggered them", () => {
    expect(runsByStage("dast", { ...NO_RUNS, push: 2, manual: 1 })).toEqual({
      pre_commit: 0,
      pull_request: 0,
      build: 0,
      post_deploy: 3,
    });
  });
});
