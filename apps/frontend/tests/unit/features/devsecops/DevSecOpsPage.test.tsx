import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DevSecOpsPage } from "@/features/devsecops/DevSecOpsPage";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

import { dashboard } from "./fixtures";

let response: unknown;
let failWith: unknown;
const calls: { url: string; params?: Record<string, unknown> }[] = [];

beforeEach(async () => {
  await i18n.changeLanguage("en");
  response = dashboard();
  failWith = null;
  calls.length = 0;
  vi.spyOn(api, "get").mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
    calls.push({ url, params: config?.params });
    if (url !== "/v1/dashboard/devsecops") throw new Error(`unexpected GET ${url}`);
    if (failWith) throw failWith;
    return { data: response };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function Where() {
  const location = useLocation();
  return <span data-testid="where">{`${location.pathname}${location.search}`}</span>;
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/devsecops"]}>
        <Routes>
          <Route path="/devsecops" element={<DevSecOpsPage />} />
          <Route path="*" element={<Where />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("DevSecOps page", () => {
  it("shows skeletons while loading", async () => {
    vi.mocked(api.get).mockImplementation(() => new Promise(() => {}));
    renderPage();
    expect(screen.getByTestId("devsecops-page-loading")).toHaveAttribute("aria-busy", "true");
  });

  it("groups the matrix by team, one row per project and one state per check", async () => {
    renderPage();
    const matrix = await screen.findByTestId("devsecops-matrix");
    const payments = within(matrix).getByTestId("devsecops-team-t1");
    expect(within(payments).getByRole("rowheader", { name: /Payments/ })).toBeInTheDocument();
    expect(within(payments).getAllByRole("row")).toHaveLength(3);
    expect(within(matrix).getByTestId("devsecops-team-t2")).toHaveTextContent("mobile-bff");

    const failed = screen.getByTestId("devsecops-cell-p1-container");
    expect(failed).toHaveAttribute("data-state", "failed");
    expect(failed).toHaveTextContent("Last run failed");
    expect(screen.getByTestId("devsecops-cell-p2-sast")).toHaveTextContent("Not applicable");
    expect(screen.getByTestId("devsecops-cell-p2-dast")).toHaveTextContent("Stale");
    expect(screen.getByTestId("devsecops-cell-p1-secret_detection")).toHaveTextContent("No runs");

    const link = within(screen.getByTestId("devsecops-row-p2")).getByRole("link", { name: "ledger" });
    expect(link).toHaveAttribute("href", "/projects/p2?tab=devsecops");
  });

  it("gives every state its own icon, so no state is told by colour alone", async () => {
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    const iconOf = (testId: string) =>
      screen.getByTestId(testId).querySelector("svg")?.getAttribute("class") ?? "";
    const icons = new Set(
      [
        "devsecops-cell-p1-sca", // covered
        "devsecops-cell-p2-dast", // stale
        "devsecops-cell-p1-container", // failed
        "devsecops-cell-p1-secret_detection", // never
        "devsecops-cell-p2-sast", // not_applicable
      ].map(iconOf),
    );
    expect(icons.size).toBe(5);
    expect([...icons].every((name) => name.includes("octicon"))).toBe(true);
  });

  it("splits level 3 by whether a check was declared not applicable", async () => {
    renderPage();
    await screen.findByTestId("devsecops-distribution");
    expect(screen.getByTestId("devsecops-bucket-level_3")).toHaveTextContent(
      "Level 3: systematic, every check runs0",
    );
    expect(screen.getByTestId("devsecops-bucket-level_3_na")).toHaveTextContent(
      "Level 3: systematic, with checks declared not applicable1",
    );
    expect(screen.getByTestId("devsecops-bucket-level_4")).toHaveTextContent("No rule yet");
    // The row of the project that reached level 3 with declarations says so.
    expect(within(screen.getByTestId("devsecops-row-p2")).getByTestId("devsecops-matrix-level")).toHaveTextContent(
      "Level 3: systematic(including 2 not applicable)",
    );
  });

  it("counts the applied rate over the cells that apply", async () => {
    renderPage();
    expect(await screen.findByTestId("devsecops-card-applied-value")).toHaveTextContent("50%");
    expect(screen.getByTestId("devsecops-card-applied")).toHaveTextContent(
      "8 of 16 required cells applied. 2 not applicable cells left out.",
    );
    expect(screen.getByTestId("devsecops-card-never-value")).toHaveTextContent("7 cells");
    expect(screen.getByTestId("devsecops-card-level3-value")).toHaveTextContent("1 / 3");
  });

  it("links a recent failure to the project's DevSecOps tab", async () => {
    const user = userEvent.setup();
    renderPage();
    const failure = await screen.findByTestId("devsecops-failure-r1");
    expect(failure).toHaveTextContent("Container");
    expect(failure).toHaveTextContent("Failure reported");
    expect(failure).toHaveTextContent("Trivy 0.57.1");
    await user.click(screen.getByTestId("devsecops-failure-link-r1"));
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=devsecops");
  });

  it("asks for the longer failure window when it is picked", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-failures");
    expect(calls.at(-1)?.params).toEqual({ days: 7 });
    response = dashboard({ failure_window_days: 30, recent_failures: [], recent_failure_count: 0 });
    await user.click(screen.getByTestId("devsecops-failures-days-30"));
    await waitFor(() => expect(calls.at(-1)?.params).toEqual({ days: 30 }));
    expect(await screen.findByTestId("devsecops-failures-empty")).toHaveTextContent(
      "No failure in the last 30 days.",
    );
  });

  it("says how many failures the list leaves out", async () => {
    response = dashboard({ recent_failure_count: 25 });
    renderPage();
    expect(await screen.findByTestId("devsecops-failures-truncated")).toHaveTextContent(
      "Showing the newest 1 of 25.",
    );
  });

  it("reports a truncated matrix above it, and the teams it cut short", async () => {
    const value = dashboard({
      truncated: true,
      team_count: 60,
      shown_team_count: 2,
      project_count: 900,
      shown_project_count: 3,
    });
    value.teams[1].project_count = 40;
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-page-truncated")).toHaveTextContent(
      "Showing 3 of 900 projects across 2 of 60 teams",
    );
    expect(screen.getByTestId("devsecops-team-truncated-t2")).toHaveTextContent("Showing 1 of 40");
    expect(screen.queryByTestId("devsecops-team-truncated-t1")).toBeNull();
  });

  it("says nothing about truncation when the matrix is whole", async () => {
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    expect(screen.queryByTestId("devsecops-page-truncated")).toBeNull();
  });

  it("narrows the matrix with the inline filters", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    expect(screen.getByTestId("devsecops-matrix-count")).toHaveTextContent("3 projects");

    await user.selectOptions(screen.getByTestId("devsecops-filter-state"), "stale");
    expect(screen.getByTestId("devsecops-matrix-count")).toHaveTextContent(/^1 project$/);
    expect(screen.queryByTestId("devsecops-row-p1")).toBeNull();
    expect(screen.getByTestId("devsecops-row-p2")).toBeInTheDocument();

    await user.selectOptions(screen.getByTestId("devsecops-filter-state"), "all");
    await user.selectOptions(screen.getByTestId("devsecops-filter-team"), "t2");
    expect(screen.queryByTestId("devsecops-team-t1")).toBeNull();
    expect(screen.getByTestId("devsecops-row-p3")).toBeInTheDocument();

    await user.selectOptions(screen.getByTestId("devsecops-filter-team"), "all");
    await user.selectOptions(screen.getByTestId("devsecops-filter-level"), "1");
    expect(screen.getByTestId("devsecops-row-p1")).toBeInTheDocument();
    expect(screen.queryByTestId("devsecops-row-p3")).toBeNull();

    await user.selectOptions(screen.getByTestId("devsecops-filter-level"), "all");
    await user.type(screen.getByTestId("devsecops-filter-query"), "zzz");
    expect(screen.getByTestId("devsecops-matrix-no-match")).toBeInTheDocument();
  });

  it("shows the evidence summary with the not-a-certification notice", async () => {
    renderPage();
    const summary = await screen.findByTestId("devsecops-evidence-summary");
    expect(within(summary).getByTestId("devsecops-evidence-total-out_of_scope")).toHaveTextContent("5");
    expect(within(summary).getByTestId("evidence-notice")).toHaveTextContent("It is not a certification.");
    expect(within(summary).getByTestId("devsecops-evidence-open")).toHaveAttribute(
      "href",
      "/devsecops/evidence",
    );
  });

  it("points to CI integration while no project has reported a run", async () => {
    const value = dashboard();
    value.totals.state_counts = { covered: 0, stale: 0, failed: 0, never: 16, not_applicable: 2 };
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-page-no-runs")).toBeInTheDocument();
    expect(screen.getByTestId("devsecops-matrix")).toBeInTheDocument();
  });

  it("does not point to CI integration once something was received", async () => {
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    expect(screen.queryByTestId("devsecops-page-no-runs")).toBeNull();
  });

  it("shows an empty state when there is no project to show", async () => {
    const value = dashboard({ teams: [], team_count: 0, shown_team_count: 0, project_count: 0, shown_project_count: 0 });
    value.totals = { ...value.totals, project_count: 0 };
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-page-empty")).toHaveTextContent("No projects to show");
    expect(screen.queryByTestId("devsecops-matrix")).toBeNull();
  });

  it("says the read failed, and reads again on retry", async () => {
    const user = userEvent.setup();
    failWith = new ProblemError("boom", { status: 500, title: "Internal Server Error", detail: "", problem: null });
    renderPage();
    const error = await screen.findByTestId("devsecops-page-error");
    expect(error).toHaveTextContent("Could not load the DevSecOps overview.");
    failWith = null;
    await user.click(within(error).getByRole("button", { name: "Try again" }));
    expect(await screen.findByTestId("devsecops-matrix")).toBeInTheDocument();
  });

  it("reads in Korean", async () => {
    await i18n.changeLanguage("ko");
    renderPage();
    expect(await screen.findByTestId("devsecops-cell-p1-container")).toHaveTextContent("마지막 실행 실패");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("DevSecOps 현황");
    expect(screen.getByTestId("evidence-notice")).toHaveTextContent("인증이 아닙니다.");
  });
});
