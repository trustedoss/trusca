import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DevSecOpsTab } from "@/features/projects/devsecops/DevSecOpsTab";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

import { projectEvidence } from "./fixtures";

let evidenceFails: unknown;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  evidenceFails = null;
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    if (url === "/v1/projects/p1/evidence/iso-18974") {
      if (evidenceFails) throw evidenceFails;
      return { data: projectEvidence() };
    }
    // The check summary never answers: the evidence view must not wait on it.
    if (url === "/v1/projects/p1/security-checks") return new Promise(() => {});
    throw new Error(`unexpected GET ${url}`);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function Search() {
  return <span data-testid="search">{useLocation().search}</span>;
}

function renderTab(search: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/projects/p1${search}`]}>
        <DevSecOpsTab projectId="p1" role="viewer" defaultBranch="main" />
        <Search />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("project evidence view", () => {
  it("opens from the URL and does not wait on the check summary", async () => {
    renderTab("?tab=devsecops&view=evidence");
    expect(await screen.findByTestId("devsecops-evidence")).toBeInTheDocument();
    expect(screen.getByTestId("evidence-notice")).toHaveTextContent("It is not a certification.");
    expect(screen.queryByTestId("devsecops-loading")).toBeNull();
  });

  it("is reached from the view switcher and kept in ?view=", async () => {
    const user = userEvent.setup();
    renderTab("?tab=devsecops");
    await user.click(screen.getByTestId("devsecops-view-evidence"));
    expect(screen.getByTestId("search")).toHaveTextContent("?tab=devsecops&view=evidence");
    expect(await screen.findByTestId("devsecops-evidence")).toBeInTheDocument();
    await user.click(screen.getByTestId("devsecops-view-posture"));
    expect(screen.getByTestId("search")).toHaveTextContent("?tab=devsecops");
    expect(screen.getByTestId("search")).not.toHaveTextContent("view=");
  });

  it("links each record to the tab that holds it", async () => {
    renderTab("?tab=devsecops&view=evidence");
    const sbom = await screen.findByTestId("evidence-item-4_3_1_1");
    expect(within(sbom).getByRole("link", { name: "Release snapshots" })).toHaveAttribute(
      "href",
      "/projects/p1?tab=releases",
    );
    // No screen shows the scan schedule, so it is named without a link.
    expect(within(sbom).getByText("Scan schedule").closest("a")).toBeNull();

    const runs = screen.getByTestId("evidence-item-4_3_2_1");
    expect(within(runs).getByRole("link", { name: "SCA runs" })).toHaveAttribute(
      "href",
      "/projects/p1?tab=devsecops",
    );
    expect(runs).toHaveTextContent("Recorded");
  });

  it("summarises the records the states come from", async () => {
    renderTab("?tab=devsecops&view=evidence");
    const records = await screen.findByTestId("devsecops-evidence-records");
    expect(records).toHaveTextContent("Active");
    expect(records).toHaveTextContent("1 release labels");
    expect(records).toHaveTextContent("Last finding status changeNone yet");
  });

  it("shows each unlinked check with its state, secret detection apart", async () => {
    renderTab("?tab=devsecops&view=evidence");
    const unlinked = await screen.findByTestId("evidence-other-no_linked_item");
    expect(within(unlinked).getByTestId("evidence-other-check-secret_detection")).toHaveTextContent(
      "Applied",
    );
    expect(
      within(screen.getByTestId("evidence-other-beyond_standard")).getByTestId(
        "evidence-other-check-iac",
      ),
    ).toHaveTextContent("Not applicable");
  });

  it("says the read failed instead of drawing items", async () => {
    evidenceFails = new ProblemError("gone", {
      status: 404,
      title: "Not Found",
      detail: "",
      problem: null,
    });
    renderTab("?tab=devsecops&view=evidence");
    expect(await screen.findByTestId("devsecops-evidence-error")).toBeInTheDocument();
    expect(screen.queryByTestId("evidence-items")).toBeNull();
  });
});
