import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { EvidencePage } from "@/features/devsecops/EvidencePage";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

import { organizationEvidence } from "./fixtures";

let failWith: unknown;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  failWith = null;
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    if (url !== "/v1/dashboard/evidence/iso-18974") throw new Error(`unexpected GET ${url}`);
    if (failWith) throw failWith;
    return { data: organizationEvidence() };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/devsecops/evidence"]}>
        <EvidencePage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("organization evidence page", () => {
  it("puts the API's not-a-certification notice above the items", async () => {
    renderPage();
    const notice = await screen.findByTestId("evidence-notice");
    expect(notice).toHaveAttribute("role", "note");
    expect(notice).toHaveAttribute("data-code", "not_a_certification");
    expect(notice).toHaveTextContent("It is not a certification.");
    expect(
      notice.compareDocumentPosition(screen.getByTestId("evidence-items")) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  it("lets a keyboard user reach the horizontally scrolling items table", async () => {
    renderPage();
    await screen.findByTestId("evidence-items");
    const region = screen.getByTestId("evidence-items-scroll");
    expect(region).toHaveAttribute("tabindex", "0");
    expect(region).toHaveAttribute("role", "region");
    expect(region).toHaveAccessibleName();
  });

  it("marks the evidence view as the current one in the sub navigation", async () => {
    renderPage();
    await screen.findByTestId("evidence-items");
    expect(screen.getByTestId("devsecops-subnav-evidence")).toHaveAttribute("aria-current", "page");
    expect(screen.getByTestId("devsecops-subnav-overview")).not.toHaveAttribute("aria-current");
  });

  it("counts projects per item and leaves the count out for out-of-scope items", async () => {
    renderPage();
    const partial = await screen.findByTestId("evidence-item-4_3_2_1");
    expect(partial).toHaveAttribute("data-state", "partial");
    expect(partial).toHaveTextContent("Partly recorded");
    expect(partial).toHaveTextContent("1 of 3 projects");
    expect(partial).toHaveTextContent("Partly recorded: 1");

    const outside = screen.getByTestId("evidence-item-4_1_1");
    expect(outside).toHaveTextContent("Out of scope");
    expect(outside).not.toHaveTextContent("projects");
    expect(outside).toHaveTextContent("03-policy-generator");
    expect(outside).toHaveTextContent("output/policy/oss-policy.md");
  });

  it("totals the items by state", async () => {
    renderPage();
    expect(await screen.findByTestId("evidence-total-out_of_scope")).toHaveTextContent("5 items");
    expect(screen.getByTestId("evidence-total-recorded")).toHaveTextContent(/1 item$/);
  });

  it("keeps secret detection apart from the checks beyond the standard", async () => {
    renderPage();
    const other = await screen.findByTestId("evidence-other-checks");
    const unlinked = within(other).getByTestId("evidence-other-no_linked_item");
    const beyond = within(other).getByTestId("evidence-other-beyond_standard");
    expect(unlinked).toHaveTextContent("No linked item in the Trusted OSS mapping");
    expect(within(unlinked).getByTestId("evidence-other-check-secret_detection")).toHaveTextContent(
      "Applied in 2 of 3 projects",
    );
    expect(within(beyond).queryByTestId("evidence-other-check-secret_detection")).toBeNull();
    expect(within(beyond).getByTestId("evidence-other-check-sast")).toBeInTheDocument();
    expect(within(beyond).getByTestId("evidence-other-check-dast")).toBeInTheDocument();
  });

  it("draws no item when the catalog could not be read", async () => {
    failWith = new ProblemError("boom", {
      status: 503,
      title: "Service Unavailable",
      detail: "",
      problem: null,
    });
    renderPage();
    expect(await screen.findByTestId("evidence-page-error")).toHaveTextContent(
      "Could not load the ISO/IEC 18974 evidence.",
    );
    expect(screen.queryByTestId("evidence-items")).toBeNull();
  });

  it("shows the Korean notice and item text in Korean", async () => {
    await i18n.changeLanguage("ko");
    renderPage();
    expect(await screen.findByTestId("evidence-notice")).toHaveTextContent("인증이 아닙니다.");
    expect(screen.getByTestId("evidence-item-4_3_2_1")).toHaveTextContent(
      "알려진 취약점을 탐지하고 해결하는 절차",
    );
    expect(screen.getByTestId("evidence-item-4_1_1")).toHaveTextContent("포털 범위 밖");
  });
});
