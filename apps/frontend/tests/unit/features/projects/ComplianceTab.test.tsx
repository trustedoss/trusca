/**
 * ComplianceTab — unit tests.
 *
 * The W4-C sub-tab wrapper was replaced with a single unified grid keyed on
 * licenses with obligations embedded inline. These tests validate:
 *
 *   1. Loading skeleton → empty state path when the grid carries 0 rows.
 *   2. A fully-populated row mounts category badge, affected components
 *      preview, and obligation chips.
 *   3. Category filter changes pass through to the wire layer at offset 0.
 *   4. ``has obligations`` toggle filters down to obligation-carrying rows.
 *   5. Clicking a row opens the License drawer (URL ``?license=`` set).
 *   6. Backward-compat: ``?cview=obligations`` boots the grid with the
 *      has_obligations filter applied.
 *
 * Mocking
 *   - ``complianceApi.listProjectCompliance`` is mocked so the component
 *     renders without a backend.
 *   - ``react-virtuoso`` is stubbed with a plain renderer so all rows mount
 *     in jsdom.
 *   - ``licensesApi.getLicenseFinding`` is mocked because the LicenseDrawer
 *     is rendered in-tree (a row click should still open it cleanly).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type React from "react";
import { MemoryRouter, useSearchParams } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  ComplianceListResponse,
  ComplianceRow,
} from "@/features/projects/api/complianceApi";
import { ComplianceTab } from "@/features/projects/components/ComplianceTab";
import { ProblemError } from "@/lib/problem";

vi.mock("@/features/projects/api/complianceApi", async () => {
  return {
    listProjectCompliance: vi.fn(),
  };
});

vi.mock("@/features/projects/api/licensesApi", async () => {
  return {
    getLicenseFinding: vi.fn().mockRejectedValue(new Error("not under test")),
    // Real value re-exported so the grid's conflict facet builds. The
    // set-equality guard against the backend lives in
    // tests/unit/contracts/catalogMirrors.test.ts.
    CONFLICT_VERDICT_VALUES: [
      "incompatible",
      "conditional",
      "unknown",
      "compatible",
    ] as const,
  };
});

vi.mock("@/lib/licensePoliciesApi", async () => {
  return {
    // The waive strip reads the effective team policy; a 404 → null (no
    // exceptions yet). Mutations are not exercised by the grid tests.
    getTeamPolicy: vi.fn().mockRejectedValue(new Error("no team policy")),
    addTeamLicenseException: vi.fn(),
    deleteTeamLicenseException: vi.fn(),
  };
});

// The obligation drawer opened by a chip fetches its own detail. Stubbing the
// hook keeps these tests about the route into it; the drawer's own contents
// are covered by ObligationDrawer.test.tsx.
vi.mock("@/features/projects/api/useObligation", () => ({
  useObligation: () => ({ data: undefined, isLoading: true, isError: false }),
}));

vi.mock("react-virtuoso", () => ({
  Virtuoso: <T,>({
    data,
    itemContent,
  }: {
    data: T[];
    itemContent: (index: number, item: T) => React.ReactNode;
  }) => (
    <div data-testid="virtuoso-stub">
      {data.map((item, idx) => (
        <div key={idx}>{itemContent(idx, item)}</div>
      ))}
    </div>
  ),
}));

import { listProjectCompliance } from "@/features/projects/api/complianceApi";

const mockedList = vi.mocked(listProjectCompliance);

// M-21 — the toolbar's NOTICE group downloads through useNotice. Mock the
// hook (same pattern as ReportsTab.test.tsx) so a click is observable without
// exercising the blob-download path (jsdom has no URL.createObjectURL).
const { noticeDownload, noticeState } = vi.hoisted(() => ({
  noticeDownload: vi.fn(),
  noticeState: { error: null as Error | null },
}));
vi.mock("@/features/projects/api/useNotice", () => ({
  useNotice: () => ({
    download: noticeDownload,
    isLoading: false,
    error: noticeState.error,
    lastResult: null,
  }),
}));

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

function row(
  spdxId: string,
  overrides: Partial<ComplianceRow> = {},
): ComplianceRow {
  const slug = spdxId.toLowerCase().replace(/[^a-z0-9]/g, "0");
  const id =
    overrides.license_finding_id ??
    `00000000-0000-0000-0000-${slug.padEnd(12, "0").slice(0, 12)}`;
  return {
    license_finding_id: id,
    license_id: overrides.license_id ?? `lic-${spdxId}`,
    spdx_id: spdxId,
    license_name: overrides.license_name ?? spdxId,
    category: overrides.category ?? "allowed",
    category_source: overrides.category_source ?? "static",
    kind: overrides.kind ?? "concluded",
    affected_component_count: overrides.affected_component_count ?? 1,
    affected_components: overrides.affected_components ?? [
      {
        component_version_id: `cv-${spdxId}`,
        name: `${spdxId}-lib`,
        version: "1.0.0",
        purl: null,
      },
    ],
    obligations: overrides.obligations ?? [],
    notice_required: overrides.notice_required ?? false,
    category_override_source: overrides.category_override_source ?? null,
    conflict: overrides.conflict ?? null,
  };
}

function response(
  items: ComplianceRow[],
  total = items.length,
  overrides: Partial<ComplianceListResponse> = {},
): ComplianceListResponse {
  return {
    items,
    distribution: { forbidden: 0, conditional: 0, allowed: 0, unknown: 0 },
    total,
    limit: 100,
    offset: 0,
    generated_at: "2026-05-27T00:00:00Z",
    declared_license: null,
    conflict_summary: null,
    ...overrides,
  };
}

/** MemoryRouter keeps the URL out of `window.location`, so read it here. */
function SearchProbe() {
  const [params] = useSearchParams();
  return <span data-testid="search-probe">{params.toString()}</span>;
}

function renderTab(initialEntries: string[] = ["/projects/proj-1"]) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={initialEntries}>
        <ComplianceTab projectId="proj-1" projectName="Demo" />
        <SearchProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function renderTabAsTeamAdmin(initialEntries: string[] = ["/projects/proj-1"]) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={initialEntries}>
        <ComplianceTab
          projectId="proj-1"
          projectName="Demo"
          teamId="00000000-0000-0000-0000-team00000001"
          projectRole="group_admin"
        />
        <SearchProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ComplianceTab unified grid", () => {
  beforeEach(() => {
    mockedList.mockReset();
    noticeDownload.mockReset().mockResolvedValue(undefined);
    noticeState.error = null;
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  // ─── M-21 — NOTICE download on the Compliance toolbar ───────────────────

  it("renders the NOTICE download group on the toolbar", async () => {
    mockedList.mockResolvedValue(response([]));
    renderTab();

    await waitFor(() => {
      expect(screen.getByTestId("compliance-toolbar")).toBeInTheDocument();
    });
    const group = screen.getByTestId("compliance-notice-download");
    expect(group).toBeInTheDocument();
    // Its own group at the toolbar's end, not one more control among the
    // filters, and labelled by the file it produces.
    expect(screen.getByTestId("compliance-filters")).not.toContainElement(group);
    expect(screen.getByTestId("compliance-toolbar").lastElementChild).toBe(group);
    expect(group).toHaveTextContent("NOTICE file");
    // Format select defaults to text; both formats are offered.
    const select = screen.getByTestId(
      "compliance-notice-format",
    ) as HTMLSelectElement;
    expect(select.value).toBe("text");
    expect(
      Array.from(select.options).map((o) => o.value),
    ).toEqual(["text", "html"]);
    expect(
      screen.getByTestId("compliance-notice-action"),
    ).toBeInTheDocument();
  });

  it("shows a NOTICE download failure translated, not as the server's English", async () => {
    noticeState.error = new ProblemError("database unavailable", {
      status: 500,
      title: "Internal Server Error",
      detail: "database unavailable",
      problem: null,
    });
    mockedList.mockResolvedValue(response([]));
    renderTab();

    const err = await screen.findByTestId("compliance-notice-error");
    expect(err).toHaveTextContent("The NOTICE file could not be downloaded.");
    expect(err).not.toHaveTextContent("database unavailable");
  });

  it("downloads the NOTICE in the selected format", async () => {
    mockedList.mockResolvedValue(response([]));
    renderTab();

    const action = await screen.findByTestId("compliance-notice-action");

    // Default format → text.
    await userEvent.click(action);
    expect(noticeDownload).toHaveBeenCalledWith({ format: "text" });

    // Switch to HTML → the next download carries the new format.
    await userEvent.selectOptions(
      screen.getByTestId("compliance-notice-format"),
      "html",
    );
    await userEvent.click(action);
    expect(noticeDownload).toHaveBeenLastCalledWith({ format: "html" });
  });

  it("shows the empty state when the grid returns 0 rows", async () => {
    mockedList.mockResolvedValue(response([]));
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("compliance-empty")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("compliance-virtual")).not.toBeInTheDocument();
  });

  it("renders rows with category badge, affected chip, and obligation chip", async () => {
    mockedList.mockResolvedValue(
      response([
        row("GPL-3.0-only", {
          category: "forbidden",
          affected_component_count: 5,
          affected_components: [
            {
              component_version_id: "cv-a",
              name: "alpha",
              version: "1.0.0",
              purl: null,
            },
          ],
          obligations: [
            {
              obligation_id: "ob-1",
              kind: "source-disclosure",
              summary: "Disclose corresponding source.",
              summary_ko: null,
            },
          ],
          notice_required: true,
        }),
      ]),
    );
    renderTab();

    const rowEl = await screen.findByTestId("compliance-row");
    expect(rowEl).toHaveAttribute("data-spdx-id", "GPL-3.0-only");
    expect(rowEl).toHaveAttribute("data-category", "forbidden");
    expect(rowEl).toHaveAttribute("data-has-obligations", "true");
    expect(rowEl).toHaveAttribute("data-notice-required", "true");

    // Category badge + obligation chip mount.
    expect(
      screen.getByTestId("license-category-badge-forbidden"),
    ).toBeInTheDocument();
    const chip = screen.getByTestId("compliance-obligation-chip");
    expect(chip).toHaveAttribute("data-kind", "source-disclosure");
    // Truncated chips keep their full label reachable through the tooltip.
    expect(chip.getAttribute("title")).toContain(
      screen.getByTestId("compliance-obligation-chip-open").textContent ?? "",
    );

    // Affected preview shows the chip + remaining count (1 shown, 5 total).
    expect(screen.getByText("alpha@1.0.0")).toBeInTheDocument();
    expect(
      screen.getByTestId("compliance-row-affected-more"),
    ).toHaveTextContent("+4 more");
  });

  it("filters by category when the user picks one in the toolbar", async () => {
    mockedList.mockResolvedValue(response([]));
    renderTab();

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalled();
    });
    mockedList.mockClear();

    // Open the category MultiSelect and pick "forbidden".
    await userEvent.click(screen.getByTestId("compliance-category-filter"));
    const options = await screen.findAllByTestId(
      "compliance-category-filter-option",
    );
    const forbiddenOption = options.find(
      (el) => el.getAttribute("data-value") === "forbidden",
    );
    expect(forbiddenOption).toBeDefined();
    await userEvent.click(forbiddenOption as HTMLElement);

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalled();
    });
    const lastCall = mockedList.mock.calls.at(-1);
    expect(lastCall?.[1]?.categories).toEqual(["forbidden"]);
    expect(lastCall?.[1]?.offset).toBe(0);
  });

  it("filters by has_obligations when the switch is toggled on", async () => {
    mockedList.mockResolvedValue(response([]));
    renderTab();

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalled();
    });
    mockedList.mockClear();

    await userEvent.click(screen.getByTestId("compliance-has-obligations"));

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalled();
    });
    const lastCall = mockedList.mock.calls.at(-1);
    expect(lastCall?.[1]?.has_obligations).toBe(true);
  });

  it("opens the License drawer on row click (URL ?license= set)", async () => {
    mockedList.mockResolvedValue(
      response([
        row("MIT", {
          license_finding_id: "lf-mit-1",
        }),
      ]),
    );
    renderTab();
    // The row is a container <div>; the drawer-open affordance is the inner
    // button (the waive controls, themselves buttons, live alongside it).
    const r = await screen.findByTestId("compliance-row-open");
    await userEvent.click(r);

    // LicenseDrawer renders inside a Sheet — we assert on the URL fragment
    // (the drawer state's single source of truth). Use a sentinel via a
    // visible affordance: the drawer wraps content in a Sheet whose
    // role="dialog" mounts when ``open`` is true.
    await waitFor(() => {
      // Drawer mount → role="dialog" appears in the DOM.
      expect(screen.getAllByRole("dialog").length).toBeGreaterThan(0);
    });
  });

  it("gives a forbidden row one waive control, however many components it lists", async () => {
    mockedList.mockResolvedValue(
      response([
        row("GPL-2.0-only", {
          category: "forbidden",
          affected_component_count: 3,
          affected_components: [
            {
              component_version_id: "cv-pyphen",
              name: "pyphen",
              version: "0.14.0",
              purl: "pkg:pypi/pyphen@0.14.0",
            },
            {
              component_version_id: "cv-chardet",
              name: "chardet",
              version: "5.2.0",
              purl: "pkg:pypi/chardet@5.2.0",
            },
            {
              // No purl: a waiver cannot be scoped to it, so it is no target.
              component_version_id: "cv-vendored",
              name: "vendored",
              version: "1.0.0",
              purl: null,
            },
          ],
        }),
      ]),
    );
    renderTabAsTeamAdmin();

    const rowEl = await screen.findByTestId("compliance-row");
    expect(rowEl).toHaveAttribute(
      "data-waivable-purls",
      "pkg:pypi/pyphen@0.14.0 pkg:pypi/chardet@5.2.0",
    );
    // One trigger in the row's own cell, not one per component on a second
    // line (that line is what made forbidden rows three times the height).
    const cell = screen.getByTestId("compliance-row-waive");
    const triggers = screen.getAllByTestId("license-waive-open");
    expect(triggers).toHaveLength(1);
    expect(cell).toContainElement(triggers[0]);
    expect(triggers[0]).toBeEnabled();

    // The component choice is in the dialog: the two purl-carrying ones.
    await userEvent.click(triggers[0]);
    const targets = await screen.findAllByTestId("compliance-waive-component");
    expect(targets.map((el) => el.getAttribute("data-component-purl"))).toEqual(
      ["pkg:pypi/pyphen@0.14.0", "pkg:pypi/chardet@5.2.0"],
    );
  });

  it("clicks inside the waive dialog do not open the licence drawer", async () => {
    mockedList.mockResolvedValue(
      response([
        row("GPL-2.0-only", {
          category: "forbidden",
          affected_components: [
            {
              component_version_id: "cv-pyphen",
              name: "pyphen",
              version: "0.14.0",
              purl: "pkg:pypi/pyphen@0.14.0",
            },
          ],
        }),
      ]),
    );
    renderTabAsTeamAdmin();

    await userEvent.click(await screen.findByTestId("license-waive-open"));
    // The dialog sits in a portal, but React bubbles its events through the
    // row, whose own click handler opens the licence drawer.
    await userEvent.click(await screen.findByTestId("license-waive-reason"));
    expect(screen.getByTestId("search-probe")).not.toHaveTextContent("license=");
  });

  it("omits the waive control on allowed rows", async () => {
    mockedList.mockResolvedValue(
      response([
        row("MIT", {
          category: "allowed",
          affected_components: [
            {
              component_version_id: "cv-mit",
              name: "leftpad",
              version: "1.0.0",
              purl: "pkg:npm/leftpad@1.0.0",
            },
          ],
        }),
      ]),
    );
    renderTabAsTeamAdmin();

    const rowEl = await screen.findByTestId("compliance-row");
    // The cell stays so the columns line up; it is just empty.
    expect(screen.getByTestId("compliance-row-waive")).toBeEmptyDOMElement();
    expect(screen.queryByTestId("license-waive-open")).not.toBeInTheDocument();
    expect(rowEl).not.toHaveAttribute("data-waivable");
  });

  it("backward-compat: ?cview=obligations boots with has_obligations=true", async () => {
    mockedList.mockResolvedValue(response([]));
    renderTab(["/projects/proj-1?cview=obligations"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalled();
    });
    // The first call (or any call) should carry has_obligations=true because
    // the cview redirect runs synchronously on mount before the query fires.
    const seenHasObligations = mockedList.mock.calls.some(
      ([, params]) => params?.has_obligations === true,
    );
    expect(seenHasObligations).toBe(true);
    // The toggle visibly reflects the auto-applied filter.
    expect(screen.getByTestId("compliance-has-obligations")).toBeChecked();
  });

  // --- gap #27: outbound-license conflict --------------------------------

  it("says nothing was assessed when no outbound license is declared", async () => {
    mockedList.mockResolvedValue(response([row("MIT")]));
    renderTab();

    await screen.findByTestId("compliance-row");
    // The distinction the whole feature rests on: an empty verdict column is
    // not a clean result, so the tab says so instead of showing nothing.
    expect(
      screen.getByTestId("compliance-outbound-undeclared"),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("license-conflict-badge")).toBeNull();
    // The filter is hidden, not disabled — it could only ever return nothing.
    expect(screen.queryByTestId("compliance-conflict-filter")).toBeNull();
  });

  it("renders a verdict badge per row once an outbound license is declared", async () => {
    mockedList.mockResolvedValue(
      response(
        [
          row("GPL-3.0-only", {
            conflict: {
              verdict: "incompatible",
              why: "Distributing a combined work requires the whole work to be offered under the copyleft license.",
              dependency_class: "strong-copyleft",
            },
          }),
          row("MIT", {
            conflict: {
              verdict: "compatible",
              why: "Both are permissive; keep the notices.",
              dependency_class: "permissive",
            },
          }),
        ],
        2,
        {
          declared_license: "Apache-2.0",
          conflict_summary: {
            incompatible: 1,
            conditional: 0,
            unknown: 0,
            compatible: 1,
          },
        },
      ),
    );
    renderTab();

    await screen.findAllByTestId("compliance-row");
    const badges = screen.getAllByTestId("license-conflict-badge");
    expect(badges.map((b) => b.getAttribute("data-verdict"))).toEqual([
      "incompatible",
      "compatible",
    ]);
    // The reason travels with the verdict rather than being re-derived here.
    expect(badges[0].getAttribute("title")).toContain("copyleft license");
    // The scan-wide count is visible before the user pages to the bad row.
    expect(
      screen.getByTestId("compliance-conflict-count-incompatible"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("compliance-outbound")).toHaveTextContent(
      "Apache-2.0",
    );
  });

  it("passes the verdict filter through to the API", async () => {
    mockedList.mockResolvedValue(
      response([row("MIT")], 1, {
        declared_license: "Apache-2.0",
        conflict_summary: {
          incompatible: 0,
          conditional: 0,
          unknown: 0,
          compatible: 1,
        },
      }),
    );
    renderTab();

    await screen.findByTestId("compliance-row");
    const select = screen.getByTestId("compliance-conflict-filter");
    await userEvent.selectOptions(select, "incompatible");

    await waitFor(() => {
      const sent = mockedList.mock.calls.some(
        ([, params]) => params?.conflict === "incompatible",
      );
      expect(sent).toBe(true);
    });
    // URL mirroring is asserted end-to-end in the Playwright spec; MemoryRouter
    // keeps its history off window.location, so there is nothing to read here.
    expect(select).toHaveValue("incompatible");
  });

  // ─── N15: the obligation chips are the way into the fulfilment record ───
  //
  // This is the reachability half of the feature. The record has an endpoint,
  // a drawer and a full set of tests, and none of that matters if no click in
  // the running app arrives at it. The chips were plain badges until now, and
  // the drawer they open was unrouted.

  it("a chip opens the obligation drawer rather than the licence one", async () => {
    mockedList.mockResolvedValue(
      response([
        row("MIT", {
          obligations: [
            {
              obligation_id: "obg-1",
              kind: "attribution",
              summary: "Preserve the copyright notice.",
              summary_ko: null,
            },
          ],
        }),
      ]),
    );
    renderTab();

    await userEvent.click(
      await screen.findByTestId("compliance-obligation-chip-open"),
    );

    // The drawer reads its own endpoint, which is mocked away here; the URL is
    // what proves the click landed on the obligation and not on the row
    // underneath it.
    await waitFor(() => {
      expect(screen.getByTestId("search-probe")).toHaveTextContent(
        "obligation=obg-1",
      );
    });
    expect(screen.getByTestId("search-probe")).not.toHaveTextContent("license=");
  });

  it("opens the drawer for a deep link into one obligation", async () => {
    // The tab used to delete this key on mount as a leftover from a retired
    // sub-view. That mount rewrite does not run under MemoryRouter, so this
    // test covers the deep link reaching the drawer and the E2E scenario in
    // `obligations.spec.ts` covers the key surviving the rewrite.
    mockedList.mockResolvedValue(response([row("MIT")]));
    renderTab(["/projects/proj-1?cview=licenses&obligation=obg-1"]);

    // The open drawer is the assertion, not the URL: the mount effect that
    // tidies legacy keys runs after the first paint, so a URL read taken too
    // early would pass against a rewrite that had not happened yet. The drawer
    // is downstream of whatever the URL settles on.
    await screen.findByTestId("compliance-row");
    expect(await screen.findByTestId("obligation-drawer")).toBeInTheDocument();
    expect(screen.getByTestId("search-probe")).toHaveTextContent(
      "obligation=obg-1",
    );
  });


  it("shows at most two obligation chips and a +N marker for the rest", async () => {
    const ob = (n: number) => ({
      obligation_id: `ob-${n}`,
      kind: "source-disclosure",
      summary: "Disclose.",
      summary_ko: null,
    });
    mockedList.mockResolvedValue(
      response([row("GPL-3.0-only", { obligations: [ob(1), ob(2), ob(3), ob(4)] })]),
    );
    renderTab();
    await screen.findByTestId("compliance-row");
    expect(screen.getAllByTestId("compliance-obligation-chip")).toHaveLength(2);
    expect(screen.getByTestId("compliance-row-obligations-more")).toHaveTextContent(
      "+2",
    );
  });

  it("drops the Affected column when no loaded license lists a component", async () => {
    mockedList.mockResolvedValue(
      response([
        row("MIT", { affected_component_count: 0, affected_components: [] }),
      ]),
    );
    renderTab();
    await screen.findByTestId("compliance-header");
    expect(screen.queryByTestId("compliance-row-affected")).toBeNull();
    const headers = within(screen.getByTestId("compliance-header")).getAllByRole(
      "columnheader",
    );
    const cells = within(screen.getAllByTestId("compliance-row")[0]).getAllByRole(
      "cell",
    );
    expect(cells).toHaveLength(headers.length);
    expect(headers.map((h) => h.textContent)).not.toContain("Affected");
  });

  it("keeps the Affected column when a license lists components", async () => {
    mockedList.mockResolvedValue(
      response([row("MIT", { affected_component_count: 2 })]),
    );
    renderTab();
    await screen.findByTestId("compliance-row-affected");
  });
});
