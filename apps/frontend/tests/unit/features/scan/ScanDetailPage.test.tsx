/**
 * ScanDetailPage — unit tests.
 *
 * Mounts the page with a stubbed `useScanWebSocket` (so we drive `logMessages`
 * deterministically) and a mocked `getScan` for the header. The log
 * download's `api.get` is stubbed too, so we never touch the network. Object-URL APIs are
 * stubbed because jsdom has neither `URL.createObjectURL` nor an anchor
 * `click()` that does anything useful.
 *
 * Coverage:
 *   - Page header (short id, status badge, download button).
 *   - Unified log stream renders all stages in order.
 *   - Filter chips: cdxgen / errors / all.
 *   - Empty state shows the i18n key when logMessages is empty.
 *   - Download button: GET /v1/scans/<id>/log through the shared client as a
 *     blob (not a bare fetch), anchor.download filename.
 *   - Download 404 surfaces an inline toast.
 *   - Disabled state while queued + no logs; enabled once a line arrives.
 *   - Auto-scroll pin-to-bottom behaviour.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  ScanLogMessage,
  ScanWebSocketState,
} from "@/hooks/useScanWebSocket";
import { api } from "@/lib/api";
import type { ScanPublic, ScanStatus } from "@/lib/projectsApi";
import { ProblemError } from "@/lib/problem";

// ---------------------------------------------------------------------------
// Module mocks
// ---------------------------------------------------------------------------

// Drive logMessages + status without standing up a real WebSocket. The hook
// is also imported by ScanProgress (the sub-component the page renders); the
// stub returns the same shape so both consumers behave deterministically.
const wsState: {
  logMessages: ScanLogMessage[];
  state: ScanWebSocketState;
  gaveUp: boolean;
  closeCode: number | null;
  isTerminal: boolean;
} = {
  logMessages: [],
  state: "open",
  gaveUp: false,
  closeCode: null,
  isTerminal: false,
};

/** Calls to the hook's `reconnect`, so a rendered button can be proved wired. */
const reconnectSpy = vi.fn();

vi.mock("@/hooks/useScanWebSocket", async () => {
  const actual =
    await vi.importActual<typeof import("@/hooks/useScanWebSocket")>(
      "@/hooks/useScanWebSocket",
    );
  return {
    ...actual,
    useScanWebSocket: () => ({
      state: wsState.state,
      lastMessage: null,
      messages: [],
      logMessages: wsState.logMessages,
      closeCode: wsState.closeCode,
      closeReason: null,
      reconnectAttempt: 0,
      gaveUp: wsState.gaveUp,
      reconnect: reconnectSpy,
      isTerminal: wsState.isTerminal,
    }),
  };
});

vi.mock("@/lib/projectsApi", async () => {
  const actual =
    await vi.importActual<typeof import("@/lib/projectsApi")>(
      "@/lib/projectsApi",
    );
  return { ...actual, getScan: vi.fn() };
});

import { getScan } from "@/lib/projectsApi";
import { ScanDetailPage } from "@/features/scan/ScanDetailPage";
const mockedGetScan = vi.mocked(getScan);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const SCAN_ID = "abcd1234-1111-2222-3333-444455556666";

function scanFixture(overrides: Partial<ScanPublic> = {}): ScanPublic {
  return {
    id: SCAN_ID,
    project_id: "proj-1",
    kind: "source",
    status: "running" as ScanStatus,
    progress_percent: 50,
    current_step: "cdxgen",
    started_at: "2026-05-28T01:00:00Z",
    completed_at: null,
    error_message: null,
    requested_by_user_id: null,
    celery_task_id: "task-1",
    metadata: {},
    release: "v1.2.3",
    project_name: "alpha",
    created_at: "2026-05-28T00:00:00Z",
    updated_at: "2026-05-28T01:00:00Z",
    ...overrides,
  };
}

function logFixture(
  stage: string,
  stream: "stdout" | "stderr",
  line: string,
  ts: string,
): ScanLogMessage {
  return { type: "log", stage, stream, line, ts };
}

function renderPage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/scans/${SCAN_ID}`]}>
        <Routes>
          <Route path="/scans/:scanId" element={<ScanDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

// ---------------------------------------------------------------------------
// Suite
// ---------------------------------------------------------------------------

describe("ScanDetailPage", () => {
  let originalCreateObjectURL: typeof URL.createObjectURL | undefined;
  let originalRevokeObjectURL: typeof URL.revokeObjectURL | undefined;
  let originalFetch: typeof fetch | undefined;

  beforeEach(() => {
    wsState.logMessages = [];
    wsState.state = "open";
    wsState.gaveUp = false;
    wsState.closeCode = null;
    wsState.isTerminal = false;
    reconnectSpy.mockReset();
    mockedGetScan.mockReset();
    mockedGetScan.mockResolvedValue(scanFixture());

    // Stub URL.* for the download path.
    originalCreateObjectURL = URL.createObjectURL;
    originalRevokeObjectURL = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => "blob:mock") as unknown as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn() as unknown as typeof URL.revokeObjectURL;

    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    URL.createObjectURL = originalCreateObjectURL!;
    URL.revokeObjectURL = originalRevokeObjectURL!;
    if (originalFetch !== undefined) {
      globalThis.fetch = originalFetch;
    }
  });

  // ---- 1. Header ----------------------------------------------------------

  it("renders the page header with short id, status badge, and download button", async () => {
    renderPage();

    // Title: scans:detail.title → "Scan {{shortId}}", short = first 8 chars.
    const title = await screen.findByTestId("scan-detail-page-title");
    expect(title).toHaveTextContent("abcd1234");

    // Status badge mounts once getScan resolves.
    await waitFor(() => {
      expect(screen.getByTestId("scan-detail-page-status")).toBeInTheDocument();
    });

    // Download button is always present (gating is by disabled prop).
    expect(screen.getByTestId("scan-detail-page-download")).toBeInTheDocument();
  });

  // ---- 2 & 3 & 4 & 5. Log stream + filtering ------------------------------

  it("renders unified log stream with all stage messages in order", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "resolving packages", "2026-05-28T01:01:00.000Z"),
      logFixture("scancode", "stdout", "detecting licenses", "2026-05-28T01:02:00.000Z"),
      logFixture("trivy", "stderr", "db refresh required", "2026-05-28T01:03:00.000Z"),
    ];
    renderPage();

    const body = await screen.findByTestId("scan-detail-page-log-body");
    expect(body).toBeInTheDocument();
    expect(body).toHaveTextContent("resolving packages");
    expect(body).toHaveTextContent("detecting licenses");
    expect(body).toHaveTextContent("db refresh required");

    // All three rows mounted.
    const rows = body.querySelectorAll('[data-stage]');
    expect(rows).toHaveLength(3);
    // Order: cdxgen, scancode, trivy.
    expect(rows[0]).toHaveAttribute("data-stage", "cdxgen");
    expect(rows[1]).toHaveAttribute("data-stage", "scancode");
    expect(rows[2]).toHaveAttribute("data-stage", "trivy");
  });

  it("filtering by cdxgen chip narrows the list to only cdxgen rows", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "a", "2026-05-28T01:01:00.000Z"),
      logFixture("scancode", "stdout", "b", "2026-05-28T01:02:00.000Z"),
      logFixture("cdxgen", "stdout", "c", "2026-05-28T01:03:00.000Z"),
    ];
    renderPage();

    await screen.findByTestId("scan-detail-page-log-body");
    await userEvent.click(screen.getByTestId("scan-detail-page-filter-cdxgen"));

    const rows = screen
      .getByTestId("scan-detail-page-log-body")
      .querySelectorAll("[data-stage]");
    expect(rows).toHaveLength(2);
    rows.forEach((r) => expect(r).toHaveAttribute("data-stage", "cdxgen"));
  });

  it("errors-only filter narrows to stderr messages across all stages", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "ok", "2026-05-28T01:01:00.000Z"),
      logFixture("cdxgen", "stderr", "warn", "2026-05-28T01:02:00.000Z"),
      logFixture("trivy", "stderr", "boom", "2026-05-28T01:03:00.000Z"),
      logFixture("scancode", "stdout", "ok", "2026-05-28T01:04:00.000Z"),
    ];
    renderPage();

    await screen.findByTestId("scan-detail-page-log-body");
    await userEvent.click(screen.getByTestId("scan-detail-page-filter-errors"));

    const rows = screen
      .getByTestId("scan-detail-page-log-body")
      .querySelectorAll("[data-stream]");
    expect(rows).toHaveLength(2);
    rows.forEach((r) => expect(r).toHaveAttribute("data-stream", "stderr"));
  });

  it("clicking All restores the full list", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "a", "2026-05-28T01:01:00.000Z"),
      logFixture("trivy", "stderr", "b", "2026-05-28T01:02:00.000Z"),
    ];
    renderPage();

    await screen.findByTestId("scan-detail-page-log-body");
    // Narrow first, then widen.
    await userEvent.click(screen.getByTestId("scan-detail-page-filter-cdxgen"));
    expect(
      screen
        .getByTestId("scan-detail-page-log-body")
        .querySelectorAll("[data-stage]"),
    ).toHaveLength(1);

    await userEvent.click(screen.getByTestId("scan-detail-page-filter-all"));
    expect(
      screen
        .getByTestId("scan-detail-page-log-body")
        .querySelectorAll("[data-stage]"),
    ).toHaveLength(2);
  });

  // axe scrollable-region-focusable: a keyboard has to reach the scroller.
  it("lets a keyboard focus the scrolling log", async () => {
    wsState.logMessages = [];
    renderPage();
    await screen.findByTestId("scan-detail-page-log-empty");
    expect(screen.getByTestId("scan-detail-page-log")).toHaveAttribute("tabindex", "0");
  });

  it("renders the empty state when logMessages is empty", async () => {
    wsState.logMessages = [];
    renderPage();

    const empty = await screen.findByTestId("scan-detail-page-log-empty");
    // i18n bundle is the real EN one — assert the literal string for the
    // `detail.empty` key without coupling to the JSON contents.
    expect(empty).toBeInTheDocument();
    expect(empty.textContent ?? "").toMatch(/waiting/i);
  });

  // ---- 6 & 7 & 8. Download path ------------------------------------------

  it("download button fetches /v1/scans/<id>/log through the API client and triggers an anchor download", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "a", "2026-05-28T01:01:00.000Z"),
    ];
    // A bare fetch carried no bearer token and went to the SPA origin under
    // `/api`, which nothing routes; the static demo could not answer it either.
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy as unknown as typeof fetch;
    const getSpy = vi.spyOn(api, "get").mockResolvedValue({
      data: new Blob(["log body"], { type: "text/plain" }),
    });

    // Capture the anchor that handleDownload synthesises to inspect its
    // `download` attribute.
    const realCreate = document.createElement.bind(document);
    const anchors: HTMLAnchorElement[] = [];
    const createSpy = vi.spyOn(document, "createElement").mockImplementation(
      (tag: string, opts?: ElementCreationOptions) => {
        const el = realCreate(tag, opts) as HTMLElement;
        if (tag === "a") {
          anchors.push(el as HTMLAnchorElement);
        }
        return el as HTMLElement;
      },
    );

    renderPage();
    await screen.findByTestId("scan-detail-page-log-body");

    await userEvent.click(screen.getByTestId("scan-detail-page-download"));

    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledTimes(1);
    });
    expect(getSpy).toHaveBeenCalledWith(`/v1/scans/${SCAN_ID}/log`, {
      responseType: "blob",
    });
    expect(fetchSpy).not.toHaveBeenCalled();

    // The anchor's `download` attribute is set to `scan-<id>.log`.
    const downloadAnchor = anchors.find((a) => a.download);
    expect(downloadAnchor).toBeDefined();
    expect(downloadAnchor!.download).toBe(`scan-${SCAN_ID}.log`);

    createSpy.mockRestore();
    getSpy.mockRestore();
  });

  it("a 404 response surfaces a destructive toast", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "a", "2026-05-28T01:01:00.000Z"),
    ];
    const getSpy = vi.spyOn(api, "get").mockRejectedValue(
      new ProblemError("not found", {
        status: 404,
        title: "Not Found",
        detail: "not found",
        problem: null,
      }),
    );

    renderPage();
    await screen.findByTestId("scan-detail-page-log-body");

    await userEvent.click(screen.getByTestId("scan-detail-page-download"));

    const toast = await screen.findByTestId("scan-detail-page-toast");
    expect(toast).toHaveAttribute("data-toast-variant", "destructive");
    expect(toast.textContent ?? "").toMatch(/not available/i);
    getSpy.mockRestore();
  });

  // ---- 9. Disabled state --------------------------------------------------

  it("download button is disabled when status=queued and no logs have arrived", async () => {
    mockedGetScan.mockReset();
    mockedGetScan.mockResolvedValue(scanFixture({ status: "queued" }));
    wsState.logMessages = [];
    renderPage();

    // Wait for the query to resolve so the live status flows in.
    await waitFor(() => {
      expect(mockedGetScan).toHaveBeenCalled();
    });
    await waitFor(() => {
      expect(screen.getByTestId("scan-detail-page-download")).toBeDisabled();
    });
  });

  it("download button enables once a log line arrives", async () => {
    mockedGetScan.mockReset();
    mockedGetScan.mockResolvedValue(scanFixture({ status: "queued" }));
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "first", "2026-05-28T01:01:00.000Z"),
    ];
    renderPage();

    await waitFor(() => {
      expect(screen.getByTestId("scan-detail-page-download")).not.toBeDisabled();
    });
  });

  // ---- 10. Auto-scroll pin behaviour --------------------------------------

  it("auto-scroll pins to bottom on new messages and unpins when the user scrolls up", async () => {
    wsState.logMessages = [
      logFixture("cdxgen", "stdout", "a", "2026-05-28T01:01:00.000Z"),
    ];
    renderPage();

    const log = await screen.findByTestId("scan-detail-page-log");
    // Default is pinned.
    expect(log).toHaveAttribute("data-pinned-bottom", "true");

    // Simulate the user scrolling up: scrollTop = 0 with non-zero scrollHeight.
    Object.defineProperty(log, "scrollTop", { value: 0, configurable: true, writable: true });
    Object.defineProperty(log, "scrollHeight", { value: 1000, configurable: true, writable: true });
    Object.defineProperty(log, "clientHeight", { value: 200, configurable: true, writable: true });

    act(() => {
      log.dispatchEvent(new Event("scroll"));
    });

    await waitFor(() => {
      expect(log).toHaveAttribute("data-pinned-bottom", "false");
    });

    // Now scroll back to the bottom: scrollTop + clientHeight >= scrollHeight - 10.
    Object.defineProperty(log, "scrollTop", { value: 800, configurable: true, writable: true });
    act(() => {
      log.dispatchEvent(new Event("scroll"));
    });
    await waitFor(() => {
      expect(log).toHaveAttribute("data-pinned-bottom", "true");
    });
  });

  // ─── A4: the failure surface classifies before it accuses the address ──

  describe("when the scan cannot be loaded", () => {
    it("says the scan could not be found on a 404", async () => {
      mockedGetScan.mockRejectedValue(
        new ProblemError("not_found", {
          status: 404,
          title: "Scan Not Found",
          detail: "scan gone",
          problem: null,
        }),
      );
      renderPage();

      const surface = await screen.findByTestId("scan-detail-page-error");
      expect(surface.textContent).toContain("could not be found");
    });

    it("does not say the scan is missing on a server error", async () => {
      // This surface used to render the not-found sentence for every failure,
      // so a 500 told the user their scan had been deleted. The id was fine.
      mockedGetScan.mockRejectedValue(
        new ProblemError("server_error", {
          status: 500,
          title: "Internal Server Error",
          detail: "boom",
          problem: null,
        }),
      );
      renderPage();

      const surface = await screen.findByTestId("scan-detail-page-error");
      expect(surface.textContent).not.toContain("could not be found");
      expect(surface.textContent).toContain("server could not complete");
    });

    it("does not say the scan is missing when the request never reached the server", async () => {
      // `lib/api.ts` normalizes a transport failure to status 0.
      mockedGetScan.mockRejectedValue(
        new ProblemError("network", {
          status: 0,
          title: "Network Error",
          detail: "Network Error",
          problem: null,
        }),
      );
      renderPage();

      const surface = await screen.findByTestId("scan-detail-page-error");
      expect(surface.textContent).not.toContain("could not be found");
      expect(surface.textContent).toContain("Could not reach the server");
      // And the axios message stays out of the UI.
      expect(surface.textContent).not.toContain("Network Error");
    });

    it("keeps the backend's English detail off the page when the id is malformed", async () => {
      // `/scans/not-a-uuid` never reaches the handler: FastAPI rejects the
      // path parameter and `core/errors.py` answers 422 with an English
      // sentence. Routing that class through the shared helper without a
      // scoped key would have printed that sentence as the page title, which
      // is the exact failure the helper exists to prevent.
      mockedGetScan.mockRejectedValue(
        new ProblemError("validation", {
          status: 422,
          title: "Validation Error",
          detail: "One or more request parameters were invalid.",
          problem: null,
        }),
      );
      renderPage();

      const surface = await screen.findByTestId("scan-detail-page-error");
      expect(surface.textContent).not.toContain("request parameters");
      expect(surface.textContent).toContain("does not point at a scan");
    });

    it("offers the way back to the scan list", async () => {
      mockedGetScan.mockRejectedValue(
        new ProblemError("not_found", {
          status: 404,
          title: "Scan Not Found",
          detail: "scan gone",
          problem: null,
        }),
      );
      renderPage();

      const back = await screen.findByTestId("scan-detail-page-error-back");
      expect(back.getAttribute("href")).toBe("/scans");
    });
  });

  // ---- The log stream's own give-up (#137) --------------------------------
  //
  // This page holds two sockets and C4 gave the affordance to the other one.
  // The stub drives both, so a give-up here surfaces both panels; the tests
  // below check the log one by its own testid and by the heading that names
  // the surface it speaks for.
  describe("log stream give-up (#137)", () => {
    it("says the log stream stopped, and offers a way back", async () => {
      wsState.gaveUp = true;
      wsState.closeCode = 1001;
      wsState.logMessages = [
        logFixture("cdxgen", "stdout", "resolving packages", "2026-05-28T01:01:00.000Z"),
      ];
      renderPage();

      const stopped = await screen.findByTestId("scan-detail-page-log-stopped");
      expect(stopped).toHaveAttribute("data-close-code", "1001");
      expect(stopped.textContent).toContain("Log updates stopped");
      // 1001 is the eviction the per-user cap causes, and the scan survives it.
      expect(stopped.textContent).toContain("Another tab took over");
      expect(stopped.textContent).toContain("The scan itself is unaffected");

      // The lines that did arrive stay on screen underneath.
      expect(screen.getByTestId("scan-detail-page-log-body")).toHaveTextContent(
        "resolving packages",
      );

      await userEvent.click(
        screen.getByTestId("scan-detail-page-log-reconnect"),
      );
      expect(reconnectSpy).toHaveBeenCalled();
    });

    it("stays quiet while the stream is alive", async () => {
      wsState.logMessages = [
        logFixture("cdxgen", "stdout", "resolving packages", "2026-05-28T01:01:00.000Z"),
      ];
      renderPage();

      await screen.findByTestId("scan-detail-page-log-body");
      expect(
        screen.queryByTestId("scan-detail-page-log-stopped"),
      ).not.toBeInTheDocument();
    });

    it("stays quiet once the scan has finished, because no more lines are due", async () => {
      // A closed socket on a finished scan is the end of the stream, not a
      // fault. Both signals are checked: the persisted status here...
      wsState.gaveUp = true;
      wsState.closeCode = 1011;
      mockedGetScan.mockResolvedValue(scanFixture({ status: "succeeded" }));
      renderPage();

      await screen.findByTestId("scan-detail-page-status");
      expect(
        screen.queryByTestId("scan-detail-page-log-stopped"),
      ).not.toBeInTheDocument();
    });

    it("stays quiet when the socket itself saw the scan end", async () => {
      // ...and a terminal frame on the socket here, which arrives before the
      // cached summary catches up.
      wsState.gaveUp = true;
      wsState.closeCode = 1011;
      wsState.isTerminal = true;
      mockedGetScan.mockResolvedValue(scanFixture({ status: "running" }));
      renderPage();

      await screen.findByTestId("scan-detail-page-status");
      expect(
        screen.queryByTestId("scan-detail-page-log-stopped"),
      ).not.toBeInTheDocument();
    });

    it("withholds Reconnect when reconnecting would repeat the refusal", async () => {
      // 4403: the reader is not in the scan's team. A second attempt gets the
      // same close code, so the button would be an offer to fail again.
      wsState.gaveUp = true;
      wsState.closeCode = 4403;
      renderPage();

      const stopped = await screen.findByTestId("scan-detail-page-log-stopped");
      expect(stopped.textContent).toContain("do not have access");
      // And no reassurance: the scan may be fine, but this reader cannot know.
      expect(stopped.textContent).not.toContain("The scan itself is unaffected");
      expect(
        screen.queryByTestId("scan-detail-page-log-reconnect"),
      ).not.toBeInTheDocument();
    });

    it("speaks for the log, not the status, when the server ended the stream", async () => {
      // 1011 gets no reassurance (a Redis failure takes the scan with it), so
      // what is left to say is about this surface. The progress panel says the
      // status may be stale; the log panel must say where the lines end.
      wsState.gaveUp = true;
      wsState.closeCode = 1011;
      renderPage();

      const stopped = await screen.findByTestId("scan-detail-page-log-stopped");
      expect(stopped.textContent).toContain("The lines below end where the stream did.");
      expect(stopped.textContent).not.toContain("The status shown here");
      expect(stopped.textContent).not.toContain("The scan itself is unaffected");
    });

    it("does not borrow the progress panel's heading", async () => {
      // Both sockets are the same stub, so both panels render here. They must
      // not read as the same message twice: each names the surface it froze.
      wsState.gaveUp = true;
      wsState.closeCode = 1001;
      renderPage();

      const logStopped = await screen.findByTestId(
        "scan-detail-page-log-stopped",
      );
      const progressStopped = screen.getByTestId("scan-progress-stopped");
      expect(logStopped.textContent).toContain("Log updates stopped");
      expect(logStopped.textContent).not.toContain("Live updates stopped");
      expect(progressStopped.textContent).toContain("Live updates stopped");
      expect(progressStopped.textContent).not.toContain("Log updates stopped");
    });
  });
});
