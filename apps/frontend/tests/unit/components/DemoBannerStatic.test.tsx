/**
 * The static demo's banner (role in view, role switch, installation link)
 * and the live demo's credentials hint, which the static demo must not show.
 *
 * Real `api` client with the static demo adapter and a stub bundle.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DemoBanner } from "@/components/DemoBanner";
import { api } from "@/lib/api";
import { installStaticDemo } from "@/lib/demoStatic/install";
import { requestKeyHash } from "@/lib/demoStatic/key";
import { STATIC_DEMO_ROLE_STORAGE_KEY } from "@/lib/staticDemo";
import { signInAsDemoRole } from "@/lib/staticDemoSignIn";
import { DemoCredentialsHint } from "@/pages/auth/DemoCredentialsHint";
import { useAuthStore } from "@/stores/authStore";

const DATA = "/demo-data";
const originalAdapter = api.defaults.adapter;
const originalFetch = globalThis.fetch;

async function serveUsers(roles: string[]) {
  const meHash = await requestKeyHash("GET /auth/me");
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
    const role = roles.find((r) => String(input) === `${DATA}/${r}/${meHash}.json`);
    if (!role) return new Response("", { status: 404 });
    return new Response(
      JSON.stringify({
        status: 200,
        body: {
          id: `u-${role}`,
          email: `${role}@demo.test`,
          full_name: null,
          is_active: true,
          is_superuser: role === "explore",
          created_at: "2026-01-01T00:00:00Z",
          memberships: [],
        },
      }),
      { status: 200 },
    );
  }) as unknown as typeof fetch;
}

function renderBanner(path = "/admin/users") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <DemoBanner />
        <Routes>
          <Route path="/" element={<div data-testid="dashboard-stub" />} />
          <Route path="/admin/users" element={<div data-testid="admin-stub" />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("DemoBanner in the static demo", () => {
  beforeEach(() => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", DATA);
    installStaticDemo(api, DATA);
    useAuthStore.getState().reset();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    api.defaults.adapter = originalAdapter;
    globalThis.fetch = originalFetch;
    window.sessionStorage.clear();
    useAuthStore.getState().reset();
  });

  it("names the static demo and the role in view, and links to the installation guide", async () => {
    await serveUsers(["explore", "dev"]);
    await signInAsDemoRole("explore");
    renderBanner();

    const banner = screen.getByTestId("demo-banner");
    expect(banner).toHaveAttribute("data-variant", "static");
    expect(banner).toHaveTextContent("Static demo");
    expect(screen.getByTestId("static-demo-current-role")).toHaveTextContent(
      "Viewing as Administrator",
    );
    expect(screen.getByTestId("static-demo-switch-role")).toHaveTextContent(
      "View as Developer",
    );
    const install = screen.getByTestId("static-demo-install-link");
    expect(install).toHaveAttribute(
      "href",
      "https://bomlens.github.io/bomlens-portal/docs/installation/docker-compose",
    );
    expect(install).toHaveAttribute("target", "_blank");
  });

  it("switches to the other role and returns to the dashboard", async () => {
    await serveUsers(["explore", "dev"]);
    await signInAsDemoRole("explore");
    const user = userEvent.setup();
    renderBanner();
    expect(screen.getByTestId("admin-stub")).toBeInTheDocument();

    await user.click(screen.getByTestId("static-demo-switch-role"));

    expect(await screen.findByTestId("dashboard-stub")).toBeInTheDocument();
    expect(useAuthStore.getState().user?.id).toBe("u-dev");
    expect(window.sessionStorage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY)).toBe("dev");
    expect(screen.getByTestId("static-demo-current-role")).toHaveTextContent(
      "Viewing as Developer",
    );
    expect(screen.getByTestId("static-demo-switch-role")).toHaveTextContent(
      "View as Administrator",
    );
  });

  it("says so and stays put when the switch fails", async () => {
    await serveUsers(["explore"]);
    await signInAsDemoRole("explore");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const user = userEvent.setup();
    renderBanner();

    await user.click(screen.getByTestId("static-demo-switch-role"));

    expect(await screen.findByTestId("static-demo-switch-error")).toHaveTextContent(
      "Could not switch roles",
    );
    expect(screen.getByTestId("admin-stub")).toBeInTheDocument();
    expect(useAuthStore.getState().user?.id).toBe("u-explore");
  });

  it("renders without a role, e.g. before sign-in completes", () => {
    renderBanner();
    expect(screen.getByTestId("demo-banner")).toHaveTextContent("Static demo");
    expect(screen.queryByTestId("static-demo-current-role")).not.toBeInTheDocument();
  });
});

describe("DemoCredentialsHint", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("shows the live demo account in a normal build", () => {
    render(<DemoCredentialsHint onFill={() => {}} />);
    expect(screen.getByTestId("login-demo-hint")).toBeInTheDocument();
  });

  it("shows nothing in the static demo, which has no accounts", () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", DATA);
    const { container } = render(<DemoCredentialsHint onFill={() => {}} />);
    expect(container).toBeEmptyDOMElement();
  });
});
