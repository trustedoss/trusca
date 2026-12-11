/**
 * LoginPage in the static demo build: role buttons instead of the form.
 *
 * Runs on the real `api` client with the static demo adapter installed and a
 * stub bundle behind `fetch`, so the sign-in goes through the same calls the
 * built demo makes.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AppProviders } from "@/components/AppProviders";
import { api } from "@/lib/api";
import { installStaticDemo } from "@/lib/demoStatic/install";
import { requestKeyHash } from "@/lib/demoStatic/key";
import { LoginPage } from "@/pages/auth/LoginPage";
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

function renderLogin() {
  return render(
    <AppProviders router="none">
      <MemoryRouter
        initialEntries={[{ pathname: "/login", state: { from: "/projects/p1?tab=components" } }]}
      >
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/projects/:id" element={<div data-testid="project-stub" />} />
        </Routes>
      </MemoryRouter>
    </AppProviders>,
  );
}

describe("LoginPage in the static demo", () => {
  beforeEach(() => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", DATA);
    installStaticDemo(api, DATA);
    useAuthStore.setState({
      user: null,
      accessToken: null,
      status: "anonymous",
      isAuthenticated: false,
    });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    api.defaults.adapter = originalAdapter;
    globalThis.fetch = originalFetch;
    window.sessionStorage.clear();
    useAuthStore.getState().reset();
  });

  it("offers one button per role and none of the account forms", async () => {
    await serveUsers(["explore", "dev"]);
    // Even with a provider configured, the static demo shows no OAuth.
    const realGet = api.get.bind(api);
    vi.spyOn(api, "get").mockImplementation((url, config) =>
      url === "/auth/oauth/providers"
        ? Promise.resolve({ data: { providers: [{ provider: "github", configured: true }] } })
        : realGet(url, config),
    );
    renderLogin();

    expect(await screen.findByTestId("static-demo-role-explore")).toHaveTextContent(
      "Continue as administrator",
    );
    expect(screen.getByTestId("static-demo-role-dev")).toHaveTextContent(
      "Continue as developer",
    );
    await waitFor(() => {
      expect(api.get).toHaveBeenCalledWith("/auth/oauth/providers", expect.anything());
    });
    // Let /health resolve (it reports the read-only demo) before checking the hint.
    await waitFor(() => {
      expect(api.get).toHaveBeenCalledWith("/health");
    });
    expect(screen.queryByTestId("login-form")).not.toBeInTheDocument();
    expect(screen.queryByTestId("login-oauth-github")).not.toBeInTheDocument();
    expect(screen.queryByTestId("login-signup-link")).not.toBeInTheDocument();
    expect(screen.queryByTestId("login-forgot-link")).not.toBeInTheDocument();
    expect(screen.queryByTestId("login-demo-hint")).not.toBeInTheDocument();
  });

  it("signs in as the chosen role and continues to where the visitor was going", async () => {
    await serveUsers(["explore", "dev"]);
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByTestId("static-demo-role-dev"));

    expect(await screen.findByTestId("project-stub")).toBeInTheDocument();
    expect(useAuthStore.getState().user?.id).toBe("u-dev");
    expect(window.sessionStorage.getItem("bomlens-portal-static-demo:role")).toBe("dev");
  });

  it("says so when the role cannot be opened", async () => {
    await serveUsers([]);
    vi.spyOn(console, "error").mockImplementation(() => {});
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByTestId("static-demo-role-explore"));

    expect(await screen.findByTestId("static-demo-role-error")).toHaveTextContent(
      "Could not open the demo",
    );
    expect(screen.getByTestId("static-demo-role-explore")).not.toBeDisabled();
    expect(useAuthStore.getState().status).toBe("anonymous");
  });

  it("leaves the fragment alone: under hash routing it is the route", async () => {
    await serveUsers(["explore"]);
    const replace = vi.spyOn(window.history, "replaceState");
    // The shape the OAuth hand-off leaves; rewriting the address for it would
    // drop the hash route.
    window.location.hash = "#mfa_token=abc";
    renderLogin();

    await screen.findByTestId("static-demo-role-explore");
    expect(replace).not.toHaveBeenCalledWith(null, "", expect.anything());
    expect(screen.queryByTestId("login-mfa-form")).not.toBeInTheDocument();
    window.location.hash = "";
  });
});
