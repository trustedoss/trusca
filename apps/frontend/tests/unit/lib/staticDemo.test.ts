/**
 * Static demo mode: the build switch, the stored role, the shared sign-in,
 * and the adapter installation, wired together through the real `api`
 * client and the real `bindUserScopedState`.
 */
import { QueryClient } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";
import { displayApiBase, getApiBase } from "@/lib/apiBase";
import type { StoredResponse } from "@/lib/demoStatic/adapter";
import { installStaticDemo } from "@/lib/demoStatic/install";
import { requestKeyHash } from "@/lib/demoStatic/key";
import {
  STATIC_DEMO_API_EXAMPLE_BASE,
  STATIC_DEMO_ROLE_STORAGE_KEY,
  isStaticDemo,
  readStaticDemoRole,
} from "@/lib/staticDemo";
import { signInAsDemoRole } from "@/lib/staticDemoSignIn";
import { bindUserScopedState } from "@/lib/userScopedState";
import { useAuthStore } from "@/stores/authStore";

const DATA = "/demo-data";

function me(id: string, superuser: boolean): StoredResponse {
  return {
    status: 200,
    body: {
      id,
      email: `${superuser ? "explore" : "dev"}@demo.test`,
      full_name: superuser ? "Explorer" : "Developer",
      is_active: true,
      is_superuser: superuser,
      created_at: "2026-01-01T00:00:00Z",
      memberships: [{ team_id: "t1", team_name: "Frontend", role: "developer" }],
    },
  };
}

async function serveBundle(users: Record<string, StoredResponse>) {
  const files = new Map<string, string>();
  for (const [role, stored] of Object.entries(users)) {
    files.set(
      `${DATA}/${role}/${await requestKeyHash("GET /auth/me")}.json`,
      JSON.stringify(stored),
    );
  }
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
    const body = files.get(String(input));
    return body === undefined
      ? new Response("", { status: 404 })
      : new Response(body, { status: 200 });
  }) as unknown as typeof fetch;
}

describe("isStaticDemo", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("is off in a normal build", () => {
    expect(isStaticDemo()).toBe(false);
  });

  it("is on when the build names a data bundle", () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", "/bomlens-portal/demo/data/v1");
    expect(isStaticDemo()).toBe(true);
  });

  it("treats a blank value as off", () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", "  ");
    expect(isStaticDemo()).toBe(false);
  });
});

describe("displayApiBase", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("prints the real API origin in a normal build", () => {
    vi.stubEnv("VITE_API_BASE_URL", "https://sca.corp.test/");
    expect(displayApiBase()).toBe("https://sca.corp.test");
    expect(displayApiBase()).toBe(getApiBase());
  });

  it("prints a placeholder in the static demo", () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", "/data");
    expect(displayApiBase()).toBe(STATIC_DEMO_API_EXAMPLE_BASE);
  });
});

describe("readStaticDemoRole", () => {
  afterEach(() => window.sessionStorage.clear());

  it("reads a known role and ignores anything else", () => {
    expect(readStaticDemoRole()).toBeNull();
    window.sessionStorage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "dev");
    expect(readStaticDemoRole()).toBe("dev");
    window.sessionStorage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "admin");
    expect(readStaticDemoRole()).toBeNull();
  });

  it("returns null without storage or when storage throws", () => {
    expect(readStaticDemoRole(null)).toBeNull();
    const broken = {
      getItem: () => {
        throw new Error("denied");
      },
    } as unknown as Storage;
    expect(readStaticDemoRole(broken)).toBeNull();
  });
});

describe("signing in to the static demo", () => {
  const originalAdapter = api.defaults.adapter;
  const originalFetch = globalThis.fetch;
  let queryClient: QueryClient;
  let unbind: () => void;

  beforeEach(() => {
    useAuthStore.getState().reset();
    installStaticDemo(api, DATA);
    queryClient = new QueryClient();
    unbind = bindUserScopedState(queryClient);
  });

  afterEach(() => {
    unbind();
    api.defaults.adapter = originalAdapter;
    globalThis.fetch = originalFetch;
    window.sessionStorage.clear();
    useAuthStore.getState().reset();
  });

  it("signs in as the chosen role's captured user", async () => {
    await serveBundle({ explore: me("u-explore", true), dev: me("u-dev", false) });

    await signInAsDemoRole("explore");

    const state = useAuthStore.getState();
    expect(state.status).toBe("authenticated");
    expect(state.user?.id).toBe("u-explore");
    expect(state.user?.role).toBe("super_admin");
    expect(state.accessToken).toMatch(/\./);
    expect(readStaticDemoRole()).toBe("explore");
  });

  it("survives a reload: bootstrap finds the stored role", async () => {
    await serveBundle({ explore: me("u-explore", true), dev: me("u-dev", false) });
    await signInAsDemoRole("dev");
    // A reload keeps sessionStorage and loses the in-memory store.
    useAuthStore.setState({ user: null, accessToken: null, status: "idle", isAuthenticated: false });

    await useAuthStore.getState().bootstrap();

    expect(useAuthStore.getState().status).toBe("authenticated");
    expect(useAuthStore.getState().user?.id).toBe("u-dev");
  });

  it("starts signed out when no role was chosen", async () => {
    await serveBundle({ explore: me("u-explore", true) });

    await useAuthStore.getState().bootstrap();

    expect(useAuthStore.getState().status).toBe("anonymous");
  });

  it("clears what the previous role fetched when switching roles", async () => {
    await serveBundle({ explore: me("u-explore", true), dev: me("u-dev", false) });
    await signInAsDemoRole("explore");
    queryClient.setQueryData(["admin", "users"], ["someone"]);

    await signInAsDemoRole("dev");

    expect(useAuthStore.getState().user?.id).toBe("u-dev");
    expect(queryClient.getQueryData(["admin", "users"])).toBeUndefined();
  });

  it("clears the cache even if both roles were captured as the same user", async () => {
    await serveBundle({ explore: me("same", true), dev: me("same", false) });
    await signInAsDemoRole("explore");
    queryClient.setQueryData(["admin", "users"], ["someone"]);

    await signInAsDemoRole("dev");

    expect(queryClient.getQueryData(["admin", "users"])).toBeUndefined();
  });

  it("fails without signing in when the role's user is missing", async () => {
    await serveBundle({});
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    await expect(signInAsDemoRole("explore")).rejects.toBeTruthy();

    expect(useAuthStore.getState().status).not.toBe("authenticated");
    expect(readStaticDemoRole()).toBeNull();
    errorSpy.mockRestore();
  });
});
