/**
 * The static demo axios adapter (lib/demoStatic/adapter.ts).
 *
 * Requests go through a real axios instance with the adapter installed, and
 * the bundle is a map of file URLs served by a stub `fetch`. File names are
 * built from the shared key vectors' rules through `requestKeyHash`, whose
 * output those vectors pin independently.
 */
import axios, { AxiosError, type AxiosInstance } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { accessTokenSubject, api } from "@/lib/api";
import {
  STATIC_DEMO_ADAPTER_MARKER,
  createStaticDemoAdapter,
  demoAccessToken,
  type StoredResponse,
} from "@/lib/demoStatic/adapter";
import { canonicalRequestKey, requestKeyHash } from "@/lib/demoStatic/key";
import { isDemoReadOnlyError } from "@/lib/demoReadOnly";
import { ProblemError, readBlobText } from "@/lib/problem";
import { STATIC_DEMO_ROLE_STORAGE_KEY } from "@/lib/staticDemo";
import { useAuthStore } from "@/stores/authStore";

const DATA = "/bomlens-portal/demo/data/test";
const EXPLORE_ID = "11111111-1111-1111-1111-111111111111";
const DEV_ID = "22222222-2222-2222-2222-222222222222";

function meResponse(id: string, superuser: boolean): StoredResponse {
  return {
    status: 200,
    headers: { "content-type": "application/json" },
    body: {
      id,
      email: `${id.slice(0, 4)}@demo.test`,
      full_name: null,
      is_active: true,
      is_superuser: superuser,
      created_at: "2026-01-01T00:00:00Z",
      memberships: [],
    },
  };
}

/** A bundle: role -> canonical key -> stored response. */
type Bundle = Record<string, Record<string, StoredResponse | string>>;

async function bundleFetch(bundle: Bundle) {
  const files = new Map<string, string>();
  for (const [role, entries] of Object.entries(bundle)) {
    for (const [key, stored] of Object.entries(entries)) {
      const url = `${DATA}/${role}/${await requestKeyHash(key)}.json`;
      files.set(url, typeof stored === "string" ? stored : JSON.stringify(stored));
    }
  }
  return vi.fn(async (input: RequestInfo | URL) => {
    const body = files.get(String(input));
    return body === undefined
      ? new Response("not found", { status: 404 })
      : new Response(body, {
          status: 200,
          headers: { "content-type": "application/json" },
        });
  });
}

function memoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear: () => map.clear(),
    getItem: (k) => map.get(k) ?? null,
    key: (i) => Array.from(map.keys())[i] ?? null,
    removeItem: (k) => void map.delete(k),
    setItem: (k, v) => void map.set(k, String(v)),
  };
}

const BASE_BUNDLE: Bundle = {
  explore: {
    "GET /auth/me": meResponse(EXPLORE_ID, true),
    "GET /v1/projects?page=1&size=20": {
      status: 200,
      headers: { "content-type": "application/json" },
      body: { items: [{ id: "p1" }], total: 1 },
    },
    "GET /v1/scans/s1/log": {
      status: 200,
      headers: { "content-type": "text/plain" },
      body_text: "line one\nline two\n",
    },
    "GET /v1/reports/r1": {
      status: 200,
      headers: {
        "content-type": "application/pdf",
        "content-disposition": 'attachment; filename="r1.pdf"',
      },
      body_base64: btoa("%PDF-1.7"),
    },
  },
  dev: {
    "GET /auth/me": meResponse(DEV_ID, false),
    "GET /v1/admin/health": {
      status: 404,
      headers: { "content-type": "application/problem+json" },
      body: { type: "about:blank", title: "Not Found", status: 404, detail: "x" },
    },
  },
};

let storage: Storage;
let fetchStub: Awaited<ReturnType<typeof bundleFetch>>;
let reportMissing: ReturnType<typeof vi.fn<(key: string) => void>>;
let client: AxiosInstance;

async function setup(bundle: Bundle = BASE_BUNDLE, baseURL = "http://localhost:8000") {
  storage = memoryStorage();
  fetchStub = await bundleFetch(bundle);
  reportMissing = vi.fn<(key: string) => void>();
  client = axios.create({
    baseURL,
    adapter: createStaticDemoAdapter({
      dataBase: `${DATA}/`,
      fetchImpl: fetchStub as unknown as typeof fetch,
      storage,
      reportMissing,
    }),
  });
}

async function statusOf(promise: Promise<unknown>): Promise<number> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof AxiosError && err.response) return err.response.status;
    throw err;
  }
  throw new Error("expected the request to fail");
}

describe("static demo adapter", () => {
  beforeEach(async () => {
    await setup();
  });

  describe("authentication", () => {
    it("signs in as a role: stores the role and returns a token for its captured user", async () => {
      const res = await client.post("/auth/login", { demo_role: "explore" });

      expect(storage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY)).toBe("explore");
      expect(res.status).toBe(200);
      // The refresh path compares this with the signed-in user's id.
      expect(accessTokenSubject(res.data.access_token)).toBe(EXPLORE_ID);
      expect(res.headers["x-bomlens-portal-demo-source"]).toBe(STATIC_DEMO_ADAPTER_MARKER);
    });

    it("refuses an unknown role with 401 and remembers nothing", async () => {
      expect(await statusOf(client.post("/auth/login", { demo_role: "root" }))).toBe(401);
      expect(await statusOf(client.post("/auth/login", { email: "a@b.c" }))).toBe(401);
      expect(storage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY)).toBeNull();
    });

    it("does not sign in when the role's /auth/me was not captured", async () => {
      await setup({ explore: {} });
      expect(await statusOf(client.post("/auth/login", { demo_role: "explore" }))).toBe(404);
      expect(storage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY)).toBeNull();
      expect(reportMissing).toHaveBeenCalledWith("GET /auth/me");
    });

    it("answers /auth/me with the chosen role's user, and 401 before a role is chosen", async () => {
      expect(await statusOf(client.get("/auth/me"))).toBe(401);

      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "dev");
      const me = await client.get("/auth/me");
      expect(me.data.id).toBe(DEV_ID);
      expect(me.data.is_superuser).toBe(false);
    });

    it("refreshes only with a role, and for that role's user", async () => {
      expect(await statusOf(client.post("/auth/refresh"))).toBe(401);

      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "dev");
      const res = await client.post("/auth/refresh");
      expect(accessTokenSubject(res.data.access_token)).toBe(DEV_ID);
    });

    it("signs out: forgets the role and answers 204", async () => {
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
      const res = await client.post("/auth/logout");
      expect(res.status).toBe(204);
      expect(storage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY)).toBeNull();
      expect(await statusOf(client.get("/auth/me"))).toBe(401);
    });

    it("answers a GET before sign-in with 401 without reading the bundle", async () => {
      expect(await statusOf(client.get("/v1/projects"))).toBe(401);
      expect(fetchStub).not.toHaveBeenCalled();
    });

    it("ignores a role value it does not know in storage", async () => {
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "root");
      expect(await statusOf(client.get("/auth/me"))).toBe(401);
    });
  });

  describe("answers without the bundle", () => {
    it("reports the read-only demo flags on /health", async () => {
      const res = await client.get("/health");
      expect(res.data).toEqual({
        status: "ok",
        demo_read_only: true,
        demo_sandbox_scans: false,
      });
    });

    it("reports no OAuth providers", async () => {
      const res = await client.get("/auth/oauth/providers");
      expect(res.data).toEqual({ providers: [] });
    });

    it("drops client error reports with 204", async () => {
      const res = await client.post("/v1/client-errors", { message: "boom" });
      expect(res.status).toBe(204);
      expect(fetchStub).not.toHaveBeenCalled();
    });
  });

  describe("writes", () => {
    it.each(["post", "put", "patch", "delete"] as const)(
      "refuses %s with the read-only demo 403",
      async (method) => {
        storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
        const err = await client
          .request({ method, url: "/v1/projects/p1", data: { name: "x" } })
          .catch((e: unknown) => e);
        expect(err).toBeInstanceOf(AxiosError);
        const response = (err as AxiosError).response!;
        expect(response.status).toBe(403);
        expect(response.data).toMatchObject({
          type: "urn:trustedoss:problem:demo-read-only",
          status: 403,
          demo_read_only: true,
          instance: "/v1/projects/p1",
        });
      },
    );

    it("produces a 403 the app's own classifier recognises", async () => {
      // Through the real client and its error interceptor, then into the
      // same function every write surface branches on.
      const previous = api.defaults.adapter;
      api.defaults.adapter = createStaticDemoAdapter({
        dataBase: DATA,
        fetchImpl: fetchStub as unknown as typeof fetch,
        storage,
        reportMissing,
      });
      try {
        const err = await api
          .post("/v1/projects/p1/approvals", {})
          .catch((e: unknown) => e);
        expect(err).toBeInstanceOf(ProblemError);
        expect((err as ProblemError).status).toBe(403);
        expect(isDemoReadOnlyError(err)).toBe(true);
      } finally {
        api.defaults.adapter = previous;
      }
    });
  });

  describe("stored responses", () => {
    beforeEach(() => {
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
    });

    it("reads the role's folder under the key's hash", async () => {
      const res = await client.get("/v1/projects", { params: { size: 20, page: 1 } });

      expect(res.data).toEqual({ items: [{ id: "p1" }], total: 1 });
      const key = canonicalRequestKey("GET", "/v1/projects?page=1&size=20");
      expect(fetchStub).toHaveBeenCalledWith(
        `${DATA}/explore/${await requestKeyHash(key)}.json`,
        expect.anything(),
      );
    });

    it("keys repeated parameters the way the server receives them", async () => {
      await setup({
        explore: {
          "GET /v1/v?severity=critical&severity=high": {
            status: 200,
            body: { ok: true },
          },
        },
      });
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
      const res = await client.get("/v1/v", {
        params: { severity: ["high", "critical"] },
        paramsSerializer: { indexes: null },
      });
      expect(res.data).toEqual({ ok: true });
    });

    it("strips a path on the API base before keying", async () => {
      await setup(BASE_BUNDLE, "https://example.test/api/");
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
      const res = await client.get("/v1/projects?page=1&size=20");
      expect(res.data.total).toBe(1);
    });

    it("returns a stored 404 as a 404, without reporting it as missing", async () => {
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "dev");
      expect(await statusOf(client.get("/v1/admin/health"))).toBe(404);
      expect(reportMissing).not.toHaveBeenCalled();
    });

    it("answers a request with nothing stored with 404 and reports its key", async () => {
      expect(await statusOf(client.get("/v1/not-captured", { params: { b: 2, a: 1 } }))).toBe(404);
      expect(reportMissing).toHaveBeenCalledWith("GET /v1/not-captured?a=1&b=2");
    });

    it("reports a missing response on the console by default", async () => {
      const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      const plain = axios.create({
        adapter: createStaticDemoAdapter({
          dataBase: DATA,
          fetchImpl: fetchStub as unknown as typeof fetch,
          storage,
        }),
      });
      expect(await statusOf(plain.get("/v1/not-captured"))).toBe(404);
      expect(errorSpy).toHaveBeenCalledTimes(1);
      expect(String(errorSpy.mock.calls[0][0])).toContain("GET /v1/not-captured");
      errorSpy.mockRestore();
    });

    it("treats a host's HTML fallback page as missing", async () => {
      await setup({ explore: { "GET /v1/page": "<!doctype html><html></html>" } });
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
      expect(await statusOf(client.get("/v1/page"))).toBe(404);
      expect(reportMissing).toHaveBeenCalledWith("GET /v1/page");
    });

    it("treats a file without a status as missing", async () => {
      await setup({ explore: { "GET /v1/page": JSON.stringify({ body: {} }) } });
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
      expect(await statusOf(client.get("/v1/page"))).toBe(404);
    });

    it("reads each file once", async () => {
      await client.get("/v1/projects?page=1&size=20");
      await client.get("/v1/projects?size=20&page=1");
      const urls = fetchStub.mock.calls.map(([u]) => String(u));
      // The manifest (for the date shift) is read once as well.
      expect(urls.filter((u) => !u.endsWith("/manifest.json"))).toHaveLength(1);
      expect(urls.filter((u) => u.endsWith("/manifest.json"))).toHaveLength(1);
    });

    it("fails as a transport error when the bundle cannot be reached, and tries again next time", async () => {
      fetchStub.mockRejectedValueOnce(new TypeError("Failed to fetch"));
      const err = await client.get("/v1/projects?page=1&size=20").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(AxiosError);
      expect((err as AxiosError).code).toBe(AxiosError.ERR_NETWORK);
      expect((err as AxiosError).response).toBeUndefined();

      const res = await client.get("/v1/projects?page=1&size=20");
      expect(res.data.total).toBe(1);
    });
  });

  describe("bodies", () => {
    beforeEach(() => {
      storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, "explore");
    });

    it("gives a text body as a Blob to a blob download", async () => {
      const res = await client.get("/v1/scans/s1/log", { responseType: "blob" });
      expect(res.data).toBeInstanceOf(Blob);
      expect((res.data as Blob).type).toBe("text/plain");
      expect(await readBlobText(res.data as Blob)).toBe("line one\nline two\n");
    });

    it("gives a text body as text otherwise", async () => {
      const res = await client.get("/v1/scans/s1/log", { responseType: "text" });
      expect(res.data).toBe("line one\nline two\n");
      const buf = await client.get("/v1/scans/s1/log", { responseType: "arraybuffer" });
      expect(new TextDecoder().decode(buf.data as ArrayBuffer)).toBe("line one\nline two\n");
    });

    it("decodes a base64 body and keeps the download headers", async () => {
      const res = await client.get("/v1/reports/r1", { responseType: "blob" });
      expect(await readBlobText(res.data as Blob)).toBe("%PDF-1.7");
      expect(res.headers["content-disposition"]).toBe('attachment; filename="r1.pdf"');

      const buf = await client.get("/v1/reports/r1", { responseType: "arraybuffer" });
      expect(new TextDecoder().decode(buf.data as ArrayBuffer)).toBe("%PDF-1.7");
      const text = await client.get("/v1/reports/r1", { responseType: "text" });
      expect(text.data).toBe("%PDF-1.7");
    });

    it("serialises a JSON body for a blob or text request", async () => {
      const blob = await client.get("/v1/projects?page=1&size=20", { responseType: "blob" });
      expect(JSON.parse(await readBlobText(blob.data as Blob))).toEqual({
        items: [{ id: "p1" }],
        total: 1,
      });
      const text = await client.get("/v1/projects?page=1&size=20", { responseType: "text" });
      expect(JSON.parse(text.data as string)).toEqual({ items: [{ id: "p1" }], total: 1 });
    });

    it("returns an empty body when none is stored", async () => {
      const res = await client.post("/auth/logout");
      expect(res.data).toBe("");
    });
  });
});

describe("demoAccessToken", () => {
  it("carries the subject the refresh check reads", () => {
    expect(accessTokenSubject(demoAccessToken(EXPLORE_ID, "explore"))).toBe(EXPLORE_ID);
  });
});

describe("static demo adapter defaults", () => {
  afterEach(() => {
    window.sessionStorage.clear();
    useAuthStore.getState().reset();
  });

  it("keeps the role in sessionStorage when no storage is given", async () => {
    const fetchImpl = await bundleFetch(BASE_BUNDLE);
    const plain = axios.create({
      adapter: createStaticDemoAdapter({
        dataBase: DATA,
        fetchImpl: fetchImpl as unknown as typeof fetch,
      }),
    });
    await plain.post("/auth/login", { demo_role: "dev" });
    expect(window.sessionStorage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY)).toBe("dev");
  });

  it("uses the global fetch when none is given", async () => {
    const fetchImpl = await bundleFetch(BASE_BUNDLE);
    const original = globalThis.fetch;
    globalThis.fetch = fetchImpl as unknown as typeof fetch;
    try {
      const plain = axios.create({
        adapter: createStaticDemoAdapter({ dataBase: DATA, storage: memoryStorage() }),
      });
      await plain.post("/auth/login", { demo_role: "explore" });
      expect(fetchImpl).toHaveBeenCalled();
    } finally {
      globalThis.fetch = original;
    }
  });
});
