// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * axios adapter for the static demo: answers every request from the captured
 * data bundle instead of the network.
 *
 * Loaded only by a build made with `VITE_DEMO_DATA_BASE` (see `main.tsx` and
 * `lib/staticDemo.ts`). The bundle layout and the stored response shape are
 * described in `FORMAT.md` next to this file.
 *
 * What it answers without the bundle:
 *   - `GET /health`: the read-only demo flags, so `useDemoMode` behaves as it
 *     did on the live demo.
 *   - `POST /auth/login` with `{ demo_role }`: records the role in
 *     sessionStorage and returns an unsigned token whose `sub` is that role's
 *     captured `/auth/me` id (the refresh path compares the two).
 *   - `GET /auth/me`, `POST /auth/refresh`: the role's user and token, or 401
 *     when no role is chosen, so `bootstrap()` lands on anonymous.
 *   - `POST /auth/logout`: forgets the role, 204.
 *   - `GET /auth/oauth/providers`: none configured.
 *   - `POST /v1/client-errors`: dropped, 204.
 *   - any other write: the read-only demo 403 the live demo's middleware sent.
 *
 * Every other GET is looked up in the bundle under the role's folder. A stored
 * non-2xx (a developer's 404 on an admin screen, an unsigned scan's 404) is
 * returned as stored. A list request (a path in `lists.json`) with no file of
 * its own is answered from that list's full capture by the list engine in
 * `lists/`, which filters, sorts and pages it as the server would. Anything
 * else with nothing stored, or a list query the engine cannot answer, is a
 * 404 and a `console.error` carrying the request key, so a page check that
 * counts console errors finds the gap in the capture.
 *
 * JSON answers that are not downloads have their dates of system events
 * moved forward by the time since the capture (`timeShift.ts`), read from
 * the bundle's `manifest.json`.
 */
import axios, {
  AxiosError,
  AxiosHeaders,
  type AxiosAdapter,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from "axios";

import { DEMO_READ_ONLY_PROBLEM_TYPE } from "@/lib/demoReadOnly";
import { canonicalRequestKey, requestKeyHash } from "@/lib/demoStatic/key";
import {
  Unsupported,
  answerList,
  fullListRequest,
  listFor,
} from "@/lib/demoStatic/lists/index";
import { shiftDates, shiftSince } from "@/lib/demoStatic/timeShift";
import {
  STATIC_DEMO_ROLE_STORAGE_KEY,
  isStaticDemoRole,
  readStaticDemoRole,
  type StaticDemoRole,
} from "@/lib/staticDemo";

/**
 * Sent as a response header on every answer this adapter gives. It is also
 * the string a build check looks for: present in a static build, absent from
 * a normal one.
 */
export const STATIC_DEMO_ADAPTER_MARKER = "bomlens-portal-static-demo-adapter-v1";

/** One stored response. Exactly one of the three body fields is used. */
export interface StoredResponse {
  status: number;
  headers?: Record<string, string>;
  /** A JSON body, stored parsed. */
  body?: unknown;
  /** A text body (a scan log, a CSV). */
  body_text?: string;
  /** A binary body (a PDF, a spreadsheet), base64. */
  body_base64?: string;
}

export interface StaticDemoAdapterOptions {
  /** URL path (or URL) of the bundle for this build; no trailing slash needed. */
  dataBase: string;
  fetchImpl?: typeof fetch;
  /** Where the chosen role is kept. Defaults to `window.sessionStorage`. */
  storage?: Storage | null;
  /** Reports a request the bundle has no answer for. */
  reportMissing?: (key: string) => void;
  /** The clock the date shift measures from. Defaults to `Date.now`. */
  now?: () => number;
}

/** `manifest.json` at the bundle root, written by the capture. */
interface BundleManifest {
  captured_at?: string;
}

const HEALTH_BODY = {
  status: "ok",
  demo_read_only: true,
  demo_sandbox_scans: false,
};

const JSON_HEADERS = { "content-type": "application/json" };
const PROBLEM_HEADERS = { "content-type": "application/problem+json" };

function problem(
  status: number,
  title: string,
  detail: string,
  instance: string,
  extra: Record<string, unknown> = {},
): StoredResponse {
  return {
    status,
    headers: PROBLEM_HEADERS,
    body: {
      type: "about:blank",
      title,
      status,
      detail,
      instance,
      ...extra,
    },
  };
}

/** The body the live demo's middleware sent for a refused write. */
export function demoReadOnlyProblem(instance: string): StoredResponse {
  return problem(
    403,
    "Read-only demo",
    "This is a read-only demo. Creating, updating, or deleting data is disabled.",
    instance,
    { type: DEMO_READ_ONLY_PROBLEM_TYPE, demo_read_only: true },
  );
}

function unauthorized(instance: string): StoredResponse {
  return problem(401, "Unauthorized", "Choose a demo role first.", instance);
}

function notStored(instance: string): StoredResponse {
  return problem(
    404,
    "Not Found",
    "The static demo has no stored response for this request.",
    instance,
  );
}

function base64UrlJson(value: unknown): string {
  return btoa(JSON.stringify(value))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** An unsigned token carrying `sub`; nothing verifies it. */
export function demoAccessToken(sub: string, role: StaticDemoRole): string {
  const header = base64UrlJson({ alg: "none", typ: "JWT" });
  const payload = base64UrlJson({ sub, demo_role: role });
  return `${header}.${payload}.`;
}

/**
 * The request's path relative to the API base, with its query string.
 * Built through `axios.getUri` so params and `paramsSerializer` produce the
 * same query the server would have seen.
 */
export function requestPathAndQuery(config: InternalAxiosRequestConfig): string {
  const full = new URL(axios.getUri(config), "http://static-demo.invalid");
  const base = config.baseURL
    ? new URL(config.baseURL, "http://static-demo.invalid").pathname.replace(
        /\/+$/,
        "",
      )
    : "";
  let path = full.pathname;
  if (base.length > 0 && (path === base || path.startsWith(`${base}/`))) {
    path = path.slice(base.length) || "/";
  }
  return `${path}${full.search}`;
}

function isStoredResponse(value: unknown): value is StoredResponse {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { status?: unknown }).status === "number"
  );
}

function decodeBase64(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** The stored body in the form `responseType` asks for. */
function bodyFor(stored: StoredResponse, responseType: string | undefined): unknown {
  const contentType = stored.headers?.["content-type"] ?? "";
  if (stored.body_base64 !== undefined) {
    const bytes = decodeBase64(stored.body_base64);
    if (responseType === "arraybuffer") return bytes.buffer;
    if (responseType === "text") return new TextDecoder().decode(bytes);
    return new Blob([bytes], { type: contentType });
  }
  if (stored.body_text !== undefined) {
    if (responseType === "blob") {
      return new Blob([stored.body_text], { type: contentType });
    }
    if (responseType === "arraybuffer") {
      return new TextEncoder().encode(stored.body_text).buffer;
    }
    return stored.body_text;
  }
  if (stored.body === undefined) return "";
  if (responseType === "blob") {
    return new Blob([JSON.stringify(stored.body)], { type: contentType });
  }
  if (responseType === "text") return JSON.stringify(stored.body);
  return stored.body;
}

function toAxiosResult(
  config: InternalAxiosRequestConfig,
  stored: StoredResponse,
): AxiosResponse {
  const headers = new AxiosHeaders({
    ...(stored.headers ?? {}),
    "x-bomlens-portal-demo-source": STATIC_DEMO_ADAPTER_MARKER,
  });
  const response: AxiosResponse = {
    data: bodyFor(stored, config.responseType),
    status: stored.status,
    statusText: String(stored.status),
    headers,
    config,
    request: {},
  };
  const validate = config.validateStatus;
  if (!validate || validate(stored.status)) return response;
  throw new AxiosError(
    `Request failed with status code ${stored.status}`,
    stored.status >= 500 ? AxiosError.ERR_BAD_RESPONSE : AxiosError.ERR_BAD_REQUEST,
    config,
    {},
    response,
  );
}

function defaultStorage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.sessionStorage;
  } catch {
    return null;
  }
}

function readJsonBody(config: InternalAxiosRequestConfig): Record<string, unknown> {
  const raw: unknown = config.data;
  if (typeof raw === "string") {
    try {
      const parsed: unknown = JSON.parse(raw);
      return typeof parsed === "object" && parsed !== null
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }
  return typeof raw === "object" && raw !== null
    ? (raw as Record<string, unknown>)
    : {};
}

export function createStaticDemoAdapter(
  options: StaticDemoAdapterOptions,
): AxiosAdapter {
  const dataBase = options.dataBase.replace(/\/+$/, "");
  const fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  const storage = options.storage === undefined ? defaultStorage() : options.storage;
  const reportMissing =
    options.reportMissing ??
    ((key: string) => {
      console.error(`[static demo] no stored response for ${key}`);
    });
  const files = new Map<string, Promise<StoredResponse | null>>();
  const now = options.now ?? (() => Date.now());
  let manifest: Promise<BundleManifest> | null = null;

  /** The bundle's manifest; an unreadable one means no date shift. */
  function readManifest(): Promise<BundleManifest> {
    if (!manifest) {
      manifest = (async () => {
        try {
          const res = await fetchImpl(`${dataBase}/manifest.json`, {
            headers: { Accept: "application/json" },
          });
          if (!res.ok) return {};
          const parsed: unknown = await res.json();
          return typeof parsed === "object" && parsed !== null
            ? (parsed as BundleManifest)
            : {};
        } catch {
          return {};
        }
      })();
    }
    return manifest;
  }

  /** `stored` with its dates moved, when it is a JSON answer and not a download. */
  async function shifted(stored: StoredResponse): Promise<StoredResponse> {
    if (stored.body === undefined || stored.headers?.["content-disposition"])
      return stored;
    const delta = shiftSince((await readManifest()).captured_at, now());
    return delta === 0
      ? stored
      : { ...stored, body: shiftDates(stored.body, delta) };
  }

  /**
   * The list engine's answer for `pathAndQuery`, or `null` when the path is
   * not a list, the full list is missing, or the engine cannot answer the query.
   */
  async function fromList(
    role: StaticDemoRole,
    pathAndQuery: string,
  ): Promise<StoredResponse | null> {
    const q = pathAndQuery.indexOf("?");
    const path = q === -1 ? pathAndQuery : pathAndQuery.slice(0, q);
    const entry = listFor(path);
    if (!entry) return null;
    const full = await lookup(
      role,
      canonicalRequestKey("GET", fullListRequest(path)),
    );
    if (!full) return null;
    // A role refused the whole list (a developer on an admin list) is
    // refused every query on it the same way.
    if (full.status !== 200) return full;
    const id = await userId(role);
    try {
      const body = answerList(
        entry,
        full.body as Record<string, unknown>,
        q === -1 ? "" : pathAndQuery.slice(q + 1),
        {
          userId: typeof id === "string" ? id : null,
        },
      );
      return { status: 200, headers: full.headers ?? JSON_HEADERS, body };
    } catch (err) {
      if (err instanceof Unsupported) return null;
      throw err;
    }
  }

  function setRole(role: StaticDemoRole | null): void {
    if (!storage) return;
    try {
      if (role === null) storage.removeItem(STATIC_DEMO_ROLE_STORAGE_KEY);
      else storage.setItem(STATIC_DEMO_ROLE_STORAGE_KEY, role);
    } catch {
      // A storage that refuses writes leaves the visitor signed out.
    }
  }

  /** The stored response for `key` in `role`'s folder, or `null`. */
  async function lookup(
    role: StaticDemoRole,
    key: string,
  ): Promise<StoredResponse | null> {
    const url = `${dataBase}/${role}/${await requestKeyHash(key)}.json`;
    let pending = files.get(url);
    if (!pending) {
      pending = (async () => {
        const res = await fetchImpl(url, {
          headers: { Accept: "application/json" },
        });
        if (!res.ok) return null;
        try {
          const parsed: unknown = await res.json();
          return isStoredResponse(parsed) ? parsed : null;
        } catch {
          // A host that answers a missing file with its HTML page.
          return null;
        }
      })();
      files.set(url, pending);
      // A transport failure is not cached; the next request tries again.
      pending.catch(() => files.delete(url));
    }
    return pending;
  }

  async function lookupOrMissing(
    role: StaticDemoRole,
    key: string,
    instance: string,
  ): Promise<StoredResponse> {
    const stored = await lookup(role, key);
    if (stored) return stored;
    reportMissing(key);
    return notStored(instance);
  }

  async function userId(role: StaticDemoRole): Promise<StoredResponse | string> {
    const me = await lookupOrMissing(
      role,
      canonicalRequestKey("GET", "/auth/me"),
      "/auth/me",
    );
    const id = (me.body as { id?: unknown } | undefined)?.id;
    if (me.status !== 200 || typeof id !== "string") return me;
    return id;
  }

  async function tokenFor(role: StaticDemoRole): Promise<StoredResponse> {
    const id = await userId(role);
    if (typeof id !== "string") return id;
    return {
      status: 200,
      headers: JSON_HEADERS,
      body: {
        access_token: demoAccessToken(id, role),
        token_type: "bearer",
        expires_in: 1800,
      },
    };
  }

  async function answer(config: InternalAxiosRequestConfig): Promise<StoredResponse> {
    const method = (config.method ?? "get").toUpperCase();
    const pathAndQuery = requestPathAndQuery(config);
    const path = pathAndQuery.split("?")[0];
    const role = readStaticDemoRole(storage);

    if (method === "GET" && path === "/health") {
      return { status: 200, headers: JSON_HEADERS, body: HEALTH_BODY };
    }
    if (method === "POST" && path === "/auth/login") {
      const requested = readJsonBody(config).demo_role;
      if (!isStaticDemoRole(requested)) {
        return problem(401, "Unauthorized", "Choose a demo role.", path);
      }
      const token = await tokenFor(requested);
      if (token.status === 200) setRole(requested);
      return token;
    }
    if (method === "POST" && path === "/auth/refresh") {
      return role ? tokenFor(role) : unauthorized(path);
    }
    if (method === "POST" && path === "/auth/logout") {
      setRole(null);
      return { status: 204 };
    }
    if (method === "POST" && path === "/v1/client-errors") {
      return { status: 204 };
    }
    if (method !== "GET") {
      return demoReadOnlyProblem(path);
    }
    if (path === "/auth/oauth/providers") {
      return { status: 200, headers: JSON_HEADERS, body: { providers: [] } };
    }
    if (!role) {
      return unauthorized(path);
    }
    const key = canonicalRequestKey(method, pathAndQuery);
    const stored =
      (await lookup(role, key)) ?? (await fromList(role, pathAndQuery));
    if (stored) return shifted(stored);
    reportMissing(key);
    return notStored(path);
  }

  return async (config) => {
    let stored: StoredResponse;
    try {
      stored = await answer(config);
    } catch (err) {
      // The bundle could not be reached: the same shape as a request that
      // never reached a server.
      throw new AxiosError(
        // problem-detail-lint-allow: building the transport error, not rendering it
        err instanceof Error ? err.message : "network error",
        AxiosError.ERR_NETWORK,
        config,
        {},
      );
    }
    return toAxiosResult(config, stored);
  };
}
