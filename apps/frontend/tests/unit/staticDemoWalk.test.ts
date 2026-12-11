/**
 * The static demo walk's inputs: the routes it reads from the app and the
 * paths it builds for. The walk itself runs on a captured bundle in CI
 * (tests/static-demo/captured.spec.ts); these pin the readers it relies on,
 * because a reader that silently found nothing would make the walk pass
 * having visited nothing.
 */
import { describe, expect, it } from "vitest";

import {
  checkDataTag,
  docsBaseUrl,
  STATIC_DEMO_BASE_PATH,
} from "../static-demo/paths";
import {
  appRoutes,
  NOT_WALKED,
  projectTabs,
  routesToWalk,
  routeTemplates,
} from "../static-demo/routes";

describe("route templates", () => {
  it("joins nested routes, takes index routes and ignores comments", () => {
    const source = `
      // <Route path="/commented" element={<X />} />
      <Routes>
        <Route path="/login" element={<A />} />
        <Route path="/" element={<Shell />}>
          <Route index element={<Home />} />
          <Route path="projects/:id" element={<P />} />
          <Route path="admin" element={<Admin />}>
            <Route index element={<Navigate to="users" />} />
            <Route path="users" element={<U />} />
          </Route>
        </Route>
      </Routes>`;
    expect(routeTemplates(source)).toEqual([
      "/login",
      "/",
      "/projects/:id",
      "/admin",
      "/admin/users",
    ]);
  });

  it("refuses a path that is not a literal", () => {
    expect(() => routeTemplates(`<Route path={dynamic} element={<A />} />`)).toThrow(
      /not a string literal/,
    );
  });

  it("reads the real route table and tab list", () => {
    const { templates, tabs } = appRoutes();
    expect(templates).toEqual(
      expect.arrayContaining(["/", "/projects/:id", "/admin/health", "/scans/:scanId", "/about"]),
    );
    expect(templates.length).toBeGreaterThan(25);
    expect(tabs).toEqual(expect.arrayContaining(["overview", "reports", "settings"]));
    for (const skipped of Object.keys(NOT_WALKED)) expect(templates).toContain(skipped);
  });

  it("reads the project tabs from ALLOWED_TABS", () => {
    expect(projectTabs(`const ALLOWED_TABS = new Set([\n  "a",\n  "b",\n]);`)).toEqual(["a", "b"]);
    expect(() => projectTabs("const OTHER = 1;")).toThrow(/ALLOWED_TABS not found/);
  });
});

describe("routes to walk", () => {
  const ids = {
    projects: ["p1", "p2"],
    group: "g1",
    scan: "s1",
    finding: { project: "p1", id: "f1" },
    component: { project: "p2", id: "c1" },
  };

  it("fills every parameter the app uses and skips the listed ones", () => {
    const { templates, tabs } = appRoutes();
    const { paths, missing } = routesToWalk(templates, tabs, ids);
    expect(missing).toEqual([]);
    expect(paths).toContain("/projects/p2?tab=reports");
    expect(paths).toContain("/projects/p1/vulnerabilities/f1");
    expect(paths).toContain("/projects/p2/components/c1");
    expect(paths).toContain("/groups/g1");
    expect(paths).toContain("/scans/s1");
    expect(paths).toContain("/admin/health");
    expect(paths.filter((p) => p.startsWith("/projects/p1?tab="))).toHaveLength(tabs.length);
    expect(paths.some((p) => p.includes(":"))).toBe(false);
    for (const skipped of Object.keys(NOT_WALKED)) expect(paths).not.toContain(skipped);
  });

  it("reports a route the bundle has no id for", () => {
    const { missing } = routesToWalk(["/groups/:groupId", "/scans/:scanId"], [], {
      projects: [],
    });
    expect(missing).toEqual(["/groups/:groupId", "/scans/:scanId"]);
  });

  it("fails on a parameter it does not know", () => {
    expect(() => routesToWalk(["/things/:thingId"], [], ids)).toThrow(/does not know how to fill/);
  });
});

describe("paths", () => {
  it("puts the demo under the documentation site", () => {
    expect(STATIC_DEMO_BASE_PATH).toBe("/bomlens-portal/demo/");
  });

  it("reads one baseUrl and refuses what it cannot use", () => {
    expect(docsBaseUrl(`  url: "x",\n  baseUrl: "/site/",\n`)).toBe("/site/");
    expect(() => docsBaseUrl(`url: "x"`)).toThrow(/found 0/);
    expect(() => docsBaseUrl(`  baseUrl: "/a/",\n  baseUrl: "/b/",`)).toThrow(/found 2/);
    expect(() => docsBaseUrl(`  baseUrl: "site/",`)).toThrow(/start and end/);
  });

  it("takes a release tag or a word as the data folder, nothing else", () => {
    expect(checkDataTag("v0.26.0")).toBe("v0.26.0");
    expect(checkDataTag("preview")).toBe("preview");
    for (const bad of ["", "../x", "a/b", "-x", "a b"]) {
      expect(() => checkDataTag(bad)).toThrow(/plain folder name/);
    }
  });
});
