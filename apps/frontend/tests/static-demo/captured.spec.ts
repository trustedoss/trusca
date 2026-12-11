/**
 * The static demo build on a captured bundle, walked the way it is
 * published: every route in the app's route table and every project tab, as
 * each role, with no console error, no error boundary and no accessibility
 * violation on any of them.
 *
 * Runs when STATIC_DEMO_BUNDLE names a bundle written by
 * apps/backend/scripts/demo_capture (the static demo build workflow). The
 * adapter logs a console error for every request it has no file for, so a
 * missing capture fails here as a console error. The routes come from
 * src/router.tsx (routes.ts) and the ids they need from the bundle itself.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Request } from "@playwright/test";

import { canonicalRequestKey, requestKeyHash } from "../../src/lib/demoStatic/key";
import { STATIC_DEMO_BASE_PATH, STATIC_DEMO_BUNDLE, STATIC_DEMO_DATA_BASE } from "./paths";
import { appRoutes, routesToWalk, type RouteIds } from "./routes";

/** WCAG 2.1 A and AA, the standard tests/a11y/a11y.spec.ts holds the app to. */
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

type Role = "explore" | "dev";

interface Item {
  id: string;
  name?: string;
}

/** The stored JSON body for `GET path` in `role`'s folder. */
async function stored(role: Role, path: string): Promise<{ items: Item[] }> {
  const name = await requestKeyHash(canonicalRequestKey("GET", path));
  const file = JSON.parse(readFileSync(join(STATIC_DEMO_BUNDLE, role, `${name}.json`), "utf8"));
  expect(file.status, `${role} ${path}`).toBe(200);
  return file.body;
}

async function idsFor(role: Role): Promise<{ ids: RouteIds; projects: Item[] }> {
  const projects = (await stored(role, "/v1/projects?page=1&size=100")).items;
  const scans = (await stored(role, "/v1/scans?page=1&size=20")).items;
  const groups = (await stored(role, "/v1/groups?page=1&page_size=50")).items;
  const ids: RouteIds = {
    projects: projects.map((p) => p.id),
    group: groups[0]?.id,
    scan: scans[0]?.id,
  };
  for (const project of projects) {
    if (!ids.finding) {
      const findings = await stored(role, `/v1/projects/${project.id}/vulnerabilities?static_demo_list=full`);
      if (findings.items[0]) ids.finding = { project: project.id, id: findings.items[0].id };
    }
    if (!ids.component) {
      const components = await stored(role, `/v1/projects/${project.id}/components?static_demo_list=full`);
      if (components.items[0]) ids.component = { project: project.id, id: components.items[0].id };
    }
  }
  return { ids, projects };
}

/**
 * Wait until no bundle file has been in flight for a while (a hash route
 * change is not a page load, so the load states return at once), then until
 * every finite animation has finished: axe folds a fading ancestor's opacity
 * into the colours it measures.
 */
function settler(page: Page) {
  let inFlight = 0;
  let lastChange = Date.now();
  let bundleFiles = 0;
  const isBundle = (url: string) => url.includes(`${STATIC_DEMO_DATA_BASE}/`);
  page.on("request", (request) => {
    if (isBundle(request.url())) {
      inFlight += 1;
      lastChange = Date.now();
    }
  });
  const done = (request: Request) => {
    if (isBundle(request.url())) {
      inFlight -= 1;
      lastChange = Date.now();
    }
  };
  page.on("requestfinished", done);
  page.on("requestfailed", done);
  page.on("response", (response) => {
    if (isBundle(response.url()) && response.status() === 200) bundleFiles += 1;
  });
  return {
    files: () => bundleFiles,
    settle: async () => {
      await expect
        .poll(() => inFlight === 0 && Date.now() - lastChange > 750, { timeout: 30_000 })
        .toBe(true);
      await page.waitForFunction(() =>
        document
          .getAnimations()
          .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
          .every((a) => a.playState === "finished" || a.playState === "idle"),
      );
    },
  };
}

async function walk(page: Page, role: Role) {
  const { ids, projects } = await idsFor(role);
  expect(projects.length, "projects in the bundle").toBeGreaterThan(0);
  const { templates, tabs } = appRoutes();
  const { paths, missing } = routesToWalk(templates, tabs, ids);
  expect(missing, "routes the bundle has no ids for").toEqual([]);

  let route = "sign-in";
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const violations: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(`${route}: ${message.text()}`);
  });
  page.on("pageerror", (err) => pageErrors.push(`${route}: ${err.message}`));
  const { files, settle } = settler(page);

  await page.goto(STATIC_DEMO_BASE_PATH);
  await page.getByTestId(`static-demo-role-${role}`).click();
  await expect(page.getByTestId("dashboard-page")).toBeVisible();

  for (const path of paths) {
    route = path;
    await page.goto(`${STATIC_DEMO_BASE_PATH}#${path}`);
    await settle();
    await expect(page.getByTestId("error-boundary-fallback"), path).toHaveCount(0);
    const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
    for (const violation of results.violations) {
      const where = violation.nodes.map((node) => node.target.join(" ")).join(", ");
      violations.push(`${path}: ${violation.id} (${violation.nodes.length}) ${where}`);
    }
  }

  await page.goto(`${STATIC_DEMO_BASE_PATH}#/projects`);
  for (const project of projects) {
    await expect(page.getByText(project.name ?? project.id, { exact: true }).first()).toBeVisible();
  }

  expect(consoleErrors, "console errors").toEqual([]);
  expect(pageErrors, "uncaught errors").toEqual([]);
  expect(violations, "accessibility violations").toEqual([]);
  // A walk that read nothing from the bundle would also see no errors.
  expect(files()).toBeGreaterThan(paths.length);
}

test.describe("static demo on the captured bundle", () => {
  test.setTimeout(1_200_000);

  test("every screen the administrator reaches works", async ({ page }) => {
    await walk(page, "explore");
    await page.goto(`${STATIC_DEMO_BASE_PATH}#/admin/users`);
    await expect(page.getByText("explore@demo.trustedoss.dev").first()).toBeVisible();
    // The anonymisation queue is never captured; the panel says so instead
    // of failing.
    await page.goto(`${STATIC_DEMO_BASE_PATH}#/admin/health`);
    await expect(page.getByTestId("anonymisation-backlog-panel")).toHaveAttribute(
      "data-status",
      "static-demo",
    );
  });

  test("every screen the developer reaches works", async ({ page }) => {
    await walk(page, "dev");
    await expect(page.getByTestId("nav-admin-users")).toHaveCount(0);
  });
});
