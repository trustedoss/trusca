/**
 * The static demo build on a captured bundle: every screen a visitor can
 * reach by the sidebar or a project tab loads without asking for a response
 * the capture did not store.
 *
 * Runs when STATIC_DEMO_BUNDLE names a bundle written by
 * apps/backend/scripts/demo_capture (CI's static-demo-capture job). The
 * adapter logs a console error for every request it has no file for; this
 * walk counts them. The ids it visits come from the bundle itself.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { expect, test, type Page, type Request } from "@playwright/test";

import { canonicalRequestKey, requestKeyHash } from "../../src/lib/demoStatic/key";
import { STATIC_DEMO_BASE_PATH, STATIC_DEMO_BUNDLE } from "./paths";

/**
 * Requests the capture may never store (FORBIDDEN in
 * apps/backend/scripts/demo_capture/plan.py) that a screen still makes. The
 * system health page asks for the anonymisation queue.
 */
const ALLOWED_GAPS = [/^GET \/v1\/user-anonymisation\//];

const PROJECT_TABS = [
  "overview",
  "releases",
  "components",
  "vulnerabilities",
  "source",
  "compliance",
  "devsecops",
  "reports",
  "settings",
];

const SHARED_ROUTES = [
  "/",
  "/components",
  "/projects",
  "/groups",
  "/scans",
  "/approvals",
  "/policies",
  "/integrations",
  "/notifications",
  "/profile",
  "/about",
];

const ADMIN_ROUTES = [
  "/admin/users",
  "/admin/teams",
  "/admin/scans",
  "/admin/disk",
  "/admin/audit",
  "/admin/health",
  "/admin/backup",
];

interface Item {
  id: string;
  name?: string;
}

/** The stored JSON body for `GET path` in `role`'s folder. */
async function stored(role: string, path: string): Promise<{ items: Item[] }> {
  const name = await requestKeyHash(canonicalRequestKey("GET", path));
  const file = JSON.parse(readFileSync(join(STATIC_DEMO_BUNDLE, role, `${name}.json`), "utf8"));
  expect(file.status, `${role} ${path}`).toBe(200);
  return file.body;
}

async function walk(page: Page, role: "explore" | "dev") {
  const projects = (await stored(role, "/v1/projects?page=1&size=100")).items;
  const scans = (await stored(role, "/v1/scans?page=1&size=20")).items;
  const groups = (await stored(role, "/v1/groups?page=1&page_size=50")).items;
  expect(projects.length, "projects in the bundle").toBeGreaterThan(0);

  const routes = [...SHARED_ROUTES, ...(role === "explore" ? ADMIN_ROUTES : [])];
  if (groups[0]) routes.push(`/groups/${groups[0].id}`);
  if (scans[0]) routes.push(`/scans/${scans[0].id}`);
  for (const project of projects) {
    for (const tab of PROJECT_TABS) routes.push(`/projects/${project.id}?tab=${tab}`);
  }

  let route = "sign-in";
  const gaps: string[] = [];
  const pageErrors: string[] = [];
  let bundleFiles = 0;
  page.on("console", (message) => {
    const match = message.text().match(/no stored response for (.*)$/);
    if (match && !ALLOWED_GAPS.some((gap) => gap.test(match[1]))) {
      gaps.push(`${route}: ${match[1]}`);
    }
  });
  page.on("pageerror", (err) => pageErrors.push(`${route}: ${err.message}`));
  page.on("response", (response) => {
    if (response.url().includes("/data/captured/") && response.status() === 200) bundleFiles += 1;
  });
  // A hash route change is not a page load, so the load states return at
  // once. Wait instead until no bundle file has been in flight for a while.
  let inFlight = 0;
  let lastChange = Date.now();
  const isBundle = (url: string) => url.includes("/data/captured/");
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
  const settle = () =>
    expect
      .poll(() => inFlight === 0 && Date.now() - lastChange > 750, { timeout: 30_000 })
      .toBe(true);

  await page.goto(STATIC_DEMO_BASE_PATH);
  await page.getByTestId(`static-demo-role-${role}`).click();
  await expect(page.getByTestId("dashboard-page")).toBeVisible();

  for (const path of routes) {
    route = path;
    await page.goto(`${STATIC_DEMO_BASE_PATH}#${path}`);
    await settle();
    await expect(page.getByText(/something went wrong/i), path).toHaveCount(0);
  }

  await page.goto(`${STATIC_DEMO_BASE_PATH}#/projects`);
  for (const project of projects) {
    await expect(page.getByText(project.name ?? project.id, { exact: true }).first()).toBeVisible();
  }

  expect(gaps, "requests the bundle has no answer for").toEqual([]);
  expect(pageErrors, "uncaught errors").toEqual([]);
  // A walk that read nothing from the bundle would also see no gaps.
  expect(bundleFiles).toBeGreaterThan(routes.length);
}

test.describe("static demo on the captured bundle", () => {
  test.setTimeout(600_000);

  test("every screen the administrator reaches is in the bundle", async ({ page }) => {
    await walk(page, "explore");
    await page.goto(`${STATIC_DEMO_BASE_PATH}#/admin/users`);
    await expect(page.getByText("explore@demo.trustedoss.dev").first()).toBeVisible();
  });

  test("every screen the developer reaches is in the bundle", async ({ page }) => {
    await walk(page, "dev");
    await expect(page.getByTestId("nav-admin-users")).toHaveCount(0);
  });
});
