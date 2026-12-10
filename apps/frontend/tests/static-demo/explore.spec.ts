/**
 * A walk through the static demo build: served under the public demo's
 * sub-path, with no backend, answering from the fixture bundle.
 *
 * Covers what the static mode adds or changes: signing in by role, hash
 * routes that survive a reload with the role intact, a refused write, the
 * role switch, the scan log download and the skip link. Data coverage and
 * console-error counting belong to the check of the real captured bundle.
 */
import { expect, test, type Page } from "@playwright/test";

import { PROJECT_ID, PROJECT_NAME, SCAN_ID, SCAN_LOG } from "./fixture";
import { STATIC_DEMO_BASE_PATH } from "./paths";

/** Uncaught exceptions on the page; any one fails the test. */
function collectPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(err.message));
  return errors;
}

async function signInAs(page: Page, role: "explore" | "dev") {
  await page.goto(STATIC_DEMO_BASE_PATH);
  await page.getByTestId(`static-demo-role-${role}`).click();
  await expect(page.getByTestId("dashboard-page")).toBeVisible();
}

test.describe("static demo", () => {
  test("signs in by role and lands on the dashboard", async ({ page }) => {
    const errors = collectPageErrors(page);
    await page.goto(STATIC_DEMO_BASE_PATH);

    // The role buttons replace the form; nothing asks for a password.
    await expect(page.getByTestId("static-demo-role-picker")).toBeVisible();
    await expect(page.getByTestId("login-form")).toHaveCount(0);
    await expect(page.getByTestId("login-password")).toHaveCount(0);

    await page.getByTestId("static-demo-role-explore").click();

    await expect(page.getByTestId("dashboard-page")).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`${STATIC_DEMO_BASE_PATH}#/$`));
    await expect(page.getByTestId("static-demo-current-role")).toHaveText(
      "Viewing as Administrator",
    );
    await expect(page.getByTestId("nav-admin-users")).toBeVisible();
    expect(errors).toEqual([]);
  });

  test("keeps the screen and the role across a reload of a deep link", async ({ page }) => {
    const errors = collectPageErrors(page);
    await signInAs(page, "dev");

    await page.goto(`${STATIC_DEMO_BASE_PATH}#/projects/${PROJECT_ID}?tab=components`);
    await expect(page.getByTestId("project-detail-title")).toHaveText(PROJECT_NAME);
    await expect(page.getByTestId("project-detail-tab-components")).toHaveAttribute(
      "aria-selected",
      "true",
    );

    await page.reload();

    await expect(page).toHaveURL(
      new RegExp(`${STATIC_DEMO_BASE_PATH}#/projects/${PROJECT_ID}\\?tab=components$`),
    );
    await expect(page.getByTestId("project-detail-title")).toHaveText(PROJECT_NAME);
    await expect(page.getByTestId("project-detail-tab-components")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await expect(page.getByTestId("static-demo-current-role")).toHaveText(
      "Viewing as Developer",
    );
    expect(errors).toEqual([]);
  });

  test("answers a write with the read-only demo message", async ({ page }) => {
    await signInAs(page, "explore");
    await page.goto(`${STATIC_DEMO_BASE_PATH}#/profile`);

    await page.getByTestId("profile-mfa-start").click();
    await page.getByTestId("profile-mfa-password").fill("anything-at-all");
    await page.getByTestId("profile-mfa-step-up-submit").click();

    await expect(page.getByTestId("profile-mfa-error")).toContainText(
      "Disabled in the read-only demo",
    );
  });

  test("switching role drops the administration menu", async ({ page }) => {
    const errors = collectPageErrors(page);
    await signInAs(page, "explore");
    await page.goto(`${STATIC_DEMO_BASE_PATH}#/projects/${PROJECT_ID}`);
    await expect(page.getByTestId("nav-admin-users")).toBeVisible();

    await page.getByTestId("static-demo-switch-role").click();

    await expect(page.getByTestId("dashboard-page")).toBeVisible();
    await expect(page.getByTestId("static-demo-current-role")).toHaveText(
      "Viewing as Developer",
    );
    await expect(page.getByTestId("nav-admin-users")).toHaveCount(0);
    expect(errors).toEqual([]);
  });

  test("downloads a finished scan's log", async ({ page }) => {
    await signInAs(page, "explore");
    await page.goto(`${STATIC_DEMO_BASE_PATH}#/scans/${SCAN_ID}`);

    const download = page.waitForEvent("download");
    await page.getByTestId("scan-detail-page-download").click();
    const file = await download;

    expect(file.suggestedFilename()).toBe(`scan-${SCAN_ID}.log`);
    const stream = await file.createReadStream();
    const chunks: Buffer[] = [];
    for await (const chunk of stream) chunks.push(chunk as Buffer);
    expect(Buffer.concat(chunks).toString("utf8")).toBe(SCAN_LOG);
  });

  test("the skip link moves focus to the content without leaving the page", async ({ page }) => {
    await signInAs(page, "explore");
    const before = page.url();

    await page.keyboard.press("Tab");
    await expect(page.getByTestId("skip-to-content")).toBeFocused();
    await page.keyboard.press("Enter");

    await expect(page.getByTestId("app-main")).toBeFocused();
    expect(page.url()).toBe(before);
    await expect(page.getByTestId("dashboard-page")).toBeVisible();
  });
});
