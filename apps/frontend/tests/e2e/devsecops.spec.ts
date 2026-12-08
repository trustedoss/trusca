/**
 * The DevSecOps tab of a project, against the docker-compose dev stack.
 * Selectors live in `tests/_harness/ProjectDevSecOpsHarness.ts`.
 */
import { expect, test, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { ProjectDevSecOpsHarness } from "../_harness/ProjectDevSecOpsHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";

function acquireSeed(testInfo: TestInfo): SeedSummary | null {
  try {
    return seedE2eUser({
      projectNames: ["devsecops-tab"],
      extraMembers: 1,
      extraTeamAdmin: true,
    });
  } catch (err) {
    testInfo.skip(
      true,
      `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return null;
  }
}

test.describe("@devsecops project tab", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a team admin declares and withdraws not applicable, then sees an upload", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const admin = seed.extra_members?.find((m) => m.role === "group_admin");
    expect(admin).toBeDefined();
    const projectId = seed.project_ids[0];

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(admin!.email, seed.password);

    const tab = new ProjectDevSecOpsHarness(page);
    await tab.open(projectId);
    await tab.expectMaturityVisible();
    await tab.expectGateState("iac", "never");

    await tab.expandGate("secret_detection");
    await tab.expectDeclareBlocked("secret_detection");

    await tab.expandGate("iac");
    await tab.changeApplicability("iac", "No infrastructure code here");
    await tab.expectGateState("iac", "not_applicable");
    await tab.expectDeclaration("iac", "No infrastructure code here");

    await tab.changeApplicability("iac", "Terraform was added");
    await tab.expectGateState("iac", "never");

    const runId = await tab.apiUploadSast(admin!.email, seed.password, projectId);
    await tab.open(projectId, "ci");
    await tab.expectProjectIdValue(projectId);
    await tab.expectUploadListed(runId);
  });

  for (const language of ["en", "ko"]) {
    test(`a developer reads the tab and the strip stays on one line (${language})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      await page.setViewportSize({ width: 1024, height: 800 });
      await page.addInitScript((value) => {
        window.localStorage.setItem("trustedoss.lang", value);
      }, language);

      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(seed.email, seed.password);

      const tab = new ProjectDevSecOpsHarness(page);
      await tab.open(seed.project_ids[0]);
      await tab.expectTabStripOnOneLine();
      await tab.expandGate("iac");
      await tab.expectDeclareBlocked("iac");
      await tab.openCiView();
    });
  }
});
