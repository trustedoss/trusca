/**
 * ProjectDevSecOpsHarness: domain verbs for the DevSecOps tab of a project.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 */
import { gzipSync } from "node:zlib";

import { expect } from "@playwright/test";

import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;
const BACKEND_URL = process.env.E2E_BACKEND_URL ?? "http://localhost:8000";

export type CheckKey =
  | "secret_detection"
  | "sast"
  | "sca"
  | "container"
  | "iac"
  | "dast";

export class ProjectDevSecOpsHarness extends PortalPage {
  async open(projectId: string, view?: "ci" | "evidence"): Promise<void> {
    await this.gotoProjectDetail(projectId, {
      tab: "devsecops",
      params: view ? { view } : {},
    });
    const root =
      view === "ci"
        ? "devsecops-ci"
        : view === "evidence"
          ? "devsecops-evidence"
          : "devsecops-posture";
    await expect(this.page.getByTestId(root)).toBeVisible({ timeout: TIMEOUT });
  }

  async openEvidenceView(): Promise<void> {
    await this.page.getByTestId("devsecops-view-evidence").click();
    await expect(this.page.getByTestId("devsecops-evidence")).toBeVisible({
      timeout: TIMEOUT,
    });
    await expect(this.page).toHaveURL(/view=evidence/);
  }

  async openCiView(): Promise<void> {
    await this.page.getByTestId("devsecops-view-ci").click();
    await expect(this.page.getByTestId("devsecops-ci")).toBeVisible();
    await expect(this.page).toHaveURL(/view=ci/);
  }

  // ───── status view ─────────────────────────────────────────────────────
  async expectGateState(check: CheckKey, state: string): Promise<void> {
    await expect(this.page.getByTestId(`devsecops-gate-${check}`)).toHaveAttribute(
      "data-state",
      state,
      { timeout: TIMEOUT },
    );
  }

  async expandGate(check: CheckKey): Promise<void> {
    await this.page.getByTestId(`devsecops-expand-${check}`).click();
    await expect(this.page.getByTestId(`devsecops-detail-${check}`)).toBeVisible();
  }

  async expectDeclareBlocked(check: CheckKey): Promise<void> {
    const button = this.page.getByTestId(`devsecops-declare-${check}`);
    await expect(button).toHaveAttribute("aria-disabled", "true");
    await expect(button).toHaveAttribute("aria-describedby", /.+/);
    await button.click({ force: true });
    await expect(this.page.getByTestId("devsecops-reason-dialog")).toHaveCount(0);
  }

  /** Declare or withdraw, whichever the expanded row offers. */
  async changeApplicability(check: CheckKey, reason: string): Promise<void> {
    await this.page.getByTestId(`devsecops-declare-${check}`).click();
    await this.page.getByTestId("devsecops-reason-input").fill(reason);
    await this.page.getByTestId("devsecops-reason-confirm").click();
    await expect(this.page.getByTestId("devsecops-reason-dialog")).toHaveCount(0, {
      timeout: TIMEOUT,
    });
  }

  async expectDeclaration(check: CheckKey, reason: string): Promise<void> {
    await expect(
      this.page.getByTestId(`devsecops-declared-${check}`),
    ).toContainText(reason);
  }

  async expectMaturityVisible(): Promise<void> {
    await expect(this.page.getByTestId("devsecops-maturity-level")).toBeVisible();
  }

  // ───── CI view ─────────────────────────────────────────────────────────
  async expectProjectIdValue(projectId: string): Promise<void> {
    await expect(
      this.page.getByTestId("devsecops-value-TRUSTEDOSS_PROJECT_ID"),
    ).toHaveText(projectId);
  }

  async expectUploadListed(runId: string): Promise<void> {
    await expect(
      this.page.locator(
        `[data-testid="devsecops-upload"][data-run-id="${runId}"]`,
      ),
    ).toBeVisible({ timeout: TIMEOUT });
  }

  // ───── layout ──────────────────────────────────────────────────────────
  /** Every project tab sits on one line. */
  async expectTabStripOnOneLine(): Promise<void> {
    const tops = await this.page
      .getByTestId("project-detail-tabs")
      .getByRole("tab")
      .evaluateAll((tabs) =>
        tabs.map((tab) => Math.round(tab.getBoundingClientRect().top)),
      );
    expect(tops.length).toBe(9);
    expect(new Set(tops).size).toBe(1);
  }

  // ───── REST (seed shaping) ─────────────────────────────────────────────
  /** One SAST upload as a signed-in user; returns the run id. */
  async apiUploadSast(
    email: string,
    password: string,
    projectId: string,
  ): Promise<string> {
    const login = await this.page.request.post(`${BACKEND_URL}/auth/login`, {
      data: { email, password },
    });
    expect(login.ok(), await login.text()).toBe(true);
    const { access_token: token } = (await login.json()) as {
      access_token: string;
    };
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep", rules: [{ id: "e2e.rule" }] } },
          results: [
            {
              ruleId: "e2e.rule",
              level: "error",
              message: { text: "e2e finding" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/app.py" },
                    region: { startLine: 1 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };
    const response = await this.page.request.post(
      `${BACKEND_URL}/v1/projects/${projectId}/security-checks/sarif`,
      {
        headers: { Authorization: `Bearer ${token}` },
        multipart: {
          check_type: "sast",
          trigger: "push",
          ref: "main",
          run_key: `e2e-${Date.now()}`,
          sarif: {
            name: "results.sarif.gz",
            mimeType: "application/gzip",
            buffer: gzipSync(Buffer.from(JSON.stringify(sarif))),
          },
        },
      },
    );
    expect(response.status(), await response.text()).toBe(202);
    return ((await response.json()) as { run_id: string }).run_id;
  }
}
