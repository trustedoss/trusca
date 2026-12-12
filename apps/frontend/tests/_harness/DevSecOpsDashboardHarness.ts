/**
 * DevSecOpsDashboardHarness: domain verbs for the company-wide DevSecOps
 * screens (`/devsecops` and `/devsecops/evidence`) and the evidence view of
 * a project's DevSecOps tab.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 */
import { expect } from "@playwright/test";

import { PortalPage } from "./PortalPage";
import type { CheckKey } from "./ProjectDevSecOpsHarness";

const TIMEOUT = 10_000;

export type CellState = "covered" | "stale" | "failed" | "never" | "not_applicable";
export type EvidenceState = "recorded" | "partial" | "none" | "out_of_scope";

export class DevSecOpsDashboardHarness extends PortalPage {
  /** Straight to `/devsecops`, waiting past the skeleton. */
  async open(): Promise<void> {
    await this.goto("/devsecops");
    await this.expectOverviewSettled();
  }

  /** Through the sidebar entry, client-side. */
  async openFromSidebar(): Promise<void> {
    await this.sidebar().getByTestId("nav-devsecops").click();
    await expect(this.page).toHaveURL(/\/devsecops$/);
    await this.expectOverviewSettled();
  }

  async expectOverviewSettled(): Promise<void> {
    await expect(this.page.getByTestId("devsecops-page")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page.getByTestId("devsecops-page-loading")).toHaveCount(0, {
      timeout: TIMEOUT,
    });
  }

  // ───── matrix ──────────────────────────────────────────────────────────
  async expectProjectRow(projectId: string): Promise<void> {
    await expect(this.page.getByTestId(`devsecops-row-${projectId}`)).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async expectCellState(projectId: string, check: CheckKey, state: CellState): Promise<void> {
    await expect(this.page.getByTestId(`devsecops-cell-${projectId}-${check}`)).toHaveAttribute(
      "data-state",
      state,
      { timeout: TIMEOUT },
    );
  }

  /** Every check cell of the row carries an icon and a label. */
  async expectRowCellsLabelled(projectId: string): Promise<void> {
    const cells = this.page
      .getByTestId(`devsecops-row-${projectId}`)
      .locator('[data-testid^="devsecops-cell-"]');
    await expect(cells).toHaveCount(6);
    for (const cell of await cells.all()) {
      await expect(cell.locator("svg")).toHaveCount(1);
      await expect(cell).not.toHaveText("");
    }
  }

  async filterByState(state: CellState | "all"): Promise<void> {
    await this.page.getByTestId("devsecops-filter-state").selectOption(state);
  }

  async expectRowHidden(projectId: string): Promise<void> {
    await expect(this.page.getByTestId(`devsecops-row-${projectId}`)).toHaveCount(0);
  }

  async openProjectFromRow(projectId: string): Promise<void> {
    await this.page.getByTestId(`devsecops-row-${projectId}`).getByRole("link").click();
    await expect(this.page).toHaveURL(new RegExp(`/projects/${projectId}\\?tab=devsecops`));
  }

  // ───── panels ──────────────────────────────────────────────────────────
  /** The distribution lists level 3 twice: with and without declarations. */
  async expectLevelThreeSplit(): Promise<void> {
    await expect(this.page.getByTestId("devsecops-bucket-level_3")).toBeVisible();
    await expect(this.page.getByTestId("devsecops-bucket-level_3_na")).toBeVisible();
  }

  async expectFailurePanel(): Promise<void> {
    await expect(this.page.getByTestId("devsecops-failures")).toBeVisible();
  }

  async pickFailureWindow(days: 7 | 30): Promise<void> {
    await this.page.getByTestId(`devsecops-failures-days-${days}`).click();
    await expect(this.page.getByTestId(`devsecops-failures-days-${days}`)).toHaveAttribute(
      "aria-pressed",
      "true",
    );
  }

  // ───── evidence ────────────────────────────────────────────────────────
  async openEvidenceFromOverview(): Promise<void> {
    await this.page.getByTestId("devsecops-evidence-open").click();
    await expect(this.page).toHaveURL(/\/devsecops\/evidence$/);
    await expect(this.page.getByTestId("evidence-items")).toBeVisible({ timeout: TIMEOUT });
  }

  async openEvidence(): Promise<void> {
    await this.goto("/devsecops/evidence");
    await expect(this.page.getByTestId("evidence-items")).toBeVisible({ timeout: TIMEOUT });
  }

  async expectNotCertificationNotice(): Promise<void> {
    await expect(this.page.getByTestId("evidence-notice").first()).toHaveAttribute(
      "data-code",
      "not_a_certification",
    );
  }

  async expectEvidenceItemState(itemId: string, state: EvidenceState): Promise<void> {
    await expect(
      this.page.getByTestId(`evidence-item-${itemId.replaceAll(".", "_")}`),
    ).toHaveAttribute("data-state", state, { timeout: TIMEOUT });
  }

  /** Secret detection is listed apart from the checks beyond the standard. */
  async expectSecretDetectionUnlinked(): Promise<void> {
    await expect(
      this.page
        .getByTestId("evidence-other-no_linked_item")
        .getByTestId("evidence-other-check-secret_detection"),
    ).toBeVisible();
    await expect(
      this.page
        .getByTestId("evidence-other-beyond_standard")
        .getByTestId("evidence-other-check-secret_detection"),
    ).toHaveCount(0);
  }

  /** The evidence view of one project's DevSecOps tab. */
  async openProjectEvidence(projectId: string): Promise<void> {
    await this.gotoProjectDetail(projectId, {
      tab: "devsecops",
      params: { view: "evidence" },
    });
    await expect(this.page.getByTestId("devsecops-evidence")).toBeVisible({ timeout: TIMEOUT });
  }
}
