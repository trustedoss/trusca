import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { StatusPill } from "@/components/primer/status-pill";

describe("StatusPill", () => {
  it("renders the label with a decorative dot and the tone's classes", () => {
    render(<StatusPill tone="warning">Pending</StatusPill>);
    const pill = screen.getByText("Pending").parentElement as HTMLElement;
    expect(pill).toHaveAttribute("data-tone", "warning");
    expect(pill.className).toContain("bg-status-warning-subtle");
    expect(pill.className).not.toContain("risk-medium");
    expect(pill.querySelector('span[aria-hidden="true"]')).not.toBeNull();
  });

  it("lets a caller override data-tone", () => {
    render(
      <StatusPill tone="success" data-tone="done">
        Done
      </StatusPill>,
    );
    expect(screen.getByText("Done").parentElement).toHaveAttribute("data-tone", "done");
  });
});

describe("StatusPill with an icon", () => {
  it("draws the icon in place of the dot", async () => {
    const { CheckCircleIcon } = await import("@primer/octicons-react");
    render(
      <StatusPill tone="success" icon={CheckCircleIcon}>
        Applied
      </StatusPill>,
    );
    const pill = screen.getByText("Applied").parentElement as HTMLElement;
    const svg = pill.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(pill.querySelector("span.rounded-full")).toBeNull();
  });
});
