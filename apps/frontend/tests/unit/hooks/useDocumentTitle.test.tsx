/**
 * useDocumentTitle: unit tests.
 *
 * The coverage contract proves every screen has a title mechanism; this proves
 * the mechanism produces the right string. Both are needed: a screen could
 * call the hook with segments that are all empty and still pass the contract.
 */
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PageHeader } from "@/components/PageHeader";
import { documentTitle, useDocumentTitle } from "@/hooks/useDocumentTitle";

function Screen({ segments }: { segments: (string | null | undefined)[] }) {
  useDocumentTitle(...segments);
  return null;
}

describe("documentTitle", () => {
  it("joins segments most-specific-first and ends with the brand", () => {
    expect(documentTitle("CVE-2024-1234", "payments-api")).toBe(
      "CVE-2024-1234 · payments-api · BomLens Portal",
    );
  });

  it("drops segments that have not loaded yet", () => {
    // A record name arrives a tick after the screen mounts. Without this the
    // tab would read " ·  · BomLens Portal" for that tick.
    expect(documentTitle(null, undefined, "")).toBe("BomLens Portal");
    expect(documentTitle("Scans", null)).toBe("Scans · BomLens Portal");
  });

  it("treats a whitespace-only segment as absent", () => {
    expect(documentTitle("   ", "Projects")).toBe("Projects · BomLens Portal");
  });

  it("does not say the brand twice", () => {
    // The login heading is "Sign in to BomLens Portal"; appending the brand to that
    // reads like a bug.
    expect(documentTitle("Sign in to BomLens Portal")).toBe(
      "Sign in to BomLens Portal",
    );
    expect(documentTitle("Overview", "BomLens Portal demo")).toBe(
      "Overview · BomLens Portal demo",
    );
  });
});

describe("useDocumentTitle", () => {
  it("sets the tab title while mounted", () => {
    render(<Screen segments={["Approvals"]} />);
    expect(document.title).toBe("Approvals · BomLens Portal");
  });

  it("follows the title when the record name arrives", () => {
    const { rerender } = render(<Screen segments={[null, "payments-api"]} />);
    expect(document.title).toBe("payments-api · BomLens Portal");

    rerender(<Screen segments={["django 4.2", "payments-api"]} />);
    expect(document.title).toBe("django 4.2 · payments-api · BomLens Portal");
  });

  it("leaves the tab alone while it has nothing to say", () => {
    // A detail screen mounts before its record loads. Writing the bare brand
    // here would flash "BomLens Portal", the exact state this hook exists to end.
    document.title = "previous · BomLens Portal";
    render(<Screen segments={[null, undefined]} />);
    expect(document.title).toBe("previous · BomLens Portal");
  });
});

describe("PageHeader", () => {
  it("names the tab from a string title without being asked", () => {
    render(<PageHeader title="Policies" />);
    expect(document.title).toBe("Policies · BomLens Portal");
  });

  it("takes documentTitle when the heading is markup", () => {
    render(
      <PageHeader title={<span>Policies</span>} documentTitle="Policies" />,
    );
    expect(document.title).toBe("Policies · BomLens Portal");
  });

  it("leaves the tab alone when the title is markup and nothing is given", () => {
    document.title = "untouched";
    render(<PageHeader title={<span>Policies</span>} />);
    expect(document.title).toBe("untouched");
  });

  it("opts out on an explicit null", () => {
    document.title = "untouched";
    render(<PageHeader title="Policies" documentTitle={null} />);
    expect(document.title).toBe("untouched");
  });
});
