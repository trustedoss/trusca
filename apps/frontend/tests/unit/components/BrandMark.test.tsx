import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { BrandLockup } from "@/components/BrandLockup";
import { BrandMark } from "@/components/BrandMark";
import { BrandWordmark } from "@/components/BrandWordmark";

function svgOf(container: HTMLElement): SVGSVGElement {
  const svg = container.querySelector("svg");
  if (!svg) throw new Error("no svg rendered");
  return svg;
}

describe("BrandMark", () => {
  it("draws the three-blade aperture below 24 px", () => {
    const svg = svgOf(render(<BrandMark size={22} />).container);
    expect(svg.dataset.variant).toBe("small");
    expect(svg.getAttribute("viewBox")).toBe("0 0 32 32");
    expect(svg.querySelectorAll("line")).toHaveLength(3);
  });

  it("draws the six-blade aperture from 24 px up", () => {
    for (const size of [24, 48]) {
      const svg = svgOf(render(<BrandMark size={size} />).container);
      expect(svg.dataset.variant).toBe("full");
      expect(svg.getAttribute("viewBox")).toBe("0 0 48 48");
      expect(svg.querySelectorAll("line")).toHaveLength(6);
    }
  });

  it("keeps the tile on ink and lightens it", () => {
    const plain = svgOf(render(<BrandMark size={48} />).container);
    const ink = svgOf(render(<BrandMark size={48} onInk />).container);
    expect(plain.querySelector("rect")?.getAttribute("fill")).toBe("#1d4ed8");
    expect(ink.querySelector("rect")?.getAttribute("fill")).toBe("#2563eb");
  });

  it("is decorative: the product name is carried by the text beside it", () => {
    const svg = svgOf(render(<BrandMark />).container);
    expect(svg.getAttribute("aria-hidden")).toBe("true");
  });
});

describe("BrandWordmark and BrandLockup", () => {
  it("spell the full product name", () => {
    render(<BrandWordmark />);
    expect(screen.getByText("BomLens Portal")).toBeInTheDocument();
  });

  it("render the lockup without the old tagline", () => {
    const { container } = render(<BrandLockup onInk />);
    expect(container).toHaveTextContent(/^BomLens Portal$/);
  });
});
