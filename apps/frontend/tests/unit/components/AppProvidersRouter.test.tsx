/**
 * AppProviders picks the router: path URLs normally, fragment URLs in the
 * static demo, whose host cannot answer a deep path with index.html.
 */
import { render, screen } from "@testing-library/react";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AppProviders } from "@/components/AppProviders";

function Probe() {
  const location = useLocation();
  return (
    <div data-testid="probe">
      {location.pathname}
      {location.search}
    </div>
  );
}

describe("AppProviders router", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    window.history.replaceState(null, "", "/");
  });

  it("routes on the path in a normal build", () => {
    window.history.replaceState(null, "", "/projects/p1?tab=components#/ignored");
    render(
      <AppProviders>
        <Probe />
      </AppProviders>,
    );
    expect(screen.getByTestId("probe")).toHaveTextContent("/projects/p1?tab=components");
  });

  it("routes on the fragment in the static demo", () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", "/demo-data");
    window.history.replaceState(null, "", "/bomlens-portal/demo/#/projects/p2?tab=licenses");
    render(
      <AppProviders>
        <Probe />
      </AppProviders>,
    );
    expect(screen.getByTestId("probe")).toHaveTextContent("/projects/p2?tab=licenses");
  });
});
