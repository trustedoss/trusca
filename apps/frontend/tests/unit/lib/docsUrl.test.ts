/**
 * The documentation link the app header now offers (C1).
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import { docsPageUrl, docsUrl } from "@/lib/docsUrl";

describe("docsUrl", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("falls back to the public documentation site", () => {
    expect(docsUrl()).toBe("https://bomlens.github.io/bomlens-portal/");
  });

  it("honours a self-hosted mirror", () => {
    vi.stubEnv("VITE_DOCS_URL", "https://docs.internal/bomlens-portal/");
    expect(docsUrl()).toBe("https://docs.internal/bomlens-portal/");
  });

  it("treats a blank override as unset", () => {
    // An empty value in an .env file is how an operator most often ends up
    // here, and an empty href would silently reload the current page.
    vi.stubEnv("VITE_DOCS_URL", "   ");
    expect(docsUrl()).toBe("https://bomlens.github.io/bomlens-portal/");
  });
});

describe("docsPageUrl", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("resolves a page against the public site", () => {
    expect(docsPageUrl("docs/quickstart")).toBe(
      "https://bomlens.github.io/bomlens-portal/docs/quickstart",
    );
  });

  it("joins a mirror without a trailing slash and a path with a leading one", () => {
    vi.stubEnv("VITE_DOCS_URL", "https://docs.internal/bomlens-portal");
    expect(docsPageUrl("/docs/quickstart")).toBe(
      "https://docs.internal/bomlens-portal/docs/quickstart",
    );
  });
});
