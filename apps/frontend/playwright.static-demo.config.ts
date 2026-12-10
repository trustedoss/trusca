/**
 * Playwright config for the static demo check.
 *
 * Builds the app in static demo mode for the sub-path the public demo uses,
 * serves the build with `vite preview`, and writes a small hand-made data
 * bundle (tests/static-demo/fixture.ts) into it before the tests run. No
 * backend and no seeded database: the point is that the build runs without
 * one.
 *
 *   npx playwright test --config=playwright.static-demo.config.ts
 *
 * With STATIC_DEMO_BUNDLE pointing at a captured bundle (CI's
 * static-demo-capture job), it serves that instead and runs only
 * captured.spec.ts, which walks the screens on the captured data.
 */
import { defineConfig, devices } from "@playwright/test";

import {
  STATIC_DEMO_BASE_PATH,
  STATIC_DEMO_BUNDLE,
  STATIC_DEMO_DATA_BASE,
  STATIC_DEMO_OUT_DIR,
} from "./tests/static-demo/paths";

const PORT = 4179;
const env = {
  VITE_BASE_PATH: STATIC_DEMO_BASE_PATH,
  VITE_DEMO_DATA_BASE: STATIC_DEMO_DATA_BASE,
};

export default defineConfig({
  testDir: "./tests/static-demo",
  testMatch: STATIC_DEMO_BUNDLE ? "captured.spec.ts" : "explore.spec.ts",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  reporter: [["list"]],
  // Runs after the web server is up; `vite preview` reads files on request,
  // so the bundle written here is served.
  globalSetup: "./tests/static-demo/global-setup.ts",
  outputDir: "./tests/static-demo/.output/results",
  use: {
    baseURL: `http://localhost:${PORT}`,
    viewport: { width: 1440, height: 900 },
    acceptDownloads: true,
    trace: "retain-on-failure",
    screenshot: "off",
    video: "off",
  },
  webServer: {
    command:
      `npx vite build --outDir ${STATIC_DEMO_OUT_DIR} --emptyOutDir && ` +
      `npx vite preview --outDir ${STATIC_DEMO_OUT_DIR} --port ${PORT} --strictPort`,
    url: `http://localhost:${PORT}${STATIC_DEMO_BASE_PATH}`,
    env,
    reuseExistingServer: false,
    timeout: 240_000,
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
  ],
});
