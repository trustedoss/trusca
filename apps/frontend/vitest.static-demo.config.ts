/**
 * Vitest config for the static demo's list comparison
 * (tests/static-demo-verify). Runs in Node on a captured bundle; see
 * captured.test.ts. Not part of `npm test`, which has no bundle to read.
 */
import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  test: {
    environment: "node",
    include: ["tests/static-demo-verify/**/*.test.ts"],
    testTimeout: 120_000,
  },
});
