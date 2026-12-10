/**
 * The browser's list answers against the live server's, on a fresh capture.
 *
 *   STATIC_DEMO_BUNDLE=<bundle> STATIC_DEMO_SAMPLES=<samples> npm run static-demo:verify
 *
 * Both folders are written by apps/backend/scripts/demo_capture (CI's
 * static-demo-capture job). Every sample answer the server gave must be
 * reproduced exactly from the bundle's full lists.
 */
import { describe, expect, it } from "vitest";

import { verifySamples } from "../../src/lib/demoStatic/lists/verify";
import { loadCaptured } from "./load";

const BUNDLE = process.env.STATIC_DEMO_BUNDLE ?? "";
const SAMPLES = process.env.STATIC_DEMO_SAMPLES ?? "";

describe("static demo list engine on the captured bundle", () => {
  it("answers every sample query as the server did", async () => {
    expect(BUNDLE, "STATIC_DEMO_BUNDLE").not.toBe("");
    expect(SAMPLES, "STATIC_DEMO_SAMPLES").not.toBe("");
    const result = verifySamples(await loadCaptured(BUNDLE, SAMPLES));
    expect(result.failures).toEqual([]);
    // A run that compared nothing would also have no failures.
    expect(result.compared).toBeGreaterThan(100);
    console.log(`compared ${result.compared} sample answers`);
  });
});
