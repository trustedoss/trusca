/**
 * Where the static demo check builds and serves the app. The sub-path is the
 * one the public demo is published under, so links that ignore the base path
 * fail here as they would there.
 *
 * With `STATIC_DEMO_BUNDLE` set (a folder written by the capture,
 * apps/backend/scripts/demo_capture) the check serves that bundle and runs
 * captured.spec.ts; without it, the hand-made fixture and explore.spec.ts.
 */
export const STATIC_DEMO_BASE_PATH = "/trusca/demo/";
export const STATIC_DEMO_BUNDLE = process.env.STATIC_DEMO_BUNDLE ?? "";
export const STATIC_DEMO_DATA_BASE = STATIC_DEMO_BUNDLE
  ? "/trusca/demo/data/captured"
  : "/trusca/demo/data/fixture";
/** Relative to apps/frontend. Ignored by git and eslint. */
export const STATIC_DEMO_OUT_DIR = "tests/static-demo/.output/dist";
