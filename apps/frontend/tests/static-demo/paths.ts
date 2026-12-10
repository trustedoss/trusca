/**
 * Where the static demo check builds and serves the app. The sub-path is the
 * one the public demo is published under, so links that ignore the base path
 * fail here as they would there.
 */
export const STATIC_DEMO_BASE_PATH = "/trusca/demo/";
export const STATIC_DEMO_DATA_BASE = "/trusca/demo/data/fixture";
/** Relative to apps/frontend. Ignored by git and eslint. */
export const STATIC_DEMO_OUT_DIR = "tests/static-demo/.output/dist";
