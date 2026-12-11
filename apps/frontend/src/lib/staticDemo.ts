// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Static demo mode: the part that ships in every build.
 *
 * The public demo is a build of this app that runs without a backend. It is
 * on only when the build sets `VITE_DEMO_DATA_BASE` (the URL path of the
 * captured data bundle); there is no runtime switch. The request adapter that
 * answers from the bundle lives in `lib/demoStatic/` and is loaded with a
 * dynamic `import()` from `main.tsx`, so a normal build does not contain it.
 *
 * What stays here is small on purpose and imports nothing: the check and the
 * role names. The sign-in call the login screen and the banner share is in
 * `lib/staticDemoSignIn.ts`.
 */

/**
 * The two captured roles. `explore` is the seeded super admin, `dev` a
 * developer in one team. The names are the folder names in the bundle.
 */
export const STATIC_DEMO_ROLES = ["explore", "dev"] as const;
export type StaticDemoRole = (typeof STATIC_DEMO_ROLES)[number];

/**
 * sessionStorage key for the chosen role. The demo shares its origin with the
 * documentation site, so the key carries the product name.
 */
export const STATIC_DEMO_ROLE_STORAGE_KEY = "bomlens-portal-static-demo:role";

/** What the integration screens print instead of the (absent) API origin. */
export const STATIC_DEMO_API_EXAMPLE_BASE = "https://bomlens-portal.example.com";

/** True in a build made with `VITE_DEMO_DATA_BASE`. */
export function isStaticDemo(): boolean {
  const raw = import.meta.env.VITE_DEMO_DATA_BASE as string | undefined;
  return typeof raw === "string" && raw.trim().length > 0;
}

export function isStaticDemoRole(value: unknown): value is StaticDemoRole {
  return (
    typeof value === "string" &&
    (STATIC_DEMO_ROLES as readonly string[]).includes(value)
  );
}

function sessionStore(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.sessionStorage;
  } catch {
    return null;
  }
}

/** The role this tab signed in with, or `null`. */
export function readStaticDemoRole(
  storage: Storage | null = sessionStore(),
): StaticDemoRole | null {
  if (!storage) return null;
  try {
    const value = storage.getItem(STATIC_DEMO_ROLE_STORAGE_KEY);
    return isStaticDemoRole(value) ? value : null;
  } catch {
    return null;
  }
}
