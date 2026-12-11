// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";

/**
 * UI store — chrome-level preferences that survive a reload.
 *
 * Distinct from {@link useAuthStore}: that store deliberately keeps the access
 * token in memory only (persisting it is a security regression). This store
 * holds **non-sensitive** layout preferences, so localStorage persistence is
 * safe and desirable — a user who collapses the sidebar expects it to stay
 * collapsed on their next visit.
 *
 * Scope rules:
 *   - Only durable, non-sensitive UI prefs belong here. Ephemeral state (e.g.
 *     the mobile nav drawer open flag) stays as local component state so it
 *     resets on navigation and never touches storage.
 *   - `partialize` pins exactly which keys are written, so adding ephemeral
 *     fields later does not silently start persisting them.
 */
/** Viewport width at and above which the sidebar defaults to expanded. */
export const SIDEBAR_WIDE_QUERY = "(min-width: 1280px)";

/** True when the viewport is at least 1280 px (or matchMedia is absent). */
export function isWideViewport(): boolean {
  if (
    typeof window === "undefined" ||
    typeof window.matchMedia !== "function"
  ) {
    return true;
  }
  return window.matchMedia(SIDEBAR_WIDE_QUERY).matches;
}

interface UIState {
  /**
   * The user's explicit sidebar choice: `true` = 64 px icon rail, `false` =
   * 256 px expanded, `null` = never chosen. Persisted.
   *
   * `null` lets the viewport decide (see `useSidebarCollapsed`): narrower
   * than 1280 px defaults to the rail, wider to expanded. Any stored boolean
   * wins at every width. Has no effect below the `lg` breakpoint, where the
   * sidebar is replaced by an overlay drawer (see AppShell).
   *
   * Migration: before this field existed the store persisted
   * `sidebarCollapsed: boolean`, and a stored `false` cannot be told apart
   * from an explicit expand. The choice therefore lives under a new storage
   * key, so legacy values are ignored (no choice) and only a toggle made
   * after this change counts as explicit.
   */
  sidebarCollapsedChoice: boolean | null;
  /** Flip the effective state (the choice, else the viewport default). */
  toggleSidebarCollapsed: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  /**
   * Team the user is currently acting as (W14 global-bar switcher).
   *
   * Lives here rather than in the auth store for two reasons. It is a UI
   * preference, so it belongs with the other one; and the auth store holds
   * the access token, which must never be written to localStorage — adding
   * persistence there to carry a team id would have dragged the token along
   * with it.
   *
   * `null` means "follow the membership the API resolved". Never trusted on
   * its own: `useActiveTeam` discards it when it no longer names one of the
   * user's memberships, so a stale id from a revoked membership cannot
   * silently scope anything.
   */
  activeTeamId: string | null;
  setActiveTeamId: (teamId: string | null) => void;
  /**
   * Id of the user the persisted `activeTeamId` belongs to. Written by
   * `bindUserScopedState`, which drops the team when a different user signs
   * in on this browser (for example after the previous one closed the tab
   * without signing out). `null` means no owner is known.
   */
  activeTeamOwnerId: string | null;
  /**
   * The reader has dismissed the dashboard's getting-started checklist (C2).
   *
   * Persisted and one-way on purpose. The checklist hides itself once every
   * step is done, so this flag exists for the other case: an organisation
   * that has been running for a year, upgrades, and is shown a list of
   * beginner's steps. They should be able to say "not for me" once and never
   * see it again, rather than once per browser session.
   */
  onboardingDismissed: boolean;
  dismissOnboarding: () => void;
}

export const useUIStore = create<UIState>()(
  persist(
    (set) => ({
      sidebarCollapsedChoice: null,
      toggleSidebarCollapsed: () =>
        set((s) => ({
          sidebarCollapsedChoice: !(
            s.sidebarCollapsedChoice ?? !isWideViewport()
          ),
        })),
      setSidebarCollapsed: (sidebarCollapsedChoice) =>
        set({ sidebarCollapsedChoice }),
      activeTeamId: null,
      setActiveTeamId: (activeTeamId) => set({ activeTeamId }),
      activeTeamOwnerId: null,
      onboardingDismissed: false,
      dismissOnboarding: () => set({ onboardingDismissed: true }),
    }),
    {
      name: "trustedoss-ui",
      // Resolve `window.localStorage` lazily *per call* instead of letting
      // zustand capture the bare `localStorage` identifier once. Two reasons:
      // (1) the bare identifier resolves to a method-less experimental global
      // under Node 22 (the vitest runtime); (2) `createJSONStorage` reads its
      // getter eagerly at module-eval, which under jsdom happens before the
      // test setup installs a working `window.localStorage` shim — so a direct
      // `() => window.localStorage` would still capture the broken reference.
      // The indirection below defers the lookup to each read/write. The app is
      // client-only, so `window` is always defined at runtime.
      storage: createJSONStorage(() => ({
        getItem: (name) => window.localStorage.getItem(name),
        setItem: (name, value) => window.localStorage.setItem(name, value),
        removeItem: (name) => window.localStorage.removeItem(name),
      })),
      partialize: (s) => ({
        sidebarCollapsedChoice: s.sidebarCollapsedChoice,
        activeTeamId: s.activeTeamId,
        activeTeamOwnerId: s.activeTeamOwnerId,
        onboardingDismissed: s.onboardingDismissed,
      }),
    },
  ),
);
