// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * DemoCredentialsHint — login-page helper for the public read-only demo.
 *
 * Shown ONLY when `useDemoMode().demoReadOnly` is true (a normal deploy renders
 * nothing). It points first-time visitors at a seeded demo account so they can
 * sign in and browse without guessing credentials. A "fill" button drops the
 * email + password straight into the login form for one-click discovery.
 *
 * The account is `explore@demo.trustedoss.dev`, a super admin (so visitors can
 * open the admin screens) that is also seeded into the Frontend team, because
 * that team carries the richest CVE / license data. On the public demo the
 * backend keeps that safe: writes are refused, only an allow-list of admin
 * screens can be read, and the people and audit screens list only the demo
 * organisation (apps/backend/core/middleware.py, services/demo_scope.py).
 *
 * It is not one of the `<team>-admin@` accounts, and the reason is this screen.
 * A visitor sees one address and no other context, so `frontend-admin@` read as
 * "the account that shows you the frontend" — as though the portal had a
 * frontend view and a backend view and you chose one at sign-in. It does not.
 * The account decides which team's data you see, and the seeded teams are named
 * after disciplines. `explore@` promises nothing about what you will see.
 *
 * The shared password is the same across every seeded account (`seed_demo`).
 * The email domain is always `@demo.trustedoss.dev` regardless of the deploy
 * hostname, so it is safe to print verbatim.
 *
 * Design: a single, restrained info box built from the shared `Notice` component
 * (default variant + sky tones) so it reads as guidance, not an error. Color is
 * paired with an icon (a11y — color is never the only signal).
 */
import { useTranslation } from "react-i18next";

import { Notice } from "@/components/primer/Notice";
import { isStaticDemo } from "@/lib/staticDemo";
import { Button } from "@primer/react";

/**
 * Seeded demo account offered to first-time visitors. Must match
 * `_DEMO_EXPLORE_EMAIL` in apps/backend/scripts/seed_demo.py — a visitor who
 * clicks "fill demo credentials" and cannot sign in has no way to tell which
 * side drifted.
 */
export const DEMO_LOGIN_EMAIL = "explore@demo.trustedoss.dev";
/** Shared password for every seeded demo account (apps/backend seed_demo). */
export const DEMO_LOGIN_PASSWORD = "DemoTest2026!";

interface DemoCredentialsHintProps {
  /** Drops the demo email + password into the login form fields. */
  onFill: (credentials: { email: string; password: string }) => void;
}

export function DemoCredentialsHint({ onFill }: DemoCredentialsHintProps) {
  const { t } = useTranslation("auth");

  // The static demo signs in by role; these credentials belong to the live
  // demo server and would mean nothing there.
  if (isStaticDemo()) return null;

  return (
    <Notice tone="info" data-testid="login-demo-hint">
      <div className="space-y-2">
        <p className="font-medium text-foreground">{t("login.demo.title")}</p>
        <p>{t("login.demo.detail")}</p>
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-xs text-foreground">
          <dt className="text-status-info-foreground">{t("login.demo.email_label")}</dt>
          <dd data-testid="login-demo-email">{DEMO_LOGIN_EMAIL}</dd>
          <dt className="text-status-info-foreground">{t("login.demo.password_label")}</dt>
          <dd data-testid="login-demo-password">{DEMO_LOGIN_PASSWORD}</dd>
        </dl>
        <p className="text-xs">{t("login.demo.password_note")}</p>
        <p className="text-xs">{t("login.demo.scan_note")}</p>
        <Button
          type="button"
          size="small"
          data-testid="login-demo-fill"
          onClick={() =>
            onFill({ email: DEMO_LOGIN_EMAIL, password: DEMO_LOGIN_PASSWORD })
          }
        >
          {t("login.demo.fill_button")}
        </Button>
      </div>
    </Notice>
  );
}
