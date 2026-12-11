// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useEffect, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Navigate, useLocation } from "react-router-dom";

import { useAuthStore } from "@/stores/authStore";

interface RequireAuthProps {
  children: ReactNode;
}

/**
 * Route guard — Phase 1 PR #6 task 1.7.
 *
 * Status machine (driven by `useAuthStore`):
 *   - `idle`           → kick off bootstrap (`/auth/me`) and show splash.
 *   - `bootstrapping`  → show splash (no flicker; refresh-survives-auth).
 *   - `authenticated`  → render children.
 *   - `anonymous`      → redirect to /login, preserving the original target.
 */
export function RequireAuth({ children }: RequireAuthProps) {
  const { t } = useTranslation("common");
  const status = useAuthStore((s) => s.status);
  const bootstrap = useAuthStore((s) => s.bootstrap);
  const location = useLocation();

  useEffect(() => {
    if (status === "idle") {
      void bootstrap();
    }
  }, [status, bootstrap]);

  if (status === "idle" || status === "bootstrapping") {
    return (
      <div
        data-testid="auth-bootstrap-splash"
        className="flex h-screen items-center justify-center bg-background text-sm text-muted-foreground"
        aria-busy="true"
        aria-live="polite"
      >
        <span className="sr-only">{t("spinner.loading")}</span>
      </div>
    );
  }

  if (status === "anonymous") {
    return (
      <Navigate
        to="/login"
        replace
        // A5 added the hash: a deep link into a screen that uses one was
        // losing it on the round trip through sign-in.
        state={{ from: location.pathname + location.search + location.hash }}
      />
    );
  }

  return <>{children}</>;
}
