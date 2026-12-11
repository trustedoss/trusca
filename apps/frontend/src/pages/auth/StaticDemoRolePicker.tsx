// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * StaticDemoRolePicker: the static demo's replacement for the sign-in form.
 *
 * The static demo has no accounts and no passwords; the captured data exists
 * for two roles. One button per role signs in as it. `LoginPage` moves on to
 * where the visitor was going once the auth store says "authenticated".
 */
import { Button } from "@primer/react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Notice } from "@/components/primer/Notice";
import {
  STATIC_DEMO_ROLES,
  type StaticDemoRole,
} from "@/lib/staticDemo";
import { signInAsDemoRole } from "@/lib/staticDemoSignIn";

export function StaticDemoRolePicker() {
  const { t } = useTranslation("auth");
  const [pending, setPending] = useState<StaticDemoRole | null>(null);
  const [failed, setFailed] = useState(false);

  async function choose(role: StaticDemoRole) {
    setFailed(false);
    setPending(role);
    try {
      await signInAsDemoRole(role);
    } catch {
      setFailed(true);
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="space-y-4" data-testid="static-demo-role-picker">
      <div className="space-y-1">
        <p className="text-sm font-medium text-foreground">
          {t("login.static.title")}
        </p>
        <p className="text-sm text-muted-foreground">
          {t("login.static.detail")}
        </p>
      </div>
      {failed ? (
        <div aria-live="polite">
          <Notice tone="error" data-testid="static-demo-role-error">
            {t("login.static.failed")}
          </Notice>
        </div>
      ) : null}
      <ul className="space-y-2">
        {STATIC_DEMO_ROLES.map((role, index) => (
          <li key={role} className="space-y-1">
            <Button
              type="button"
              variant={index === 0 ? "primary" : "default"}
              block
              disabled={pending !== null}
              onClick={() => void choose(role)}
              data-testid={`static-demo-role-${role}`}
              aria-describedby={`static-demo-role-${role}-description`}
            >
              {t(`login.static.role.${role}.label`)}
            </Button>
            <p
              id={`static-demo-role-${role}-description`}
              className="text-xs text-muted-foreground"
            >
              {t(`login.static.role.${role}.description`)}
            </p>
          </li>
        ))}
      </ul>
    </div>
  );
}
