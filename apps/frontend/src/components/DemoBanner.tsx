// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * DemoBanner — v2.1 Track B (B5).
 *
 * A slim, dismissable-free banner shown at the top of the authenticated shell
 * when the backend reports `demo_read_only`. It tells the visitor that writes
 * are disabled so a 403 from the read-only middleware is never a surprise. Kept
 * intentionally minimal (one line, one icon) per the "don't over-do it" brief.
 *
 * Rendering is gated on the backend flag (see useDemoMode) so a normal deploy
 * shows nothing and ships no extra chrome.
 *
 * The static demo (a build with no server, see lib/staticDemo.ts) gets its
 * own wording, the role being viewed, a button to view as the other role and
 * a link to the installation guide, since installing is how to do the things
 * the demo cannot.
 */
import { EyeIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import { useDemoMode } from "@/hooks/useDemoMode";
import { docsPageUrl } from "@/lib/docsUrl";
import { cn } from "@/lib/utils";
import {
  STATIC_DEMO_ROLES,
  isStaticDemo,
  readStaticDemoRole,
  type StaticDemoRole,
} from "@/lib/staticDemo";
import { signInAsDemoRole } from "@/lib/staticDemoSignIn";

const BANNER_CLASS =
  "flex items-center justify-center gap-2 border-b border-status-warning-border bg-status-warning-subtle px-4 py-1.5 text-xs font-medium text-status-warning-foreground";

/** Installation guide page the static demo points visitors to. */
const INSTALL_GUIDE_PATH = "docs/installation/docker-compose";

export function DemoBanner() {
  const { t } = useTranslation("common");
  const { demoReadOnly } = useDemoMode();

  if (isStaticDemo()) {
    return <StaticDemoBanner />;
  }

  if (!demoReadOnly) {
    return null;
  }

  return (
    <div role="status" data-testid="demo-banner" className={BANNER_CLASS}>
      <EyeIcon size={12} className="shrink-0" />
      <span>
        <span className="font-semibold">{t("demo.banner_title")}</span>
        <span className="mx-1.5 text-status-warning-border" aria-hidden>
          ·
        </span>
        {t("demo.banner_detail")}
      </span>
    </div>
  );
}

function Separator() {
  return (
    <span className="text-status-warning-border" aria-hidden>
      ·
    </span>
  );
}

function StaticDemoBanner() {
  const { t } = useTranslation("common");
  const navigate = useNavigate();
  const [role, setRole] = useState<StaticDemoRole | null>(() =>
    readStaticDemoRole(),
  );
  const [switching, setSwitching] = useState(false);
  const [failed, setFailed] = useState(false);
  const other = STATIC_DEMO_ROLES.find((r) => r !== role) ?? null;

  async function switchTo(next: StaticDemoRole) {
    setFailed(false);
    setSwitching(true);
    try {
      await signInAsDemoRole(next);
      setRole(next);
      // The page in view may be one the next role cannot open.
      navigate("/");
    } catch {
      setFailed(true);
    } finally {
      setSwitching(false);
    }
  }

  const linkClass =
    "rounded-sm underline underline-offset-2 hover:no-underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:opacity-60";

  return (
    <div role="status" data-testid="demo-banner" data-variant="static" className={cn(BANNER_CLASS, "flex-wrap gap-y-1")}>
      <EyeIcon size={12} className="shrink-0" />
      <span className="font-semibold">{t("demo.static.banner_title")}</span>
      <Separator />
      <span>{t("demo.static.banner_detail")}</span>
      {role ? (
        <>
          <Separator />
          <span data-testid="static-demo-current-role">
            {t("demo.static.viewing_as", {
              role: t(`demo.static.role.${role}`),
            })}
          </span>
        </>
      ) : null}
      {other ? (
        <button
          type="button"
          className={linkClass}
          disabled={switching}
          onClick={() => void switchTo(other)}
          data-testid="static-demo-switch-role"
        >
          {t("demo.static.switch_to", {
            role: t(`demo.static.role.${other}`),
          })}
        </button>
      ) : null}
      <Separator />
      <a
        href={docsPageUrl(INSTALL_GUIDE_PATH)}
        target="_blank"
        rel="noopener noreferrer"
        className={linkClass}
        data-testid="static-demo-install-link"
      >
        {t("demo.static.install_link")}
      </a>
      {failed ? (
        <span data-testid="static-demo-switch-error">
          {t("demo.static.switch_failed")}
        </span>
      ) : null}
    </div>
  );
}
