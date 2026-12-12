// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { NavLink } from "react-router-dom";

import { PageHeader } from "@/components/PageHeader";
import { cn } from "@/lib/utils";

const VIEWS = [
  { to: "/devsecops", key: "overview", end: true },
  { to: "/devsecops/evidence", key: "evidence", end: false },
] as const;

/**
 * Header and sub navigation of the two company-wide DevSecOps screens. The
 * views are routes, not tabs in state, so each has its own address. Each
 * screen names the browser tab itself (`useDocumentTitle`); the header here
 * leaves the tab alone.
 */
export function DevSecOpsLayout({
  testId,
  children,
}: {
  testId: string;
  children: ReactNode;
}) {
  const { t } = useTranslation("devsecops");
  return (
    <div className="flex h-full flex-col" data-testid={testId}>
      <PageHeader
        title={t("portfolio.title")}
        description={t("portfolio.subtitle")}
        documentTitle={null}
        className="border-b-0"
      />
      <nav
        aria-label={t("portfolio.views")}
        className="flex gap-1 border-b bg-background px-6"
      >
        {VIEWS.map((view) => (
          <NavLink
            key={view.key}
            to={view.to}
            end={view.end}
            data-testid={`devsecops-subnav-${view.key}`}
            className={({ isActive }) =>
              cn(
                "-mb-px border-b-2 px-3 py-2 text-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                isActive
                  ? "border-brand font-semibold text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )
            }
          >
            {t(`portfolio.view.${view.key}`)}
          </NavLink>
        ))}
      </nav>
      <div className="flex-1 overflow-y-auto">
        <div className="space-y-4 p-4 sm:p-6">{children}</div>
      </div>
    </div>
  );
}
