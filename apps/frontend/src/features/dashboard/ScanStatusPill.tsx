// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * ScanStatusPill — local status badge used in the DashboardPage recent-scans
 * table. Lives in its own file so the i18next-parser can route its
 * `t("page.status.<x>")` lookup to the `scans` namespace cleanly; mixing
 * three namespaces (`dashboard`, `projects`, `scans`) in one file confuses
 * the static analyzer used by `npm run i18n:check`.
 */
import { useTranslation } from "react-i18next";

import { type ScanStatus } from "@/lib/projectsApi";
import { cn } from "@/lib/utils";

const STATUS_TONE_CLASS: Record<ScanStatus, string> = {
  succeeded: "border-status-success-border bg-status-success-subtle text-status-success-foreground",
  running: "border-status-info-border bg-status-info-subtle text-status-info-foreground",
  queued:
    "border-status-warning-border bg-status-warning-subtle text-status-warning-foreground",
  failed: "border-status-danger-border bg-status-danger-subtle text-status-danger-foreground",
  cancelled: "border-muted bg-muted text-muted-foreground",
};

export function ScanStatusPill({ status }: { status: ScanStatus }) {
  const { t } = useTranslation("scans");
  return (
    <span
      data-testid="dashboard-scan-status"
      data-status={status}
      className={cn(
        "inline-flex items-center rounded border px-2 py-0.5 font-mono text-xs",
        STATUS_TONE_CLASS[status],
      )}
    >
      {t(`page.status.${status}`)}
    </span>
  );
}
