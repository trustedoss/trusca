// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { Notice } from "@/components/primer/Notice";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import type { TeamScopedRole } from "@/features/projects/api/projectDetailApi";
import { useDemoMode } from "@/hooks/useDemoMode";
import { problemMessage } from "@/lib/problemMessage";

import { useSecuritySummary } from "./api";
import { CiView } from "./CiView";
import { EvidenceView } from "./EvidenceView";
import { PostureView } from "./PostureView";

type View = "posture" | "ci" | "evidence";

function readView(value: string | null): View {
  return value === "ci" || value === "evidence" ? value : "posture";
}

/** The DevSecOps tab. The sub view lives in `?view=` so a link keeps it. */
export function DevSecOpsTab({
  projectId,
  role,
  defaultBranch,
}: {
  projectId: string;
  /** The caller's role on this project; undefined until it is known. */
  role: TeamScopedRole | undefined;
  defaultBranch: string | null;
}) {
  const { t } = useTranslation("devsecops");
  const [params, setParams] = useSearchParams();
  const view = readView(params.get("view"));
  const summary = useSecuritySummary(projectId);
  const { demoReadOnly } = useDemoMode();
  const canSeeKeys = role != null && role !== "viewer";
  const canManage =
    !demoReadOnly && (role === "group_admin" || role === "super_admin");

  function setView(next: View) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (next === "posture") merged.delete("view");
        else merged.set("view", next);
        return merged;
      },
      { replace: false },
    );
  }

  return (
    <div className="space-y-4 p-4 sm:p-6" data-testid="devsecops-tab">
      <SegmentedControl<View>
        aria-label={t("view.label")}
        value={view}
        onChange={setView}
        options={[
          {
            value: "posture",
            label: t("view.posture"),
            testId: "devsecops-view-posture",
          },
          { value: "ci", label: t("view.ci"), testId: "devsecops-view-ci" },
          {
            value: "evidence",
            label: t("view.evidence"),
            testId: "devsecops-view-evidence",
          },
        ]}
      />
      {/* The evidence view reads its own endpoint and does not wait on the
          check summary. */}
      {view === "evidence" ? (
        <EvidenceView projectId={projectId} />
      ) : summary.isLoading ? (
        <div className="space-y-2" aria-busy="true" data-testid="devsecops-loading">
          <Skeleton className="h-12 w-full" />
          <Skeleton className="h-64 w-full" />
        </div>
      ) : summary.isError || !summary.data ? (
        <Notice tone="error">
          {problemMessage(summary.error, t, { action: "load_failed" })}
        </Notice>
      ) : view === "ci" ? (
        <CiView
          projectId={projectId}
          summary={summary.data}
          defaultBranch={defaultBranch}
          canSeeKeys={canSeeKeys}
          canManage={canManage}
        />
      ) : (
        <PostureView
          projectId={projectId}
          summary={summary.data}
          canManage={canManage}
        />
      )}
    </div>
  );
}
