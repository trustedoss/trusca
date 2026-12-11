// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";

import type { GateSummary, SecurityCheckRun } from "./api";

const STATE_TONE: Record<GateSummary["state"], StatusPillTone> = {
  covered: "success",
  stale: "warning",
  failed: "danger",
  never: "neutral",
  not_applicable: "neutral",
};

export function GateStateLabel({ state }: { state: GateSummary["state"] }) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill tone={STATE_TONE[state]} data-state={state}>
      {t(`state.${state}`)}
    </StatusPill>
  );
}

const OUTCOME_TONE: Record<SecurityCheckRun["reported_outcome"], StatusPillTone> =
  { passed: "success", failed: "danger", unknown: "neutral" };

export function OutcomeLabel({
  outcome,
}: {
  outcome: SecurityCheckRun["reported_outcome"];
}) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill tone={OUTCOME_TONE[outcome]}>
      {t(`outcome.${outcome}`)}
    </StatusPill>
  );
}

const PROCESSING_TONE: Record<
  SecurityCheckRun["processing_status"],
  StatusPillTone
> = {
  queued: "progress",
  processing: "progress",
  completed: "success",
  failed: "danger",
};

export function ProcessingLabel({
  status,
}: {
  status: SecurityCheckRun["processing_status"];
}) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill tone={PROCESSING_TONE[status]} data-processing={status}>
      {t(`processing.${status}`)}
    </StatusPill>
  );
}
