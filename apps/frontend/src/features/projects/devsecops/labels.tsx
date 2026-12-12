// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  CheckCircleIcon,
  CircleSlashIcon,
  ClockIcon,
  IssueDraftIcon,
  XCircleIcon,
  type Icon,
} from "@primer/octicons-react";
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

/**
 * Each state has its own shape, so the five read apart without colour: a
 * dashed circle for "no runs" (unknown, not zero) and a slashed circle for a
 * declared "not applicable", as the UI design draws them.
 */
const STATE_ICON: Record<GateSummary["state"], Icon> = {
  covered: CheckCircleIcon,
  stale: ClockIcon,
  failed: XCircleIcon,
  never: IssueDraftIcon,
  not_applicable: CircleSlashIcon,
};

export function GateStateLabel({ state }: { state: GateSummary["state"] }) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill
      tone={STATE_TONE[state]}
      icon={STATE_ICON[state]}
      data-state={state}
    >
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
