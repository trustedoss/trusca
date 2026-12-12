// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  CheckCircleIcon,
  IssueOpenedIcon,
  OrganizationIcon,
  XCircleIcon,
  type Icon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";

import type { EvidenceState, FailureReason } from "./vocabulary";

const EVIDENCE_TONE: Record<EvidenceState, StatusPillTone> = {
  recorded: "success",
  partial: "warning",
  none: "neutral",
  out_of_scope: "neutral",
};

/**
 * Evidence states are records, not verdicts, so no label says "met" or
 * "compliant". `none` and `out_of_scope` share a tone and differ by shape.
 */
const EVIDENCE_ICON: Record<EvidenceState, Icon> = {
  recorded: CheckCircleIcon,
  partial: IssueOpenedIcon,
  none: XCircleIcon,
  out_of_scope: OrganizationIcon,
};

export function EvidenceStateLabel({ state }: { state: EvidenceState }) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill
      tone={EVIDENCE_TONE[state]}
      icon={EVIDENCE_ICON[state]}
      data-evidence-state={state}
    >
      {t(`evidence.state.${state}`)}
    </StatusPill>
  );
}

const FAILURE_TONE: Record<FailureReason, StatusPillTone> = {
  processing_failed: "danger",
  tool_execution_failed: "danger",
  reported_failed: "warning",
};

export function FailureReasonLabel({ reason }: { reason: FailureReason }) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill tone={FAILURE_TONE[reason]} data-reason={reason}>
      {t(`portfolio.failures.reason.${reason}`)}
    </StatusPill>
  );
}
