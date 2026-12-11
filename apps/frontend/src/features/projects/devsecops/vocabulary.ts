// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Vocabulary of the DevSecOps tab. `CHECK_TYPES`, `TRIGGERS` and
 * `ALWAYS_APPLICABLE` mirror `apps/backend/models/security_check_vocab.py`;
 * `tests/unit/contracts/securityCheckVocabulary.test.ts` holds them together.
 */
export const CHECK_TYPES = [
  "secret_detection",
  "sast",
  "sca",
  "container",
  "iac",
  "dast",
] as const;
export type CheckType = (typeof CHECK_TYPES)[number];

export const TRIGGERS = [
  "pull_request",
  "push",
  "schedule",
  "manual",
  "other",
] as const;
export type Trigger = (typeof TRIGGERS)[number];

/** Cannot be declared not applicable (the API answers 422). */
export const ALWAYS_APPLICABLE: readonly CheckType[] = [
  "secret_detection",
  "sca",
];

export const PIPELINE_STAGES = [
  "pre_commit",
  "pull_request",
  "build",
  "post_deploy",
] as const;
export type PipelineStage = (typeof PIPELINE_STAGES)[number];

/**
 * Where each check is recommended to run: the "파이프라인 위치" table of the
 * Trusted OSS methodology (website/devsecops/strategy.md).
 */
export const RECOMMENDED_STAGES: Record<CheckType, readonly PipelineStage[]> = {
  secret_detection: ["pre_commit", "pull_request"],
  sast: ["pull_request"],
  sca: ["pull_request", "build", "post_deploy"],
  container: ["build", "post_deploy"],
  iac: ["pull_request"],
  dast: ["post_deploy"],
};

/**
 * 30-day runs per stage, from the reported trigger: a push is a build, a
 * schedule is after deployment, and every DAST run is after deployment.
 * Nothing uploads from pre-commit.
 */
export function runsByStage(
  checkType: CheckType,
  byTrigger: Record<Trigger, number>,
): Record<PipelineStage, number> {
  const total = TRIGGERS.reduce((sum, t) => sum + (byTrigger[t] ?? 0), 0);
  const dast = checkType === "dast";
  return {
    pre_commit: 0,
    pull_request: dast ? 0 : (byTrigger.pull_request ?? 0),
    build: dast ? 0 : (byTrigger.push ?? 0),
    post_deploy: dast ? total : (byTrigger.schedule ?? 0),
  };
}
