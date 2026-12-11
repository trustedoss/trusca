// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The project-side security check API (apps/backend/api/v1/security_check_projects.py)
 * and its query hooks. Every key starts with `["security-checks", projectId]`,
 * so one invalidation after a write refreshes the whole tab.
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "@/lib/api";

import type { CheckType, Trigger } from "./vocabulary";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknown: number;
}

export interface SecurityCheckRun {
  run_id: string;
  check_type: CheckType;
  source: "sarif_upload" | "self_scan";
  tool_name: string | null;
  tool_version: string | null;
  tool_family: string | null;
  scan_target: string;
  trigger: Trigger;
  ref: string | null;
  commit_sha: string | null;
  ci_run_url: string | null;
  reported_outcome: "passed" | "failed" | "unknown";
  executed_at: string | null;
  received_at: string;
  processing_status: "queued" | "processing" | "completed" | "failed";
  processing_error: string | null;
  baseline_eligible: boolean | null;
  baseline_ineligible_reasons: string[];
  tool_execution_failed: boolean;
  truncated: boolean;
  rules_listing: string | null;
  result_count: number;
  counts: SeverityCounts;
}

export interface BaselineUnit {
  tool_family: string | null;
  scan_target: string;
  run_id: string;
  ref: string | null;
  commit_sha: string | null;
  received_at: string;
}

export interface GateSummary {
  check_type: CheckType;
  state: "covered" | "stale" | "failed" | "never" | "not_applicable";
  last_success_at: string | null;
  last_success_source: string | null;
  last_failure_at: string | null;
  not_applicable: {
    reason: string;
    declared_by_display_name: string | null;
    declared_at: string;
  } | null;
  tool_name: string | null;
  tool_version: string | null;
  last_run: SecurityCheckRun | null;
  runs_30d_by_trigger: Record<Trigger, number>;
  counts: SeverityCounts;
  counts_basis: "baseline_runs" | "last_run" | "none";
  baseline_unit_count: number;
  baseline_units: BaselineUnit[];
  baseline_unit_warnings: ("too_many_targets" | "many_new_targets")[];
  baseline_key_count: number;
}

export interface Maturity {
  level: 1 | 2 | 3;
  missing_for_next_level: CheckType[];
  not_applicable_in_level: CheckType[];
  next_level_decided: boolean;
}

export interface SecuritySummary {
  project_id: string;
  applied_window_days: number;
  maturity: Maturity;
  gates: GateSummary[];
}

export interface RuleCount {
  rule_id: string;
  result_count: number;
  counts: SeverityCounts;
  suppressed_count: number;
  description: string | null;
}

export interface RejectionCount {
  status_code: number;
  problem_type: string;
  count: number;
  last_rejected_at: string;
}

export interface UploadKey {
  id: string;
  key_prefix: string;
  name: string;
  scope: "org" | "team" | "project";
  permission_breadth: "read_only" | "read_write";
  expires_at: string | null;
  can_upload: boolean;
  baseline_check_types: CheckType[];
  rejections_24h: RejectionCount[];
}

export interface BaselineKey {
  id: string;
  check_type: CheckType;
  api_key_id: string;
  key_prefix: string | null;
  key_name: string | null;
  declaration_note: string | null;
  designated_at: string;
  revoked_at: string | null;
  revoke_reason: string | null;
  revoke_note: string | null;
  active: boolean;
  valid: boolean | null;
}

export interface KeyRejections {
  api_key_id: string;
  window_hours: number;
  total: number;
  items: RejectionCount[];
}

const root = (projectId: string) => `/v1/projects/${projectId}/security-checks`;
const key = (projectId: string, ...rest: unknown[]) =>
  ["security-checks", projectId, ...rest] as const;

/** While an upload is queued or processing, the summary is read again. */
const PROCESSING_POLL_MS = 5_000;

export function isProcessing(run: SecurityCheckRun | null): boolean {
  return (
    run?.processing_status === "queued" ||
    run?.processing_status === "processing"
  );
}

export function useSecuritySummary(projectId: string) {
  return useQuery({
    queryKey: key(projectId, "summary"),
    queryFn: async () =>
      (await api.get<SecuritySummary>(root(projectId))).data,
    refetchInterval: (query) =>
      query.state.data?.gates.some((g) => isProcessing(g.last_run))
        ? PROCESSING_POLL_MS
        : false,
  });
}

export function useRuns(
  projectId: string,
  params: { check_type?: CheckType; limit: number },
) {
  return useQuery({
    queryKey: key(projectId, "runs", params),
    queryFn: async () =>
      (
        await api.get<{ items: SecurityCheckRun[]; next_cursor: string | null }>(
          `${root(projectId)}/runs`,
          { params },
        )
      ).data,
    refetchInterval: (query) =>
      query.state.data?.items.some((run) => isProcessing(run))
        ? PROCESSING_POLL_MS
        : false,
  });
}

export function useRuleCounts(projectId: string, runId: string | null) {
  return useQuery({
    queryKey: key(projectId, "rules", runId),
    enabled: runId != null,
    queryFn: async () =>
      (
        await api.get<{ items: RuleCount[]; total: number }>(
          `${root(projectId)}/runs/${runId}/rules`,
          { params: { page: 1, page_size: 10 } },
        )
      ).data,
  });
}

export function useUploadKeys(projectId: string, enabled: boolean) {
  return useQuery({
    queryKey: key(projectId, "upload-keys"),
    enabled,
    queryFn: async () =>
      (
        await api.get<{ items: UploadKey[]; truncated: boolean }>(
          `${root(projectId)}/upload-keys`,
          { params: { limit: 100 } },
        )
      ).data,
  });
}

export function useBaselineKeys(
  projectId: string,
  checkType: CheckType,
  enabled: boolean,
) {
  return useQuery({
    queryKey: key(projectId, "baseline-keys", checkType),
    enabled,
    queryFn: async () =>
      (
        await api.get<{ items: BaselineKey[]; total: number }>(
          `${root(projectId)}/${checkType}/baseline-keys`,
          { params: { page: 1, page_size: 20 } },
        )
      ).data,
  });
}

export function useKeyRejections(apiKeyId: string, enabled: boolean) {
  return useQuery({
    queryKey: ["api-keys", "upload-rejections", apiKeyId],
    enabled,
    staleTime: 30_000,
    queryFn: async () =>
      (
        await api.get<KeyRejections>(
          `/v1/api-keys/${apiKeyId}/upload-rejections`,
        )
      ).data,
  });
}

function useInvalidate(projectId: string) {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: key(projectId) });
}

export function useSetApplicability(projectId: string) {
  const invalidate = useInvalidate(projectId);
  return useMutation({
    mutationFn: (input: {
      checkType: CheckType;
      not_applicable: boolean;
      reason: string;
    }) =>
      api.put(`${root(projectId)}/${input.checkType}/settings`, {
        not_applicable: input.not_applicable,
        reason: input.reason,
      }),
    onSuccess: invalidate,
  });
}

export function useDesignateKey(projectId: string) {
  const invalidate = useInvalidate(projectId);
  return useMutation({
    mutationFn: (input: {
      checkType: CheckType;
      api_key_id: string;
      declaration_note: string | null;
      replaces: string | null;
    }) =>
      api.post(`${root(projectId)}/${input.checkType}/baseline-keys`, {
        api_key_id: input.api_key_id,
        // The form submits only with all three boxes ticked.
        declared_default_branch: true,
        declared_full_scope: true,
        declared_unfiltered: true,
        declaration_note: input.declaration_note,
        replaces: input.replaces,
      }),
    onSuccess: invalidate,
  });
}

export function useRevokeKey(projectId: string) {
  const invalidate = useInvalidate(projectId);
  return useMutation({
    mutationFn: (input: { checkType: CheckType; id: string; reason: string }) =>
      api.post(
        `${root(projectId)}/${input.checkType}/baseline-keys/${input.id}/revoke`,
        { reason: input.reason },
      ),
    onSuccess: invalidate,
  });
}
