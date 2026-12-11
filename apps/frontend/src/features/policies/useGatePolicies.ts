// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Queries and mutations for build-gate policy.
 *
 * The `not_set` 404 from the team endpoint is an answer, not a failure: it
 * means the team has written no row and follows its organization. Treating it
 * as an error would put a red state on a screen whose correct reading is
 * "nothing to override here yet", so it is surfaced as absence and never
 * retried.
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ProblemError } from "@/lib/problem";
import {
  type EffectiveGatePolicyOut,
  type GatePolicyBasis,
  type GatePolicyUpsertIn,
  type TeamGatePolicyRead,
  deleteTeamGatePolicy,
  getEffectiveGatePolicy,
  getEpssAvailability,
  getTeamGatePolicy,
  isGatePolicyNotSet,
  upsertOrgGatePolicy,
  upsertTeamGatePolicy,
} from "@/lib/gatePoliciesApi";

export function teamGatePolicyQueryKey(teamId: string | null) {
  return ["gate-policies", "team", teamId ?? "__none__"] as const;
}

export function effectiveGatePolicyQueryKey(projectId: string | null) {
  return ["gate-policies", "effective", projectId ?? "__none__"] as const;
}

/** A 4xx is a stable answer here; only transport and 5xx are worth retrying. */
function retryNon4xx(failureCount: number, error: Error): boolean {
  if (error instanceof ProblemError && error.status >= 400 && error.status < 500) {
    return false;
  }
  return failureCount < 1;
}

/**
 * The team's own row and its entity tag, or `null` when it has none.
 *
 * The null is the useful part: the editor renders inherited values and offers
 * to create an override, rather than showing an empty form that looks like the
 * team has switched everything off. Only the `not_set` problem type means
 * that; any other 404 (a team that is gone, or hidden from this user) is a
 * failed read, because rendering it as "follows the organization" would show
 * an editable form for a team the user cannot reach.
 */
export function useTeamGatePolicy(teamId: string | null) {
  return useQuery<TeamGatePolicyRead | null, Error>({
    queryKey: teamGatePolicyQueryKey(teamId),
    enabled: teamId !== null,
    retry: retryNon4xx,
    queryFn: async () => {
      try {
        return await getTeamGatePolicy(teamId as string);
      } catch (error) {
        if (isGatePolicyNotSet(error)) {
          return null;
        }
        throw error;
      }
    },
  });
}

export function useEffectiveGatePolicy(projectId: string | null) {
  return useQuery<EffectiveGatePolicyOut, Error>({
    queryKey: effectiveGatePolicyQueryKey(projectId),
    enabled: projectId !== null,
    retry: retryNon4xx,
    queryFn: () => getEffectiveGatePolicy(projectId as string),
  });
}

/**
 * The team travels with each save rather than being read from the hook's
 * argument: the mutation's callbacks follow the latest render, so a save that
 * finishes after the user switched teams would otherwise invalidate the team
 * now on screen and leave the saved team's cached row stale.
 */
export function useUpsertTeamGatePolicy() {
  const client = useQueryClient();
  return useMutation({
    // `basis` is what the editor read. It is required here, unlike in the API
    // helper, so no save from the editor can go out without a precondition.
    mutationFn: ({
      teamId,
      payload,
      basis,
    }: {
      teamId: string;
      payload: GatePolicyUpsertIn;
      basis: GatePolicyBasis;
    }) => upsertTeamGatePolicy(teamId, payload, basis),
    onSuccess: (_data, { teamId }) => {
      // Both keys: the row changed, and so did what any project under this
      // team is judged by. Leaving the effective view stale would show the
      // editor's new value beside an old verdict.
      void client.invalidateQueries({ queryKey: teamGatePolicyQueryKey(teamId) });
      void client.invalidateQueries({ queryKey: ["gate-policies", "effective"] });
    },
  });
}

export function useUpsertOrgGatePolicy(organizationId: string | null) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (payload: GatePolicyUpsertIn) =>
      upsertOrgGatePolicy(organizationId as string, payload),
    onSuccess: () => {
      // An organization change reaches every team that did not override the
      // field, so nothing under this prefix can be assumed still current.
      void client.invalidateQueries({ queryKey: ["gate-policies"] });
    },
  });
}

export function useDeleteTeamGatePolicy(teamId: string | null) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => deleteTeamGatePolicy(teamId as string),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["gate-policies"] });
    },
  });
}

/**
 * Whether this deployment has EPSS data behind any threshold set on it.
 *
 * Deployment-scoped, so it takes no id and is safe to share across every
 * policy screen. Kept fresh for a minute: it changes once a day at most.
 */
export function useEpssAvailability() {
  return useQuery({
    queryKey: ["gate-policies", "epss-availability"],
    queryFn: () => getEpssAvailability(),
    staleTime: 60_000,
  });
}
