// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Licenses wire surface — Phase 3 PR #12.
 *
 * Two read-only endpoints:
 *
 *   - GET /v1/projects/{id}/licenses        → LicenseListResponse
 *   - GET /v1/license_findings/{finding_id} → LicenseDetailResponse
 *
 * The wire types mirror `apps/backend/schemas/license_detail.py` 1:1
 * (snake_case). `./useLicenseFinding.ts` wraps the single-finding read in
 * TanStack Query, and the drawer consumes it.
 *
 * `listProjectLicenses` currently has no caller in the app: the Compliance tab
 * replaced the Licenses tab and reads its own endpoint. It is kept because the
 * list endpoint itself is kept — it is part of the REST surface a CI job can
 * call — and this file is where that surface is typed and tested.
 *
 * Read-only domain: license findings carry no analyst workflow (no status
 * transitions, no audit log). ORT's ruleset is the authoritative classifier
 * — categories and kinds are produced by the scan pipeline and immutable.
 * No PATCH counterpart in this PR.
 *
 * Hard rules (CLAUDE.md):
 *   - All four/5xx responses are `application/problem+json` and surface as
 *     {@link ProblemError} via the shared `api` interceptor.
 *   - No router import here. No state — pure REST.
 */
import { api } from "@/lib/api";

import type { LicenseCategoryName } from "@/features/projects/api/projectDetailApi";

// ---------------------------------------------------------------------------
// Wire types — mirror apps/backend/schemas/license_detail.py
// ---------------------------------------------------------------------------

/** Re-export for convenience so license-feature callers don't reach into projectDetailApi. */
export type { LicenseCategoryName } from "@/features/projects/api/projectDetailApi";

/** ORT classification kind on a single finding row. */
export type LicenseFindingKind = "declared" | "concluded" | "detected";

export type LicenseSortKey = "category" | "name" | "spdx_id" | "affected_count";
export type SortOrder = "asc" | "desc";

/**
 * AI-relevant restriction class a human must review (Phase D). Mirror of the
 * backend single source of truth `services.license_flags.REVIEW_FLAG_VALUES`
 * (also echoed by the schema Literal `schemas.license_detail.ReviewFlag`). The
 * two sides are reconciled by a set-equality contract test in
 * `tests/unit/contracts/catalogMirrors.test.ts` (testing standard §2: the same
 * vocabulary in ≥2 places ⇒ a contract test is mandatory). Order is
 * behavioral-first, matching the classifier's jq precedence.
 */
export const REVIEW_FLAG_VALUES = [
  "behavioral_use",
  "non_commercial",
] as const;

export type ReviewFlag = (typeof REVIEW_FLAG_VALUES)[number];

/**
 * How a license sits against the project's declared outbound license (gap #27).
 * Mirror of the backend `services.license_conflict.CONFLICT_VERDICT_VALUES`,
 * reconciled by the set-equality contract test in
 * `tests/unit/contracts/catalogMirrors.test.ts`.
 *
 * Only the vocabulary is mirrored, never the classifier: the verdict and its
 * reason are computed on the server and arrive on each row, so there is no
 * second implementation here to drift from the first.
 */
export const CONFLICT_VERDICT_VALUES = [
  "incompatible",
  "conditional",
  "unknown",
  "compatible",
] as const;

export type ConflictVerdictName = (typeof CONFLICT_VERDICT_VALUES)[number];

/** Copyleft strength a license was classified as, carried alongside a verdict. */
export type LicenseClassName =
  | "permissive"
  | "weak-copyleft"
  | "strong-copyleft"
  | "network-copyleft"
  | "uncategorized";

export interface OutboundConflict {
  verdict: ConflictVerdictName;
  /** The sentence justifying the verdict. Always shown with the verdict. */
  why: string;
  dependency_class: LicenseClassName;
}

export interface LicenseListItem {
  /** license_findings.id of a representative finding (drawer primary key). */
  id: string;
  license_id: string;
  /** SPDX short id (e.g. MIT, Apache-2.0). Null for ORT custom licenses. */
  spdx_id: string | null;
  name: string;
  /** Plain-language summary in English (C1a). Null outside the catalog. */
  summary: string | null;
  /** Advisory Korean rendering of `summary` (C1a). Null when `summary` is. */
  summary_ko: string | null;
  category: LicenseCategoryName;
  kind: LicenseFindingKind;
  /** Distinct component_versions in the latest scan that carry this license. */
  affected_count: number;
  is_osi_approved: boolean;
  is_fsf_libre: boolean;
  /**
   * AI-relevant restriction class requiring human review (Phase D):
   * `behavioral_use` = RAIL/Llama/Gemma/Falcon community licenses;
   * `non_commercial` = CC-BY-NC and similar. `null` for ordinary OSS
   * licenses. The portal surfaces the class only — applicability is a
   * human/legal judgement.
   */
  review_flag: ReviewFlag | null;
  /**
   * Standing against the project's declared outbound license (gap #27). `null`
   * when the project declares none — nothing was assessed, which the UI must
   * not render as "no conflict". Advisory, never a legal determination.
   */
  conflict: OutboundConflict | null;
  /** Today echoes `id`; kept distinct so frontends stay forward-compatible. */
  sample_finding_id: string;
}

export interface LicenseDistribution {
  forbidden: number;
  conditional: number;
  allowed: number;
  unknown: number;
}

export interface ConflictSummary {
  incompatible: number;
  conditional: number;
  unknown: number;
  compatible: number;
}

export interface LicenseListResponse {
  items: LicenseListItem[];
  distribution: LicenseDistribution;
  total: number;
  /** The outbound license the verdicts were measured against. Null if none. */
  declared_license: string | null;
  /** Verdict counts across the whole scan. Null when nothing was assessed. */
  conflict_summary: ConflictSummary | null;
}

export interface AffectedComponentByLicense {
  component_version_id: string;
  component_name: string;
  version: string;
  kind: LicenseFindingKind;
  source_path: string | null;
}

export interface OsoriReference {
  name: string | null;
  /** Whether distribution requires a notification, in OSORI's terms. */
  notification_required: boolean | null;
  /** How far source disclosure reaches: NONE / LIBRARY / EXECUTABLE / NETWORK. */
  source_disclosure: string | null;
  /** OSORI's caution items, each already formatted with its 1-5 level. */
  restrictions: string[];
  /** Attribution the data's ODC-By 1.0 license requires wherever it appears. */
  source: string;
}

export interface LicenseDetailResponse {
  /** license_findings.id (the row the URL points at). */
  id: string;
  license_id: string;
  spdx_id: string | null;
  name: string;
  /** Plain-language summary in English (C1a). Null outside the catalog. */
  summary: string | null;
  /** Advisory Korean rendering of `summary` (C1a). Null when `summary` is. */
  summary_ko: string | null;
  category: LicenseCategoryName;
  is_osi_approved: boolean;
  is_fsf_libre: boolean;
  is_deprecated_license_id: boolean;
  /**
   * Reference metadata from the OSORI license database (S5-B). Null when OSORI
   * has no record for this SPDX id.
   *
   * Never merged into `category` / `summary`: those are this deployment's own
   * classification, and OSORI is an outside opinion that reaches ~670 licenses
   * where ours reaches 52. It is most useful exactly where `summary` is null.
   */
  osori: OsoriReference | null;
  reference_url: string | null;
  finding_kind: LicenseFindingKind;
  /**
   * Best-effort pass-through of license_findings.raw_data. ORT may include
   * matched-text excerpts, license-detector confidence, copyright statements,
   * etc. Frontends MUST render this defensively (no `dangerouslySetInnerHTML`).
   * `null` when the scan pipeline did not emit any raw data.
   */
  ort_match: Record<string, unknown> | null;
  affected_components: AffectedComponentByLicense[];
  /** True when `affected_components` was capped at 500 rows. */
  affected_components_truncated: boolean;
  /** Pre-cap row count used by the UI to render "X of N" disclosure. */
  affected_components_total: number;
  created_at: string;
  updated_at: string;
}

// ---------------------------------------------------------------------------
// List parameters
// ---------------------------------------------------------------------------

export interface ListLicensesParams {
  limit?: number;
  offset?: number;
  search?: string;
  categories?: LicenseCategoryName[];
  kinds?: LicenseFindingKind[];
  /**
   * Narrow to licenses carrying an AI review flag (Phase D). Single-valued —
   * the backend `review_flag` query parameter accepts one token. Omit → all.
   */
  reviewFlag?: ReviewFlag;
  /**
   * Narrow to licenses carrying one outbound-conflict verdict (gap #27).
   * Matches nothing when the project declares no outbound license.
   */
  conflict?: ConflictVerdictName;
  sort?: LicenseSortKey;
  order?: SortOrder;
  /**
   * Pin the read to a specific succeeded scan (feature #28 snapshot anchoring).
   * Omit → the project's latest succeeded scan (unchanged default).
   */
  scanId?: string;
}

/**
 * Build the query-string params object axios accepts. List parameters
 * (`category`, `kind`) serialize to repeated keys (`?category=allowed&category=forbidden`)
 * so FastAPI parses them as `list[str]` (PR #10 / #11 convention).
 *
 * The backend query parameter names are singular (`category`, `kind`) even
 * though the client surface uses plural (`categories`, `kinds`); we map
 * here so callers don't have to.
 */
function listLicensesQuery(
  params: ListLicensesParams,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (params.limit != null) out.limit = params.limit;
  if (params.offset != null) out.offset = params.offset;
  if (params.search != null && params.search.length > 0) {
    out.search = params.search;
  }
  if (params.categories && params.categories.length > 0) {
    out.category = params.categories;
  }
  if (params.kinds && params.kinds.length > 0) {
    out.kind = params.kinds;
  }
  if (params.reviewFlag != null) out.review_flag = params.reviewFlag;
  if (params.conflict != null) out.conflict = params.conflict;
  if (params.sort != null) out.sort = params.sort;
  if (params.order != null) out.order = params.order;
  if (params.scanId != null && params.scanId.length > 0) {
    out.scan_id = params.scanId;
  }
  return out;
}

export async function listProjectLicenses(
  projectId: string,
  params: ListLicensesParams = {},
): Promise<LicenseListResponse> {
  const { data } = await api.get<LicenseListResponse>(
    `/v1/projects/${projectId}/licenses`,
    {
      params: listLicensesQuery(params),
      // Repeat-key style for list params so FastAPI parses them as list[str].
      paramsSerializer: { indexes: null },
    },
  );
  return data;
}

export async function getLicenseFinding(
  findingId: string,
): Promise<LicenseDetailResponse> {
  const { data } = await api.get<LicenseDetailResponse>(
    `/v1/license_findings/${findingId}`,
  );
  return data;
}
