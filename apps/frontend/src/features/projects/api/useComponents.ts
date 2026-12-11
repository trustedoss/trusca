// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * useComponents — Phase 3 PR #10.
 *
 * Infinite-cursor query for the project's components list. Powers the
 * virtualized table in `ComponentsTab`. Each page is `limit` rows starting
 * at `offset`; we stitch them together with `useInfiniteQuery` and the
 * caller flattens `data.pages` for `<TableVirtuoso />`.
 *
 * Query key includes the entire filter tuple so a filter / sort change
 * naturally invalidates the cached pages and starts fresh from offset 0.
 */
import {
  useInfiniteQuery,
  type UseInfiniteQueryResult,
} from "@tanstack/react-query";

import {
  listProjectComponents,
  type ComponentListResponse,
  type ComponentSeverity,
  type ComponentSortKey,
  type DependencyScopeFilter,
  type LicenseCategoryName,
  type SortOrder,
} from "@/features/projects/api/projectDetailApi";

export interface ComponentsQueryFilters {
  search: string;
  severity: ComponentSeverity[];
  license_category: LicenseCategoryName[];
  sort: ComponentSortKey;
  order: SortOrder;
  pageSize: number;
  /**
   * Dependency-type 3-state (W2 #31). ``null`` → include both direct and
   * transitive; ``true`` → only direct; ``false`` → only transitive (and the
   * graph-less depth-null bucket). Part of the cache key so the toggle
   * refetches from offset 0.
   */
  direct?: boolean | null;
  /**
   * commercial-SCA-style "Usage" multi-select (W2 #31). Empty array → all buckets. Each
   * value maps 1:1 to the backend ``dependency_scope`` repeated query param
   * (``unspecified`` is the NULL-scope bucket).
   */
  dependency_scope?: DependencyScopeFilter[];
  /**
   * Phase M — EOL facet. ``true`` → only components past their published
   * end-of-life; ``null``/``undefined`` → include both.
   */
  eol?: boolean | null;
  /**
   * Version-currency facet (sibling of `eol`). ``true`` → only components
   * behind the newest patch in their release line; ``null``/``undefined`` →
   * include both. Part of the cache key so the toggle refetches from offset 0.
   */
  outdated?: boolean | null;
  /**
   * Known-malicious facet (#26). ``true`` → only components the vendored OSV
   * snapshot flags; ``null``/``undefined`` → include both. Part of the cache
   * key so the toggle refetches from offset 0.
   */
  malicious?: boolean | null;
  /**
   * Pin the list to a specific succeeded scan (feature #28 snapshot anchoring).
   * `undefined` → latest succeeded scan. Part of the cache key so flipping the
   * pinned snapshot refetches from offset 0.
   */
  scanId?: string;
}

export function componentsKey(
  projectId: string,
  filters: ComponentsQueryFilters,
) {
  // The tuple is the cache key — query key stability matters for invalidation.
  // Sort the array filters to keep order-insensitive identity.
  return [
    "projects",
    projectId,
    "components",
    {
      search: filters.search,
      severity: [...filters.severity].sort(),
      license_category: [...filters.license_category].sort(),
      sort: filters.sort,
      order: filters.order,
      pageSize: filters.pageSize,
      // W2 #31 — normalise to `null` so undefined ≡ null in the cache key.
      direct: filters.direct ?? null,
      dependency_scope: [...(filters.dependency_scope ?? [])].sort(),
      eol: filters.eol ?? null,
      outdated: filters.outdated ?? null,
      malicious: filters.malicious ?? null,
      scanId: filters.scanId ?? null,
    },
  ] as const;
}

export function useComponents(
  projectId: string | undefined,
  filters: ComponentsQueryFilters,
): UseInfiniteQueryResult<{ pages: ComponentListResponse[] }, Error> {
  return useInfiniteQuery({
    queryKey: componentsKey(projectId ?? "", filters),
    enabled: typeof projectId === "string" && projectId.length > 0,
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      listProjectComponents(projectId as string, {
        limit: filters.pageSize,
        offset: pageParam as number,
        search: filters.search.trim() || undefined,
        severity: filters.severity.length ? filters.severity : undefined,
        license_category: filters.license_category.length
          ? filters.license_category
          : undefined,
        // W2 #31 — pass undefined when the toggle is "all" so the wire stays
        // clean (the backend treats `direct` omitted as include-both).
        direct: filters.direct ?? undefined,
        dependency_scope:
          filters.dependency_scope && filters.dependency_scope.length > 0
            ? filters.dependency_scope
            : undefined,
        eol: filters.eol ?? undefined,
        outdated: filters.outdated ?? undefined,
        malicious: filters.malicious ?? undefined,
        sort: filters.sort,
        order: filters.order,
        scanId: filters.scanId,
      }),
    getNextPageParam: (lastPage) => {
      const consumed = lastPage.offset + lastPage.items.length;
      return consumed < lastPage.total ? consumed : undefined;
    },
  });
}
