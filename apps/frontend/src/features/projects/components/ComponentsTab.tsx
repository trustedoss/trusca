// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  ChevronDownIcon,
  ChevronRightIcon,
  PackageIcon,
  TableIcon,
  WorkflowIcon,
} from "@primer/octicons-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";
import { Virtuoso } from "react-virtuoso";

import { EmptyState } from "@/components/EmptyState";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/primer/card";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import { VIRTUOSO_TABLE_BODY } from "@/components/primer/virtuoso-table-body";
import {
  ariaSortFor,
  type SortState,
  SortableColumnHeader,
} from "@/components/primer/sortable-column-header";
import {
  type ColumnsPickerColumn,
  loadInitialVisibility,
} from "@/components/filters/ColumnsPicker";
import type {
  ComponentSeverity,
  ComponentSortKey,
  ComponentSummary,
  DependencyScopeFilter,
  LicenseCategoryName,
  SortOrder,
} from "@/features/projects/api/projectDetailApi";
import { exportProjectComponentsCsv } from "@/features/projects/api/projectDetailApi";
import { useComponents } from "@/features/projects/api/useComponents";
import { useScanScopeFilter } from "@/features/projects/api/useScanScopeFilter";
import { ActiveFilterChips } from "@/features/projects/components/ActiveFilterChips";
import { ComponentDrawer } from "@/features/projects/components/ComponentDrawer";
import { DependencyGraph } from "@/features/projects/components/DependencyGraph";
import {
  ComponentsToolbar,
  type ComponentsExtraFilter,
} from "@/features/projects/components/ComponentsToolbar";
import { DependencyScopeBadge } from "@/features/projects/components/DependencyScopeBadge";
import { EolBadge } from "@/features/projects/components/EolBadge";
import { MaliciousBadge } from "@/features/projects/components/MaliciousBadge";
import { CurrencyBadge } from "@/features/projects/components/CurrencyBadge";
import { AxisPill } from "@/features/projects/components/AxisPill";
import { DependencyTypeBadge } from "@/features/projects/components/DependencyTypeBadge";
import { LicenseCategoryBadge } from "@/features/projects/components/LicenseCategoryBadge";
import { LicenseDistributionChart } from "@/features/projects/components/LicenseDistributionChart";
import { SeverityDistributionChart } from "@/features/projects/components/SeverityDistributionChart";
import { useProjectOverview } from "@/features/projects/api/useProjectOverview";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";
import {
  COMPONENTS_SEARCH_PARAM,
  readTabSearchParam,
  writeTabSearchParam,
} from "@/features/projects/components/tabSearchParam";
import { problemMessage } from "@/lib/problemMessage";
import {
  effectiveColumns,
  useEmptyColumns,
  usePinnedColumns,
  type EmptyColumnRule,
} from "@/hooks/useEmptyColumns";
import { componentTrackMinWidth } from "@/features/projects/lib/componentColumnLayout";
import { toggleSingleValue } from "@/lib/searchParamsToggle";
import { cn } from "@/lib/utils";

/**
 * ComponentsTab — Phase 3 PR #10.
 *
 * Virtualized component table + drawer for the project detail page.
 *
 *   - `useComponents` is an infinite-cursor query keyed on the entire filter
 *     tuple. A filter or sort change naturally invalidates the cache and
 *     refetches from offset 0.
 *   - Search input is debounced 300ms before it hits the query.
 *   - Filters and sort are mirrored into URL search params so deep-links
 *     and reload preserve state. The selected drawer component id is
 *     mirrored too (`?drawer=<componentId>`) per CLAUDE.md "Routing".
 *   - Virtuoso renders a fixed 40px row (CLAUDE.md compact density). On
 *     `endReached` we call `fetchNextPage()` for true infinite scroll.
 */

const PAGE_SIZE = 100;

/**
 * W9 #52 — column-picker catalog for the Components table. `name` and
 * `version` identify the row and are always present; the other columns are
 * user-toggleable. Persisted under `COMPONENT_COLUMNS_STORAGE_KEY` so per-tab
 * preferences survive reload independently of the Vulnerabilities tab.
 */
const COMPONENT_COLUMNS_STORAGE_KEY = "column-visibility:components";
/**
 * Columns that are dropped while no loaded row has a value for them: Type when
 * the scan captured no dependency graph (every depth is null), Usage when no
 * row has a dependency scope. See `useEmptyColumns`.
 */
const EMPTY_COLUMN_RULES: readonly EmptyColumnRule<ComponentSummary>[] = [
  { id: "type", hasValue: (c) => c.depth != null },
  { id: "usage", hasValue: (c) => c.dependency_scope != null },
];
const COMPONENT_PINNED_STORAGE_KEY = "column-pinned:components";
const DEFAULT_HIDDEN_COLUMNS = ["malicious", "eol", "currency"];

function getComponentColumnsCatalog(
  t: (key: string) => string,
): ColumnsPickerColumn[] {
  return [
    { id: "name", label: t("components.col.name"), required: true },
    { id: "type", label: t("components.col.type") },
    { id: "version", label: t("components.col.version"), required: true },
    { id: "license", label: t("components.col.license") },
    { id: "policy", label: t("components.col.policy") },
    { id: "usage", label: t("components.col.usage") },
    { id: "malicious", label: t("components.col.malicious") },
    { id: "eol", label: t("components.col.eol") },
    { id: "currency", label: t("components.col.currency") },
    { id: "severity", label: t("components.col.severity") },
    { id: "vulns", label: t("components.col.vulns") },
  ];
}

const VALID_SEVERITY = new Set<ComponentSeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none",
]);

const VALID_LICENSE = new Set<LicenseCategoryName>([
  "forbidden",
  "conditional",
  "allowed",
  "unknown",
]);

const VALID_SCOPE = new Set<DependencyScopeFilter>([
  "required",
  "optional",
  "unspecified",
]);

const VALID_SORT = new Set<ComponentSortKey>(["name", "severity", "license"]);

function parseList<T extends string>(
  raw: string | null,
  valid: Set<T>,
): T[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((v) => v.trim())
    .filter((v): v is T => valid.has(v as T));
}

function parseSort(raw: string | null): ComponentSortKey {
  if (raw && VALID_SORT.has(raw as ComponentSortKey)) {
    return raw as ComponentSortKey;
  }
  return "name";
}

function parseOrder(raw: string | null): SortOrder {
  return raw === "desc" ? "desc" : "asc";
}

/**
 * W2 #31 — hydrate the dependency-type 3-state from a URL string. Anything
 * other than the two literals collapses to `null` (= "All") so a typoed URL
 * never sticks the toolbar in an unreachable state.
 */
function parseDirect(raw: string | null): boolean | null {
  if (raw === "true") return true;
  if (raw === "false") return false;
  return null;
}

export interface ComponentsTabProps {
  projectId: string;
  /**
   * Pinned snapshot scan id (feature #28). When set, the list reflects that
   * historical scan instead of the latest succeeded one. Omit → latest.
   */
  scanId?: string;
  /**
   * C3 - starts a scan from the unfiltered empty state, the same prop the
   * Vulnerabilities and Compliance tabs take. Omitted when the reader cannot
   * scan, so the empty state offers nothing rather than a button that
   * refuses.
   */
  onScan?: () => void;
}

export function ComponentsTab({
  projectId,
  scanId,
  onScan,
}: ComponentsTabProps) {
  const { t } = useTranslation("project_detail");
  const [searchParams, setSearchParams] = useSearchParams();

  // ----- filter state, hydrated from URL on first render -------------------
  const [search, setSearch] = useState(() =>
    readTabSearchParam(searchParams, COMPONENTS_SEARCH_PARAM),
  );
  const [debouncedSearch, setDebouncedSearch] = useState(search);
  const [severity, setSeverity] = useState<ComponentSeverity[]>(() =>
    parseList<ComponentSeverity>(searchParams.get("severity"), VALID_SEVERITY),
  );
  const [licenseCategory, setLicenseCategory] = useState<LicenseCategoryName[]>(
    () =>
      parseList<LicenseCategoryName>(
        searchParams.get("license_category"),
        VALID_LICENSE,
      ),
  );
  // W2 #31 — Direct/Transitive 3-state and commercial-SCA-style "Usage" multi-select.
  // Both hydrate from URL so deep-links/reload keep the facet selection.
  const [direct, setDirect] = useState<boolean | null>(() =>
    parseDirect(searchParams.get("direct")),
  );
  const [dependencyScope, setDependencyScope] = useState<
    DependencyScopeFilter[]
  >(() =>
    parseList<DependencyScopeFilter>(
      searchParams.get("dependency_scope"),
      VALID_SCOPE,
    ),
  );
  // Phase M — EOL-only toggle. Boolean facet (`?eol=true` when on); the
  // "off" state means "no opinion" (both buckets), never `?eol=false`.
  const [eolOnly, setEolOnly] = useState<boolean>(
    () => searchParams.get("eol") === "true",
  );
  // Version-currency-only toggle (sibling of eolOnly). `?outdated=true` when
  // on; "off" means "no opinion" (both buckets), never `?outdated=false`.
  const [outdatedOnly, setOutdatedOnly] = useState<boolean>(
    () => searchParams.get("outdated") === "true",
  );
  // #26 — known-malicious-only toggle. `?malicious=true` when on; "off" means
  // "no opinion" (both buckets), never `?malicious=false`. Same boolean shape
  // as the EOL/currency facets even though the underlying axis differs: this
  // one is an attack, not a maintenance signal.
  const [maliciousOnly, setMaliciousOnly] = useState<boolean>(
    () => searchParams.get("malicious") === "true",
  );
  const [sort, setSort] = useState<ComponentSortKey>(() =>
    parseSort(searchParams.get("sort")),
  );
  const [order, setOrder] = useState<SortOrder>(() =>
    parseOrder(searchParams.get("order")),
  );

  // W9 #52 — "+ Add filter" mount-on-demand facets. Same shape as the
  // Vulnerabilities tab: seed from URL state so a deep-link auto-mounts.
  const [mountedExtraFilters, setMountedExtraFilters] = useState<
    Set<ComponentsExtraFilter>
  >(() => {
    const next = new Set<ComponentsExtraFilter>();
    const sevParam = searchParams.get("severity");
    if (sevParam && sevParam.length > 0) next.add("severity");
    const licParam = searchParams.get("license_category");
    if (licParam && licParam.length > 0) next.add("license_category");
    return next;
  });
  const mountExtraFilter = (filter: ComponentsExtraFilter) => {
    setMountedExtraFilters((prev) => {
      if (prev.has(filter)) return prev;
      const next = new Set(prev);
      next.add(filter);
      return next;
    });
  };
  const unmountExtraFilter = (filter: ComponentsExtraFilter) => {
    setMountedExtraFilters((prev) => {
      if (!prev.has(filter)) return prev;
      const next = new Set(prev);
      next.delete(filter);
      return next;
    });
  };

  // The two distribution cards are tall and the toolbar already filters by
  // severity and license, so they start collapsed; the choice is remembered.
  const [distributionOpen, setDistributionOpen] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem("components-distribution-open") === "1";
    } catch {
      return false;
    }
  });
  function toggleDistribution() {
    setDistributionOpen((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem("components-distribution-open", next ? "1" : "0");
      } catch {
        /* private mode: the choice just isn't remembered */
      }
      return next;
    });
  }

  // W9 #52 — column visibility, hydrated from per-tab localStorage.
  const columnsCatalog = useMemo(
    () => getComponentColumnsCatalog((k) => t(k)),
    [t],
  );
  // Malicious, EOL and currency are empty for most components, and each one
  // is also a toolbar filter. They start hidden; the Columns menu brings them
  // back, and a stored choice always wins over this default.
  const [chosenColumns, setChosenColumns] = useState<Set<string>>(() => {
    let stored: string | null = null;
    try {
      stored = window.localStorage.getItem(COMPONENT_COLUMNS_STORAGE_KEY);
    } catch {
      stored = null;
    }
    const all = loadInitialVisibility(COMPONENT_COLUMNS_STORAGE_KEY, columnsCatalog);
    if (stored) return all;
    for (const id of DEFAULT_HIDDEN_COLUMNS) all.delete(id);
    return all;
  });

  // View toggle — `?view=graph` swaps the virtual table for the dependency
  // graph (BomLens parity H-1). Anything other than the literal "graph"
  // collapses to the default table so a typoed URL never sticks.
  const view: "table" | "graph" =
    searchParams.get("view") === "graph" ? "graph" : "table";

  function setView(next: "table" | "graph") {
    setSearchParams(
      (prev) => {
        const nextParams = new URLSearchParams(prev);
        if (next === "graph") nextParams.set("view", "graph");
        else nextParams.delete("view");
        return nextParams;
      },
      { replace: true },
    );
  }

  // Drawer state — `?drawer=<componentId>` so reload restores the selection.
  const drawerId = searchParams.get("drawer");
  const drawerOpen = drawerId != null && drawerId.length > 0;

  function setDrawerComponent(componentId: string | null) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (componentId) {
          next.set("drawer", componentId);
        } else {
          next.delete("drawer");
        }
        return next;
      },
      { replace: true },
    );
  }

  // Debounce the search input → 300ms before a network call.
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => setDebouncedSearch(search), 300);
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, [search]);

  // Mirror filter state into URL params for deep-linking + reload-survival.
  useEffect(() => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        writeTabSearchParam(next, COMPONENTS_SEARCH_PARAM, debouncedSearch);
        if (severity.length) next.set("severity", severity.join(","));
        else next.delete("severity");
        if (licenseCategory.length)
          next.set("license_category", licenseCategory.join(","));
        else next.delete("license_category");
        // W2 #31 — `?direct=true|false`; drop the key entirely on "All" so
        // the URL stays clean for the default state.
        if (direct === true) next.set("direct", "true");
        else if (direct === false) next.set("direct", "false");
        else next.delete("direct");
        // W2 #31 — `?dependency_scope=required,optional,unspecified`. Comma
        // join matches the parseList convention used by severity / license.
        if (dependencyScope.length)
          next.set("dependency_scope", dependencyScope.join(","));
        else next.delete("dependency_scope");
        // Phase M — `?eol=true` only when the toggle is on.
        if (eolOnly) next.set("eol", "true");
        else next.delete("eol");
        // Version currency — `?outdated=true` only when the toggle is on.
        if (outdatedOnly) next.set("outdated", "true");
        else next.delete("outdated");
        // #26 — `?malicious=true` only when the toggle is on.
        if (maliciousOnly) next.set("malicious", "true");
        else next.delete("malicious");
        if (sort !== "name") next.set("sort", sort);
        else next.delete("sort");
        if (order !== "asc") next.set("order", order);
        else next.delete("order");
        return next;
      },
      { replace: true },
    );
  }, [
    debouncedSearch,
    severity,
    licenseCategory,
    direct,
    dependencyScope,
    eolOnly,
    outdatedOnly,
    maliciousOnly,
    sort,
    order,
    setSearchParams,
  ]);

  // C3 - which of the two empty states applies. Every control the toolbar
  // offers is listed, so a filter added later that is left out of this shows
  // up as the wrong empty state rather than as nothing at all.
  const hasNarrowingFilters =
    debouncedSearch.trim().length > 0 ||
    severity.length > 0 ||
    licenseCategory.length > 0 ||
    direct !== null ||
    dependencyScope.length > 0 ||
    eolOnly ||
    outdatedOnly ||
    maliciousOnly;

  const filters = useMemo(
    () => ({
      search: debouncedSearch,
      severity,
      license_category: licenseCategory,
      direct,
      dependency_scope: dependencyScope,
      eol: eolOnly ? true : null,
      outdated: outdatedOnly ? true : null,
      malicious: maliciousOnly ? true : null,
      sort,
      order,
      pageSize: PAGE_SIZE,
      scanId,
    }),
    [
      debouncedSearch,
      severity,
      licenseCategory,
      direct,
      dependencyScope,
      eolOnly,
      outdatedOnly,
      maliciousOnly,
      sort,
      order,
      scanId,
    ],
  );

  const components = useComponents(projectId, filters);

  const items: ComponentSummary[] = useMemo(() => {
    if (!components.data) return [];
    return components.data.pages.flatMap((page) => page.items);
  }, [components.data]);

  const total = components.data?.pages[0]?.total ?? 0;

  // Type and Usage drop out while every loaded row is empty in them, unless
  // the user switched them on in the Columns menu. The menu keeps showing the
  // user's own choice (`chosenColumns`); the table renders `visibleColumns`.
  const { pinned: pinnedColumns, notePicked } = usePinnedColumns(
    COMPONENT_PINNED_STORAGE_KEY,
  );
  const emptyColumns = useEmptyColumns(items, EMPTY_COLUMN_RULES, projectId);
  const visibleColumns = useMemo(
    () => effectiveColumns(chosenColumns, emptyColumns, pinnedColumns),
    [chosenColumns, emptyColumns, pinnedColumns],
  );

  // W4-B #17 — sortable-column-header callback. Cycle is unset→asc→desc→unset;
  // we mirror the next state into the existing `sort` / `order` state which
  // already flows into URL params via the effect below.
  const currentSort: SortState | null = useMemo(() => {
    // Treat the default "name asc" as the un-sorted bucket so a click on the
    // Name header cycles through the same asc/desc/unsorted states the user
    // sees on the other columns — otherwise the column would never have an
    // "unsorted" state and the cycle would be stuck on asc→desc→asc.
    if (sort === "name" && order === "asc") return null;
    return { key: sort, order };
  }, [sort, order]);

  function handleSortChange(next: SortState | null) {
    if (!next) {
      setSort("name");
      setOrder("asc");
      return;
    }
    setSort(next.key as ComponentSortKey);
    setOrder(next.order);
  }

  // Distribution data for the two summary cards above the toolbar. Same
  // overview query the Overview tab + VulnerabilitiesTab use, so TanStack
  // Query dedupes the request via the shared query key.
  const overview = useProjectOverview(projectId, scanId);
  const severityDistribution = overview.data?.severity_distribution;
  const licenseDistribution = overview.data?.license_distribution;

  // Phase K — runtime-scope filter transparency. Non-null only when the
  // rendered scan's worker telemetry says components were actually dropped.
  const scopeFilter = useScanScopeFilter(scanId, overview.data?.recent_scans);
  // "No components yet / A scan is what fills this table" is the right sentence
  // for a project nobody has scanned, and the wrong one for a project that was
  // scanned and came back empty: it tells someone who just ran a scan to run a
  // scan. The scan itself now records which happened.
  const scannedAndEmpty =
    overview.data?.component_outcome === "empty_no_manifests" ||
    overview.data?.component_outcome === "empty_with_manifests";

  // View toggle: Table (virtual list) vs Graph (dependency graph, H-1).
  // The choice is mirrored into `?view=graph` so reload and deep links keep
  // it. Rendered as the shared segmented control, keyboard-reachable, with
  // the active view marked via aria-pressed (not color alone). The segments
  // are icon-only with the label as accessible name and tooltip. In the table
  // view it sits at the end of the toolbar row beside Columns and Export; the
  // graph view has no filters, so there it keeps a row of its own.
  const viewToggle = (
    <SegmentedControl
      data-testid="components-view-toggle"
      aria-label={t("components.view_toggle.aria")}
      value={view}
      onChange={setView}
      options={[
        {
          value: "table",
          label: t("components.view_toggle.table"),
          icon: TableIcon,
          testId: "components-view-toggle-table",
        },
        {
          value: "graph",
          label: t("components.view_toggle.graph"),
          icon: WorkflowIcon,
          testId: "components-view-toggle-graph",
        },
      ]}
    />
  );

  return (
    <div data-testid="components-tab" className="flex flex-1 flex-col">
      {view === "graph" ? (
        <>
          <div className="flex items-center justify-end border-b border-border/60 px-6 py-2">
            {viewToggle}
          </div>
          <div className="flex flex-1 flex-col" data-testid="components-graph-view">
            <DependencyGraph projectId={projectId} scanId={scanId} />
          </div>
        </>
      ) : (
        <>
      {/* Two summary cards mirroring the Overview tab. Clicking a segment or
          legend row narrows the list below to that bucket only (single-select
          replace). The shared overview query backs them so they always show
          the *full* project distribution — the row count below is what
          reflects the active filter. */}
      {severityDistribution || licenseDistribution ? (
        <div className="border-b border-border/60 px-6 py-2">
          <button
            type="button"
            onClick={toggleDistribution}
            aria-expanded={distributionOpen}
            data-testid="components-distribution-toggle"
            className="inline-flex h-8 items-center gap-1 rounded-md text-sm font-medium text-muted-foreground hover:text-foreground"
          >
            {distributionOpen ? (
              <ChevronDownIcon size={16} />
            ) : (
              <ChevronRightIcon size={16} />
            )}
            {t("components.distribution_toggle")}
          </button>
        </div>
      ) : null}
      {(severityDistribution || licenseDistribution) && distributionOpen ? (
        <div
          // W11-C polish — distribution band aligns to the px-6 + py-4 gutter
          // shared by toolbar / rows below (Vercel deployments-1 axis).
          // Border-bottom softened to /60 so the seam reads as part of the
          // table stack rather than a heavy divider.
          className="grid items-start gap-4 border-b border-border/60 px-6 py-4 md:grid-cols-2"
          data-testid="components-distribution-cards"
        >
          {severityDistribution ? (
            <Card data-testid="components-severity-card">
              <CardHeader>
                <CardTitle className="flex items-baseline gap-2 text-base">
                  <span>{t("overview.severity_card.title")}</span>
                  <AxisPill>
                    {t("overview.severity_card.axis_components")}
                  </AxisPill>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <SeverityDistributionChart
                  distribution={severityDistribution}
                  onSegmentClick={(key) => {
                    // W9-#57 — same-segment re-click toggles the filter off.
                    setSeverity((prev) => toggleSingleValue(prev, key));
                  }}
                />
              </CardContent>
            </Card>
          ) : null}
          {licenseDistribution ? (
            <Card data-testid="components-license-card">
              <CardHeader>
                <CardTitle className="flex items-baseline gap-2 text-base">
                  <span>{t("overview.license_card.title")}</span>
                  <AxisPill>
                    {t("overview.license_card.axis_components")}
                  </AxisPill>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <LicenseDistributionChart
                  distribution={licenseDistribution}
                  onSegmentClick={(key) => {
                    // W9-#57 — same-segment re-click toggles the filter off.
                    setLicenseCategory((prev) => toggleSingleValue(prev, key));
                  }}
                />
              </CardContent>
            </Card>
          ) : null}
        </div>
      ) : null}

      <ComponentsToolbar
        // B5: the same object the list query is keyed on, so the file and
        // the screen cannot be filtered differently.
        onExportCsv={() => exportProjectComponentsCsv(projectId, filters)}
        search={search}
        onSearchChange={setSearch}
        direct={direct}
        onDirectChange={setDirect}
        dependencyScope={dependencyScope}
        onDependencyScopeChange={setDependencyScope}
        eolOnly={eolOnly}
        onEolOnlyChange={setEolOnly}
        outdatedOnly={outdatedOnly}
        onOutdatedOnlyChange={setOutdatedOnly}
        maliciousOnly={maliciousOnly}
        onMaliciousOnlyChange={setMaliciousOnly}
        severity={severity}
        onSeverityChange={setSeverity}
        licenseCategory={licenseCategory}
        onLicenseCategoryChange={setLicenseCategory}
        mountedExtraFilters={mountedExtraFilters}
        onMountExtraFilter={mountExtraFilter}
        onUnmountExtraFilter={unmountExtraFilter}
        columnsCatalog={columnsCatalog}
        visibleColumns={chosenColumns}
        onVisibleColumnsChange={(next) => {
          notePicked(chosenColumns, next);
          setChosenColumns(next);
        }}
        columnsStorageKey={COMPONENT_COLUMNS_STORAGE_KEY}
        viewToggle={viewToggle}
      />

      <ActiveFilterChips
        severity={severity}
        onSeverityChange={setSeverity}
        licenseCategory={licenseCategory}
        onLicenseCategoryChange={setLicenseCategory}
      />

      <div
        // W11-C polish — summary band aligns to px-6 gutter and uses
        // border-border/60 so the seam stays light at 40 px density.
        className="flex items-center justify-between border-b border-border/60 px-6 py-2 text-xs text-muted-foreground"
        data-testid="components-summary"
        data-total={total}
        data-loaded={items.length}
      >
        <span>
          {t("components.summary", { loaded: items.length, total })}
        </span>
        {scopeFilter ? (
          <span
            data-testid="components-scope-filter-note"
            data-dropped={scopeFilter.totalDropped}
            title={Object.entries(scopeFilter.dropped)
              .map(([ecosystem, count]) => `${ecosystem}: ${count}`)
              .join(", ")}
          >
            {t("components.summary_scope_filtered", {
              count: scopeFilter.totalDropped,
            })}
          </span>
        ) : null}
      </div>

      {components.isError ? (
        <div className="px-6 py-6">
          <Alert variant="destructive" data-testid="components-error">
            <AlertDescription>
              {problemMessage(components.error, t, {
                action: "components.errors.load_failed",
              })}
            </AlertDescription>
          </Alert>
        </div>
      ) : null}

      {components.isLoading ? (
        <div
          className="flex flex-col gap-2 px-4 py-3"
          data-testid="components-loading"
        >
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : null}

      {!components.isLoading && !components.isError && items.length === 0 ? (
        // C3 - the two cases want different things and used to share one
        // sentence. A filter that excluded everything wants the filter
        // widened; a project nobody has scanned has no filter set at all, and
        // telling that reader to "adjust the filters" sent them looking for a
        // control they had never touched.
        <EmptyState
          className="m-6"
          data-testid="components-empty"
          icon={<PackageIcon />}
          data-outcome={overview.data?.component_outcome ?? undefined}
          title={
            hasNarrowingFilters
              ? t("components.empty.title")
              : scannedAndEmpty
                ? t("components.empty.scanned_empty_title")
                : t("components.empty.unfiltered_title")
          }
          description={
            hasNarrowingFilters
              ? t("components.empty.subtitle")
              : scannedAndEmpty
                ? t("components.empty.scanned_empty_subtitle")
                : t("components.empty.unfiltered_subtitle")
          }
          action={
            !hasNarrowingFilters && !scannedAndEmpty && onScan ? (
              <Button
                size="sm"
                onClick={onScan}
                data-testid="components-empty-scan"
              >
                {t("components.empty.run_scan")}
              </Button>
            ) : undefined
          }
        />
      ) : null}

      {!components.isLoading && !components.isError && items.length > 0 ? (
        // The row + header together need a pinned inner width to render every
        // column without squeezing the Name cell (flex-1) to zero — narrower
        // viewports were rendering the TYPE badge *inside* the COMPONENT
        // header because the Name cell had no min width. We keep the table
        // at its natural width and let the outer wrapper scroll horizontally
        // instead of column-hiding (the user explicitly wants all the
        // columns visible at once).
        //
        // G0-5 — the floor was 820 px, which was the eight-column table's
        // width; columns kept being added and it kept not moving. When the
        // floor is short of the declared widths flex shrinks every cell to
        // fit, and header and row shrink by fractionally different amounts
        // (the row carries an extra open-drawer control), so the columns stop
        // lining up: the Type heading measured 85 px over an 86 px cell.
        //
        // The floor is computed by `componentTrackMinWidth` from the widths in
        // lib/componentColumnLayout for the columns that are showing (48 px
        // side padding + the Name floor + each fixed cell + one gap-3 gutter
        // per cell). Add the width there whenever a column is added.
        // `tests/e2e/tableColumnAlignment.spec.ts` holds this to the columns.
        <div className="flex flex-1 flex-col overflow-x-auto">
          <div
            className="flex flex-1 flex-col"
            style={{ minWidth: componentTrackMinWidth(visibleColumns) }}
            data-testid="components-track"
            // G0-5 backlog — see VulnerabilitiesTab for why the body's
            // `rowgroup` lands on Virtuoso's scroller rather than on a wrapper.
            role="table"
            aria-label={t("components.table_aria", {
              defaultValue: "Components",
            })}
            aria-rowcount={total + 1}
          >
            <ComponentsTableHeader
              currentSort={currentSort}
              onSortChange={handleSortChange}
              visibleColumns={visibleColumns}
            />
            <div
              className="flex-1"
              data-testid="components-virtual"
              data-total={total}
              data-loaded={items.length}
            >
              <Virtuoso
                components={VIRTUOSO_TABLE_BODY}
                data={items}
                endReached={() => {
                  if (
                    components.hasNextPage &&
                    !components.isFetchingNextPage
                  ) {
                    void components.fetchNextPage();
                  }
                }}
                style={{
                  height: "calc(100vh - var(--layout-header) - 240px)",
                }}
                itemContent={(index, item) => (
                  <ComponentRow
                    component={item}
                    rowIndex={index}
                    projectId={projectId}
                    visibleColumns={visibleColumns}
                    onSelect={() => setDrawerComponent(item.id)}
                  />
                )}
              />
            </div>
          </div>
        </div>
      ) : null}

      <ComponentDrawer
        open={drawerOpen}
        componentId={drawerId}
        projectId={projectId}
        onOpenChange={(open) => {
          if (!open) setDrawerComponent(null);
        }}
      />
        </>
      )}
    </div>
  );
}

interface ComponentsTableHeaderProps {
  currentSort: SortState | null;
  onSortChange: (next: SortState | null) => void;
  /**
   * W9 #52 — column ids the user has chosen to show. `name` and `version`
   * are required (the ColumnsPicker disables their checkboxes); other
   * columns are gated on this set.
   */
  visibleColumns: Set<string>;
}

/**
 * The shared sortable head is uppercase and tracked by default. This table's
 * heads are sentence case like the static ones beside them, so the row reads
 * as one line of labels.
 */
const HEADER_LABEL_CASE = "normal-case tracking-normal";

function ComponentsTableHeader({
  currentSort,
  onSortChange,
  visibleColumns,
}: ComponentsTableHeaderProps) {
  const { t } = useTranslation("project_detail");
  return (
    <div
      // W11-C polish: table header lands on the canonical px-6 gutter +
      // --muted token (no /30 opacity hack), softer border-border/60 seam.
      // Sentence-case 12 px labels, no uppercase tracking; the sortable
      // heads get the same through HEADER_LABEL_CASE.
      // Height stays 32 px (compact identity).
      className="flex items-center gap-3 border-b border-border/60 bg-muted px-6 text-xs font-medium text-muted-foreground"
      style={{ height: "32px" }}
      data-testid="components-header"
      role="row"
      aria-rowindex={1}
    >
      {/* W4-B #17 — Name / Severity / License are sortable; click cycles
          unset → asc → desc → unset. URL `?sort=` / `?order=` mirror the
          state below (existing effect). The remaining columns are static.
          W9 #52 — optional cells are gated on `visibleColumns`; required
          cells (`name`, `version`) always render. */}
      <span
        className="min-w-[120px] flex-1"
        role="columnheader"
        aria-sort={ariaSortFor("name", currentSort)}
      >
        <SortableColumnHeader
          column="name"
          label={t("components.col.name")}
          currentSort={currentSort}
          onSort={onSortChange}
          testId="components-sort-header-name"
          className={HEADER_LABEL_CASE}
        />
      </span>
      {visibleColumns.has("type") ? (
        <span
          className="w-24"
          role="columnheader"
          data-testid="components-header-cell-type"
        >
          {t("components.col.type")}
        </span>
      ) : null}
      <span className="w-28 text-right" role="columnheader">
        {t("components.col.version")}
      </span>
      {visibleColumns.has("license") ? (
        <span
          className="w-32"
          role="columnheader"
          aria-sort={ariaSortFor("license", currentSort)}
          data-testid="components-header-cell-license"
        >
          <SortableColumnHeader
            column="license"
            label={t("components.col.license")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="components-sort-header-license"
            className={HEADER_LABEL_CASE}
          />
        </span>
      ) : null}
      {visibleColumns.has("policy") ? (
        <span
          className="w-24"
          role="columnheader"
          data-testid="components-header-cell-policy"
        >
          {t("components.col.policy")}
        </span>
      ) : null}
      {visibleColumns.has("usage") ? (
        <span
          className="w-24"
          role="columnheader"
          data-testid="components-header-cell-usage"
        >
          {t("components.col.usage")}
        </span>
      ) : null}
      {visibleColumns.has("malicious") ? (
        <span
          className="w-20"
          role="columnheader"
          data-testid="components-header-cell-malicious"
        >
          {t("components.col.malicious")}
        </span>
      ) : null}
      {visibleColumns.has("eol") ? (
        <span
          className="w-16"
          role="columnheader"
          data-testid="components-header-cell-eol"
        >
          {t("components.col.eol")}
        </span>
      ) : null}
      {visibleColumns.has("currency") ? (
        <span
          className="w-20"
          role="columnheader"
          data-testid="components-header-cell-currency"
        >
          {t("components.col.currency")}
        </span>
      ) : null}
      {visibleColumns.has("severity") ? (
        <span
          className="w-24"
          role="columnheader"
          aria-sort={ariaSortFor("severity", currentSort)}
          data-testid="components-header-cell-severity"
        >
          <SortableColumnHeader
            column="severity"
            label={t("components.col.severity")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="components-sort-header-severity"
            className={HEADER_LABEL_CASE}
          />
        </span>
      ) : null}
      {visibleColumns.has("vulns") ? (
        <span
          className="w-12 text-right"
          role="columnheader"
          data-testid="components-header-cell-vulns"
        >
          {t("components.col.vulns")}
        </span>
      ) : null}
    </div>
  );
}


interface ComponentRowProps {
  component: ComponentSummary;
  rowIndex: number;
  /** M-22 — needed to build the CVEs-count deep-link into the Vulns tab. */
  projectId: string;
  /** W9 #52 — column ids the row should render. */
  visibleColumns: Set<string>;
  onSelect: () => void;
}

function ComponentRow({
  component,
  rowIndex,
  projectId,
  visibleColumns,
  onSelect,
}: ComponentRowProps) {
  const { t } = useTranslation("project_detail");
  // M-22 — the row used to be a single <button>, but the CVEs-count cell is
  // now a <Link> and nesting an anchor inside a button is invalid DOM. The
  // structure mirrors VulnerabilityRow (checkbox precedent): a non-interactive
  // row container, one inner "open" button covering the read-only cells, and
  // the count link as a sibling so both stay independently keyboard-reachable.
  return (
    <div
      data-testid="component-row"
      data-component-id={component.id}
      data-row-index={rowIndex}
      // G0-5 backlog — a real row. `aria-rowindex` counts the header, so the
      // first data row is 2, and it indexes the whole result set rather than
      // the rendered window. The click moved here from the button that used to
      // wrap most of the cells: a `row` owns `cell`s, and that button was not
      // one. The keyboard path is the name cell's button now.
      role="row"
      aria-rowindex={rowIndex + 2}
      onClick={onSelect}
      className={cn(
        // W11-C polish — Vercel deployments-1 row tone: bg-card surface,
        // accent hover via Linear motion tokens, softer /60 border, px-6
        // gutter aligned to the header / toolbar / distribution cards.
        // 40 px row height stays unchanged (compact identity).
        "flex w-full items-center gap-3 border-b border-border/60 bg-card px-6 text-left text-sm",
        "transition-colors duration-fast ease-out-soft hover:bg-accent",
      )}
      style={{ height: "var(--table-row)" }}
    >
      <span
        className="flex min-w-[120px] flex-1 items-center gap-2 overflow-hidden"
        role="cell"
      >
        {/* G0-5 — the keyboard path into the drawer, one control in the
            identifier cell instead of a button wrapping nine of them. */}
        <button
          type="button"
          data-testid="component-row-open"
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
          title={component.name}
          className="max-w-[28rem] shrink-0 truncate rounded-sm font-medium hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1"
        >
          {component.name}
        </button>
        {component.purl ? (
          <span
            className="min-w-0 truncate font-mono text-xs text-muted-foreground"
            title={component.purl}
          >
            {component.purl}
          </span>
        ) : null}
      </span>
      {visibleColumns.has("type") ? (
        <span className="w-24" role="cell" data-testid="component-row-cell-type">
          <DependencyTypeBadge
            direct={component.direct}
            depth={component.depth}
          />
        </span>
      ) : null}
      <span
        className="w-28 truncate text-right font-mono text-xs"
        role="cell"
        title={component.version}
      >
        {component.version}
      </span>
      {/* LICENSE is the SPDX identifier on its own — the policy category lives
          in the next cell so the row stays single-line. `language-mono` styling
          keeps SPDX expressions (`(MIT OR Apache-2.0)`) readable.
          W9 #52 — optional cells (license, policy, usage, severity, vulns)
          are gated on `visibleColumns`. */}
      {visibleColumns.has("license") ? (
        <span
          className={cn(
            "w-32 truncate font-mono text-xs",
            component.license ? "text-foreground" : "text-muted-foreground",
          )}
          role="cell"
          data-testid="component-row-license-spdx"
          data-license-spdx={component.license ?? ""}
          title={component.license ?? t("components.license.unknown_dash")}
        >
          {component.license ?? t("components.license.unknown_dash")}
        </span>
      ) : null}
      {visibleColumns.has("policy") ? (
        <span className="w-24" role="cell" data-testid="component-row-cell-policy">
          <LicenseCategoryBadge category={component.license_category} />
        </span>
      ) : null}
      {visibleColumns.has("usage") ? (
        <span className="w-24" role="cell" data-testid="component-row-cell-usage">
          <DependencyScopeBadge scope={component.dependency_scope} />
        </span>
      ) : null}
      {visibleColumns.has("malicious") ? (
        <span
          className="w-20"
          role="cell"
          data-testid="component-row-cell-malicious"
        >
          <MaliciousBadge
            maliciousState={component.malicious_state}
            maliciousId={component.malicious_id}
            maliciousSource={component.malicious_source}
          />
        </span>
      ) : null}
      {visibleColumns.has("eol") ? (
        <span className="w-16" role="cell" data-testid="component-row-cell-eol">
          <EolBadge
            eolState={component.eol_state}
            eolDate={component.eol_date}
          />
        </span>
      ) : null}
      {visibleColumns.has("currency") ? (
        <span className="w-20" role="cell" data-testid="component-row-cell-currency">
          <CurrencyBadge
            currencyState={component.currency_state}
            currencyLatest={component.currency_latest}
          />
        </span>
      ) : null}
      {visibleColumns.has("severity") ? (
        <span className="w-24" role="cell" data-testid="component-row-cell-severity">
          <SeverityBadge severity={component.severity_max} />
        </span>
      ) : null}
      {/* M-22 — the CVEs count deep-links into the Vulnerabilities tab
          pre-filtered on this component's name (backend search matches
          component names). It sits OUTSIDE the open-button so the anchor is
          valid DOM; stopPropagation keeps a click from also bubbling into
          any ancestor handlers. Zero counts stay plain text — there is
          nothing to filter to. */}
      {visibleColumns.has("vulns") ? (
        <span
          className="w-12 text-right font-mono text-xs tabular-nums"
          role="cell"
          data-testid="component-row-vuln-count"
        >
          {component.vulnerability_count > 0 ? (
            <Link
              to={`/projects/${projectId}?tab=vulnerabilities&search=${encodeURIComponent(component.name)}`}
              onClick={(e) => e.stopPropagation()}
              data-testid="component-row-vuln-link"
              aria-label={t("components.vulns_link_aria", {
                count: component.vulnerability_count,
                name: component.name,
              })}
              className="underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {component.vulnerability_count}
            </Link>
          ) : (
            component.vulnerability_count
          )}
        </span>
      ) : null}
    </div>
  );
}
