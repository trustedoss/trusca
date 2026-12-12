// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The ISO/IEC 18974 evidence table, shared by the organization view
 * (`/devsecops/evidence`, the dashboard summary) and the project tab's
 * evidence view. The two differ in one column: the organization counts
 * projects, a project links to its records.
 */
import { InfoIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { useEmptyColumns, type EmptyColumnRule } from "@/hooks/useEmptyColumns";
import { GateStateLabel } from "@/features/projects/devsecops/labels";

import type {
  EvidenceLink,
  EvidenceNotice,
  OrganizationDocument,
  OrganizationEvidenceItem,
  OrganizationOtherCheck,
  ProjectEvidenceItem,
  ProjectOtherCheck,
} from "./api";
import { EvidenceStateLabel } from "./labels";
import {
  EVIDENCE_LINK_TAB,
  OTHER_CHECK_CATEGORIES,
  evidenceItemKey,
} from "./vocabulary";

/**
 * The "not a certification" notice, in the language on screen. The text is
 * the API's own, so the screen and the response cannot say different things.
 */
export function EvidenceNoticeBanner({
  notice,
  compact = false,
}: {
  notice: EvidenceNotice;
  /** Small print inside a panel rather than a box above a table. */
  compact?: boolean;
}) {
  const { i18n } = useTranslation();
  const text = i18n.resolvedLanguage?.startsWith("ko") ? notice.ko : notice.en;
  if (compact) {
    return (
      <p
        role="note"
        className="text-xs text-muted-foreground"
        data-testid="evidence-notice"
        data-code={notice.code}
      >
        {text}
      </p>
    );
  }
  return (
    <div
      role="note"
      className="flex items-start gap-2 rounded-md border bg-card px-4 py-3 text-sm"
      data-testid="evidence-notice"
      data-code={notice.code}
    >
      <InfoIcon size={16} aria-hidden className="mt-0.5 shrink-0 text-muted-foreground" />
      <p>{text}</p>
    </div>
  );
}

function Documents({ documents }: { documents: OrganizationDocument[] }) {
  const { t } = useTranslation("devsecops");
  if (documents.length === 0) return null;
  return (
    <ul className="space-y-0.5">
      {documents.map((doc) => (
        <li key={`${doc.agent}:${doc.path}`} className="text-xs">
          <span className="sr-only">{t("evidence.table.agent")} </span>
          <span className="font-mono">{doc.agent}</span>
          <span className="block break-all font-mono text-muted-foreground">
            {doc.path}
          </span>
        </li>
      ))}
    </ul>
  );
}

function Links({ links }: { links: EvidenceLink[] }) {
  const { t } = useTranslation("devsecops");
  if (links.length === 0) return null;
  return (
    <ul className="space-y-0.5">
      {links.map((link) => {
        const label = t(`evidence.link.${link.kind}`, {
          check: link.check_type ? t(`check.${link.check_type}`) : "",
        });
        const tab = EVIDENCE_LINK_TAB[link.kind];
        return (
          <li key={link.href} className="text-xs" data-link-kind={link.kind}>
            {tab ? (
              <Link
                to={{ search: `?tab=${tab}` }}
                className="text-brand underline-offset-2 hover:underline focus-visible:underline"
              >
                {label}
              </Link>
            ) : (
              <span>{label}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

type Row =
  | { mode: "organization"; item: OrganizationEvidenceItem }
  | { mode: "project"; item: ProjectEvidenceItem };

const RULES: EmptyColumnRule<Row>[] = [
  {
    id: "records",
    hasValue: (row) =>
      row.mode === "organization"
        ? row.item.target_project_count != null
        : row.item.links.length > 0,
  },
  {
    id: "documents",
    hasValue: (row) => row.item.organization_documents.length > 0,
  },
];

function OrganizationRecords({ item }: { item: OrganizationEvidenceItem }) {
  const { t } = useTranslation("devsecops");
  if (item.target_project_count == null) return null;
  return (
    <span className="text-xs tabular-nums">
      {t("evidence.table.projects_recorded", {
        recorded: item.recorded_project_count ?? 0,
        total: item.target_project_count,
      })}
      {item.partial_project_count ? (
        <span className="block text-muted-foreground">
          {t("evidence.table.projects_partial", {
            count: item.partial_project_count,
          })}
        </span>
      ) : null}
    </span>
  );
}

export function EvidenceItemsTable(
  props:
    | { mode: "organization"; items: OrganizationEvidenceItem[] }
    | { mode: "project"; items: ProjectEvidenceItem[]; projectId: string },
) {
  const { t } = useTranslation("devsecops");
  const rows: Row[] =
    props.mode === "organization"
      ? props.items.map((item) => ({ mode: "organization", item }))
      : props.items.map((item) => ({ mode: "project", item }));
  const empty = useEmptyColumns(
    rows,
    RULES,
    props.mode === "project" ? props.projectId : "organization",
  );
  const showRecords = !empty.has("records");
  const showDocuments = !empty.has("documents");

  return (
    <div
      className="overflow-x-auto rounded-md border bg-card focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring"
      role="region"
      aria-label={t("evidence.table.caption")}
      tabIndex={0}
      data-testid="evidence-items-scroll"
    >
      <table className="w-full min-w-[720px] text-sm" data-testid="evidence-items">
        <caption className="sr-only">{t("evidence.table.caption")}</caption>
        <thead>
          <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
            <th scope="col" className="w-24 px-3 py-2">
              {t("evidence.table.item")}
            </th>
            <th scope="col" className="px-3 py-2">
              {t("evidence.table.requirement")}
            </th>
            <th scope="col" className="w-36 px-3 py-2">
              {t("evidence.table.state")}
            </th>
            {showRecords ? (
              <th scope="col" className="px-3 py-2" data-column="records">
                {props.mode === "organization"
                  ? t("evidence.table.projects")
                  : t("evidence.table.records")}
              </th>
            ) : null}
            {showDocuments ? (
              <th scope="col" className="px-3 py-2" data-column="documents">
                {t("evidence.table.documents")}
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={row.item.id}
              className="h-10 border-b align-top last:border-0"
              data-testid={`evidence-item-${evidenceItemKey(row.item.id)}`}
              data-state={row.item.state}
            >
              <th scope="row" className="px-3 py-2.5 text-left font-mono text-xs font-medium">
                {row.item.id}
              </th>
              <td className="px-3 py-2.5">
                {t(`evidence.item.${evidenceItemKey(row.item.id)}`, {
                  defaultValue: row.item.summary,
                })}
              </td>
              <td className="px-3 py-2">
                <EvidenceStateLabel state={row.item.state} />
              </td>
              {showRecords ? (
                <td className="px-3 py-2.5">
                  {row.mode === "organization" ? (
                    <OrganizationRecords item={row.item} />
                  ) : (
                    <Links links={row.item.links} />
                  )}
                </td>
              ) : null}
              {showDocuments ? (
                <td className="px-3 py-2.5">
                  <Documents documents={row.item.organization_documents} />
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Checks with no ISO/IEC 18974 item, in two groups that must not read as one:
 * SAST, IaC and DAST are hardening beyond the standard, while secret
 * detection has no linked item in the Trusted OSS mapping at all.
 */
export function OtherChecks(
  props:
    | { mode: "organization"; checks: OrganizationOtherCheck[] }
    | { mode: "project"; checks: ProjectOtherCheck[] },
) {
  const { t } = useTranslation("devsecops");
  return (
    <section
      aria-labelledby="evidence-other-title"
      className="rounded-md border bg-card p-4"
      data-testid="evidence-other-checks"
    >
      <h2 id="evidence-other-title" className="text-sm font-semibold">
        {t("evidence.other.title")}
      </h2>
      <p className="mt-1 text-xs text-muted-foreground">{t("evidence.other.note")}</p>
      <div className="mt-3 grid gap-4 md:grid-cols-2">
        {OTHER_CHECK_CATEGORIES.map((category) => {
          const checks = (
            props.checks as { category: string }[]
          ).filter((c) => c.category === category);
          if (checks.length === 0) return null;
          return (
            <div key={category} data-testid={`evidence-other-${category}`}>
              <h3 className="text-xs font-semibold">
                {t(`evidence.other.${category}.title`)}
              </h3>
              <p className="text-xs text-muted-foreground">
                {t(`evidence.other.${category}.note`)}
              </p>
              <ul className="mt-2 space-y-1.5">
                {props.mode === "organization"
                  ? (checks as OrganizationOtherCheck[]).map((check) => (
                      <li
                        key={check.check_type}
                        className="flex flex-wrap items-center gap-2 text-sm"
                        data-testid={`evidence-other-check-${check.check_type}`}
                      >
                        <span className="font-medium">{t(`check.${check.check_type}`)}</span>
                        <span className="text-xs tabular-nums text-muted-foreground">
                          {t("evidence.other.applied_projects", {
                            applied: check.applied_project_count,
                            total: check.project_count,
                          })}
                        </span>
                      </li>
                    ))
                  : (checks as ProjectOtherCheck[]).map((check) => (
                      <li
                        key={check.check_type}
                        className="flex flex-wrap items-center gap-2 text-sm"
                        data-testid={`evidence-other-check-${check.check_type}`}
                      >
                        <span className="font-medium">{t(`check.${check.check_type}`)}</span>
                        <GateStateLabel state={check.state} />
                      </li>
                    ))}
              </ul>
            </div>
          );
        })}
      </div>
    </section>
  );
}
