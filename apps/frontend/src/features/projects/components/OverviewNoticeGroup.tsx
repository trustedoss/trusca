// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { ChevronDownIcon, ChevronUpIcon } from "@primer/octicons-react";
import { Fragment, useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

interface Props {
  /** Always visible: the malicious notice, or else the most severe one. */
  primary: ReactNode[];
  /** Collapsed behind the toggle until expanded. Kept in the DOM, hidden. */
  extra: ReactNode[];
}

/**
 * The Overview attention notices as one group. The primary notices render at
 * full size; the lower-severity ones sit behind a single summary line with an
 * expand control, so three equal-weight boxes no longer push the project info
 * and the build gate off the first screen. Hidden notices stay mounted (with
 * `hidden`) so their test ids and links remain addressable.
 */
export default function OverviewNoticeGroup({ primary, extra }: Props) {
  const { t } = useTranslation("project_detail");
  const [open, setOpen] = useState(false);
  const regionId = useId();
  const total = primary.length + extra.length;
  if (total === 0) return null;

  return (
    <div
      className="flex flex-col gap-2 md:col-span-2"
      data-testid="overview-notice-group"
      data-notice-count={total}
      data-expanded={open}
    >
      {primary.map((node, i) => (
        <Fragment key={i}>{node}</Fragment>
      ))}
      {extra.length > 0 ? (
        <div className="flex items-center justify-between gap-2 text-sm">
          <span
            className="text-muted-foreground"
            data-testid="overview-notice-group-summary"
          >
            {t("overview.notice_group.summary", { count: total })}
          </span>
          <button
            type="button"
            className="inline-flex items-center gap-1 rounded-sm font-medium text-brand underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            aria-expanded={open}
            aria-controls={regionId}
            data-testid="overview-notice-group-toggle"
            onClick={() => setOpen((v) => !v)}
          >
            {open
              ? t("overview.notice_group.collapse")
              : t("overview.notice_group.expand", { count: extra.length })}
            {open ? <ChevronUpIcon size={12} /> : <ChevronDownIcon size={12} />}
          </button>
        </div>
      ) : null}
      <div
        id={regionId}
        hidden={!open}
        // `flex` would override the `hidden` attribute's display:none (Tailwind 3
        // preflight is lower specificity), so the class itself must drop out.
        className={open ? "flex flex-col gap-2" : "hidden"}
        data-testid="overview-notice-group-extra"
      >
        {extra.map((node, i) => (
          <Fragment key={i}>{node}</Fragment>
        ))}
      </div>
    </div>
  );
}
