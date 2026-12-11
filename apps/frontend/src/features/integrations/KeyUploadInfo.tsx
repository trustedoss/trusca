// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { useKeyRejections } from "@/features/projects/devsecops/api";
import type { APIKeyBaselineDesignation, APIKeyListItem } from "@/types/apiKey";

export function BaselineList({
  designations,
}: {
  designations: APIKeyBaselineDesignation[];
}) {
  const { t } = useTranslation("devsecops");
  return (
    <ul>
      {designations.map((d) => (
        <li key={`${d.project_id}-${d.check_type}`}>
          <Link
            to={`/projects/${d.project_id}?tab=devsecops&view=ci`}
            className="underline"
          >
            {d.project_name}
          </Link>{" "}
          {t(`check.${d.check_type}`)}
        </li>
      ))}
    </ul>
  );
}

/** Under a key's name: where it is a baseline key, and uploads it lost. */
export function KeyUploadInfo({ apiKey }: { apiKey: APIKeyListItem }) {
  const { t } = useTranslation("integrations");
  const [open, setOpen] = useState(false);
  const rejections = useKeyRejections(apiKey.id, apiKey.revoked_at == null);
  const designations = apiKey.baseline_designations ?? [];
  const total = rejections.data?.total ?? 0;

  if (designations.length === 0 && total === 0) return null;
  return (
    <div className="whitespace-normal py-1 text-xs text-muted-foreground">
      {designations.length > 0 ? (
        <div data-testid="integrations-key-baseline">
          {t("api_keys.baseline.designated")}
          <BaselineList designations={designations} />
        </div>
      ) : null}
      {total > 0 ? (
        <>
          <button
            type="button"
            className="text-left underline"
            aria-expanded={open}
            onClick={() => setOpen((value) => !value)}
            data-testid="integrations-key-rejections"
          >
            {t("api_keys.baseline.rejected", { count: total })}
          </button>
          {open ? (
            <ul data-testid="integrations-key-rejection-list">
              {rejections.data?.items.map((item) => (
                <li key={`${item.status_code}-${item.problem_type}`}>
                  {t("api_keys.baseline.reason", {
                    status: item.status_code,
                    type: item.problem_type.split("/").pop(),
                    count: item.count,
                  })}
                </li>
              ))}
            </ul>
          ) : null}
        </>
      ) : null}
    </div>
  );
}
