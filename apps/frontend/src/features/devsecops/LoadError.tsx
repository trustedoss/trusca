// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { problemMessage } from "@/lib/problemMessage";

/**
 * A failed read, said as such. An empty matrix and a failed one would
 * otherwise look the same, and only one of them means nothing is wrong.
 */
export function LoadError({
  error,
  action,
  onRetry,
  testId,
}: {
  error: unknown;
  action: string;
  onRetry: () => void;
  testId: string;
}) {
  const { t } = useTranslation("devsecops");
  return (
    <Notice tone="error" data-testid={testId}>
      <span>{problemMessage(error, t, { action })}</span>{" "}
      <Button type="button" size="sm" variant="outline" onClick={onRetry} className="ml-2">
        {t("portfolio.retry")}
      </Button>
    </Notice>
  );
}
