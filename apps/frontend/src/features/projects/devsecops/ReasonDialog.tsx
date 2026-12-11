// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Textarea } from "@/components/primer/Textarea";
import { problemMessage } from "@/lib/problemMessage";

/** A confirmation that needs a written reason: applicability and revocation. */
export function ReasonDialog({
  title,
  description,
  confirmLabel,
  submitting,
  error,
  onClose,
  onConfirm,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  submitting: boolean;
  error: unknown;
  onClose: () => void;
  onConfirm: (reason: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const [reason, setReason] = useState("");
  const id = useId();
  return (
    <PrimerDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={title}
      description={description}
      testId="devsecops-reason-dialog"
      footer={
        <>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("dialog.cancel")}
          </Button>
          <Button
            type="button"
            disabled={submitting || reason.trim().length === 0}
            onClick={() => onConfirm(reason.trim())}
            data-testid="devsecops-reason-confirm"
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        <label htmlFor={id} className="block text-sm font-medium">
          {t("dialog.reason")}
        </label>
        <Textarea
          id={id}
          value={reason}
          maxLength={500}
          rows={3}
          required
          onChange={(event) => setReason(event.target.value)}
          data-testid="devsecops-reason-input"
        />
        {error ? (
          <Notice tone="error">
            {problemMessage(error, t, { action: "dialog.failed" })}
          </Notice>
        ) : null}
      </div>
    </PrimerDialog>
  );
}
