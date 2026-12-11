// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * ScanCancelButton — user-facing "Cancel scan" affordance (PR-A3).
 *
 * Reusable across the scan progress drawer (`ScanProgress`) and the global
 * scan-queue rows (`ScansPage`). Encapsulates:
 *
 *   - A guard: only renders when the scan is `queued` or `running`. Terminal
 *     scans have nothing to cancel.
 *   - An inline confirm strip (no shadcn `AlertDialog` is in the tree — the
 *     portal uses the PR #13 inline-confirm pattern, mirrored from
 *     `AdminScanDrawer`).
 *   - The `useCancelScan` mutation + a local toast for the failure modes
 *     (409 already-terminal, 404 not-found, 403 forbidden) keyed by a stable
 *     `data-toast-key` for e2e assertions.
 *
 * Accessibility:
 *   - The trigger and confirm controls are real `<button>`s with explicit
 *     `aria-label`s.
 *   - The confirm strip is `role="alertdialog"` + `aria-live="polite"` so a
 *     screen reader announces the destructive prompt.
 *   - Color is never the only signal: the destructive button carries a label
 *     and a `<XCircle>` icon.
 */
import {
  XCircleIcon,
} from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Spinner } from "@/components/primer/Spinner";
import { Button } from "@/components/primer/Button";
import { useToast } from "@/components/primer/toast";
import { useCancelScan } from "@/features/scans/useCancelScan";
import {
  scanCancelErrorKey,
  scanCancelErrorToken,
} from "@/features/scans/scanErrorMessage";
import { isScanCancellable } from "@/features/scans/scanCancellable";
import { cn } from "@/lib/utils";
import type { ScanStatus } from "@/lib/projectsApi";

export interface ScanCancelButtonProps {
  scanId: string;
  /** Current scan status — the trigger only shows for queued/running. */
  status: ScanStatus;
  /** Fired after the backend confirms the cancellation (status flips). */
  onCancelled?: () => void;
  /** `sm` (default) for table rows, `default` for the drawer footer. */
  size?: "sm" | "default";
  className?: string;
}


export function ScanCancelButton({
  scanId,
  status,
  onCancelled,
  size = "sm",
  className,
}: ScanCancelButtonProps) {
  const { t } = useTranslation("scans");
  const cancel = useCancelScan();
  const [confirming, setConfirming] = useState(false);
  const { toast } = useToast();

  function notify(text: string, token: string) {
    toast(text, { tone: "error", key: token, testId: "scan-cancel-toast" });
  }

  async function handleConfirm() {
    try {
      await cancel.mutateAsync({ scanId });
      setConfirming(false);
      onCancelled?.();
    } catch (err) {
      // 409 here is benign — the scan finished between render and click. We
      // still surface it so the user knows their click did not "stick".
      notify(t(scanCancelErrorKey(err)), scanCancelErrorToken(err));
      setConfirming(false);
    }
  }

  if (!isScanCancellable(status)) return null;

  return (
    <>
      {confirming ? (
        <div
          className={cn(
            "flex flex-col gap-2 rounded-md border border-risk-high/40 bg-risk-high/10 px-3 py-2 text-sm",
            className,
          )}
          data-testid="scan-cancel-confirm"
          role="alertdialog"
          aria-live="polite"
          aria-label={t("cancel.confirm.title")}
        >
          <p className="text-foreground">{t("cancel.confirm.message")}</p>
          <div className="flex justify-end gap-2">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setConfirming(false)}
              disabled={cancel.isPending}
              data-testid="scan-cancel-dismiss"
            >
              {t("cancel.confirm.dismiss")}
            </Button>
            <Button
              size="sm"
              variant="destructive"
              onClick={handleConfirm}
              disabled={cancel.isPending}
              data-testid="scan-cancel-confirm-ok"
              aria-label={t("cancel.confirm.confirm")}
            >
              {cancel.isPending ? (
                <Spinner size="small" />
              ) : null}
              {t("cancel.confirm.confirm")}
            </Button>
          </div>
        </div>
      ) : (
        <Button
          size={size}
          variant="outline"
          onClick={() => setConfirming(true)}
          data-testid="scan-cancel-button"
          data-scan-id={scanId}
          aria-label={t("cancel.action")}
          className={cn(
            // W11-F polish — the cancel CTA already inherits Button's
            // transition-all duration-fast ease-out-soft; the override here
            // only swaps colour tokens, which now follow the same timing.
            // W11-H a11y — `text-risk-high` (#ea580c) on the hover tint
            // measured 3.0 ~ 3.6:1 (below WCAG AA 4.5:1 for body text), so
            // the text is a deeper shade of the same orange. G0-7 named that
            // shade `--risk-high-foreground` and made the hover tint actually
            // paint; the pair measures 6.21:1. Border keeps `risk-high` so
            // the warning identity stays intact.
            "gap-1 border-risk-high/40 text-risk-high-foreground hover:bg-risk-high/10",
            className,
          )}
        >
          <XCircleIcon size={12} />
          {t("cancel.action")}
        </Button>
      )}
    </>
  );
}
