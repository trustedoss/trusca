// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { Input } from "@/components/primer/Input";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";
import { cn } from "@/lib/utils";

import {
  useBaselineKeys,
  useDesignateKey,
  useRevokeKey,
  type BaselineKey,
  type UploadKey,
} from "./api";
import { ReasonDialog } from "./ReasonDialog";
import { CHECK_TYPES, type CheckType } from "./vocabulary";

const DECLARATIONS = ["default_branch", "full_scope", "unfiltered"] as const;

export function BaselineKeys({
  projectId,
  keys,
  canManage,
}: {
  projectId: string;
  keys: UploadKey[];
  canManage: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const [checkType, setCheckType] = useState<CheckType>("secret_detection");
  const designations = useBaselineKeys(projectId, checkType, true);
  // `replaces: null` is a first designation; undefined is a closed dialog.
  const [designating, setDesignating] = useState<
    { replaces: BaselineKey | null } | undefined
  >(undefined);
  const [revoking, setRevoking] = useState<BaselineKey | null>(null);
  const revoke = useRevokeKey(projectId);
  const items = designations.data?.items ?? [];
  const reasonId = "devsecops-designate-blocked";
  const blocked = !canManage;

  return (
    <section
      className="space-y-3 rounded-md border bg-card p-4"
      data-testid="devsecops-baseline"
    >
      <div>
        <h3 className="text-sm font-semibold">{t("baseline.title")}</h3>
        <p className="text-xs text-muted-foreground">{t("baseline.description")}</p>
      </div>
      <SegmentedControl
        aria-label={t("table.check")}
        size="small"
        value={checkType}
        onChange={setCheckType}
        options={CHECK_TYPES.map((type) => ({
          value: type,
          label: t(`check.${type}`),
          testId: `devsecops-baseline-check-${type}`,
        }))}
      />
      {designations.isLoading ? <Skeleton className="h-10 w-full" /> : null}
      {designations.isError ? (
        <Notice tone="error">{t("load_failed")}</Notice>
      ) : null}
      {designations.data && items.length === 0 ? (
        <p className="text-sm" data-testid="devsecops-baseline-empty">
          {t("baseline.empty")}
        </p>
      ) : null}
      <ul className="space-y-2">
        {items.map((item) => (
          <li
            key={item.id}
            className="flex flex-wrap items-center gap-2 text-sm"
            data-testid="devsecops-designation"
            data-active={item.active}
          >
            <span className="font-medium">{item.key_name ?? item.api_key_id}</span>
            {item.key_prefix ? (
              <span className="font-mono text-xs">{item.key_prefix}…</span>
            ) : null}
            <StatusPill
              tone={!item.active ? "neutral" : item.valid ? "success" : "danger"}
            >
              {t(
                !item.active
                  ? "baseline.revoked"
                  : item.valid
                    ? "baseline.active"
                    : "baseline.invalid",
              )}
            </StatusPill>
            <span className="text-xs text-muted-foreground">
              <RelativeTime
                value={item.active ? item.designated_at : item.revoked_at}
                display="absolute"
              />
            </span>
            {item.declaration_note ? (
              <span className="text-xs">{item.declaration_note}</span>
            ) : null}
            {item.revoke_note ? (
              <span className="text-xs">{item.revoke_note}</span>
            ) : null}
            {item.active && canManage ? (
              <span className="ml-auto flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setDesignating({ replaces: item })}
                  data-testid="devsecops-replace-key"
                >
                  {t("baseline.replace")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setRevoking(item)}
                  data-testid="devsecops-revoke-key"
                >
                  {t("baseline.revoke")}
                </Button>
              </span>
            ) : null}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          size="sm"
          variant="outline"
          aria-disabled={blocked}
          aria-describedby={blocked ? reasonId : undefined}
          className={cn(blocked && "cursor-not-allowed opacity-60")}
          onClick={() => {
            if (!blocked) setDesignating({ replaces: null });
          }}
          data-testid="devsecops-designate-key"
        >
          {t("baseline.designate")}
        </Button>
        {blocked ? (
          <span id={reasonId} className="text-xs text-muted-foreground">
            {t("baseline.blocked_role")}
          </span>
        ) : null}
      </div>
      <p className="text-xs text-muted-foreground">{t("baseline.secret_hint")}</p>

      {designating ? (
        <DesignateDialog
          projectId={projectId}
          checkType={checkType}
          keys={keys}
          replaces={designating.replaces}
          onClose={() => setDesignating(undefined)}
        />
      ) : null}
      {revoking ? (
        <ReasonDialog
          title={t("baseline.revoke_title", {
            key: revoking.key_name ?? revoking.api_key_id,
          })}
          description={t("baseline.revoke_description")}
          confirmLabel={t("baseline.revoke")}
          submitting={revoke.isPending}
          error={revoke.error}
          onClose={() => {
            setRevoking(null);
            revoke.reset();
          }}
          onConfirm={(reason) =>
            revoke.mutate(
              { checkType, id: revoking.id, reason },
              { onSuccess: () => setRevoking(null) },
            )
          }
        />
      ) : null}
    </section>
  );
}

function DesignateDialog({
  projectId,
  checkType,
  keys,
  replaces,
  onClose,
}: {
  projectId: string;
  checkType: CheckType;
  keys: UploadKey[];
  replaces: BaselineKey | null;
  onClose: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const designate = useDesignateKey(projectId);
  const [apiKeyId, setApiKeyId] = useState("");
  const [note, setNote] = useState(replaces?.declaration_note ?? "");
  const [checked, setChecked] = useState<Record<string, boolean>>({});
  const id = useId();
  const choices = keys.filter(
    (k) => k.can_upload && k.id !== replaces?.api_key_id,
  );
  const complete = apiKeyId !== "" && DECLARATIONS.every((d) => checked[d]);
  const problem = designate.error;
  const reason =
    problem instanceof ProblemError &&
    typeof problem.problem?.reason_code === "string"
      ? problem.problem.reason_code
      : null;

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={t(replaces ? "baseline.replace_title" : "baseline.designate_title", {
        check: t(`check.${checkType}`),
      })}
      testId="devsecops-designate-dialog"
      footer={
        <>
          <Button type="button" variant="outline" onClick={onClose}>
            {t("dialog.cancel")}
          </Button>
          <Button
            type="button"
            disabled={!complete || designate.isPending}
            onClick={() =>
              designate.mutate(
                {
                  checkType,
                  api_key_id: apiKeyId,
                  declaration_note: note.trim() === "" ? null : note.trim(),
                  replaces: replaces?.id ?? null,
                },
                { onSuccess: onClose },
              )
            }
            data-testid="devsecops-designate-confirm"
          >
            {t(replaces ? "baseline.replace" : "baseline.designate")}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        <fieldset className="space-y-1">
          <legend className="font-medium">{t("baseline.pick_key")}</legend>
          {choices.length === 0 ? <p>{t("baseline.no_candidates")}</p> : null}
          {choices.map((key) => (
            <label key={key.id} className="flex items-center gap-2">
              <input
                type="radio"
                name={`${id}-key`}
                checked={apiKeyId === key.id}
                onChange={() => setApiKeyId(key.id)}
                data-testid={`devsecops-designate-option-${key.key_prefix}`}
              />
              <span>{key.name}</span>
              <span className="font-mono text-xs">{key.key_prefix}…</span>
            </label>
          ))}
        </fieldset>
        <fieldset className="space-y-1">
          <legend className="font-medium">{t("baseline.declare_legend")}</legend>
          {DECLARATIONS.map((declaration) => (
            <label key={declaration} className="flex items-start gap-2">
              <Checkbox
                checked={checked[declaration] ?? false}
                onChange={(event) =>
                  setChecked((current) => ({
                    ...current,
                    [declaration]: event.target.checked,
                  }))
                }
                data-testid={`devsecops-declare-${declaration}`}
              />
              <span>{t(`baseline.declaration.${declaration}`)}</span>
            </label>
          ))}
        </fieldset>
        <div className="space-y-1">
          <label htmlFor={`${id}-note`} className="block font-medium">
            {t("baseline.note")}
          </label>
          <Input
            id={`${id}-note`}
            value={note}
            maxLength={500}
            onChange={(event) => setNote(event.target.value)}
          />
        </div>
        <p className="text-xs text-muted-foreground">{t("baseline.secret_hint")}</p>
        {problem ? (
          <Notice tone="error">
            {reason
              ? t(`baseline.ineligible.${reason}`)
              : problemMessage(problem, t, { action: "dialog.failed" })}
          </Notice>
        ) : null}
      </div>
    </PrimerDialog>
  );
}
