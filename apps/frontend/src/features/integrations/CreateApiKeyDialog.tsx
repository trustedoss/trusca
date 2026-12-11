// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * CreateApiKeyDialog — chore C.
 *
 * shadcn `Dialog` form for issuing a new API key. The scope select is a
 * native `<select>` (no shadcn Select primitive in the tree yet); the
 * conditional team_id / project_id text fields appear only when the
 * relevant scope is selected.
 *
 * The plaintext bearer string is NOT shown here — the page lifts it into
 * `RevealApiKeyDialog` on success because the create response is the only
 * place the backend ever surfaces the raw key.
 */
import { useState } from "react";
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import {
  ProjectCombobox,
  type ProjectComboboxSelection,
} from "@/features/intake/ProjectCombobox";
import { useApiKeyScopes } from "@/features/integrations/useApiKeyScopes";
import {
  TeamCombobox,
  type TeamComboboxSelection,
} from "@/features/projects/components/TeamCombobox";
import { useAuthStore } from "@/stores/authStore";
import {
  API_KEY_PERMISSION_BREADTHS,
  type APIKeyCreatePayload,
  type APIKeyPermissionBreadth,
  type APIKeyScope,
} from "@/types/apiKey";

interface CreateApiKeyDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSubmit: (payload: APIKeyCreatePayload) => void;
  submitting: boolean;
}

export function CreateApiKeyDialog({
  open,
  onOpenChange,
  onSubmit,
  submitting,
}: CreateApiKeyDialogProps) {
  const { t } = useTranslation("integrations");
  // L-16 / #136: the backend gates each scope separately, so mirror it scope
  // by scope rather than rendering an option the caller is certain to be
  // refused. `allowedScopes` is never empty here (the page hides the entry
  // point when it is), and its first entry is the default selection, so the
  // selected value is always an option that is actually rendered.
  const { allowedScopes } = useApiKeyScopes();
  const defaultScope = allowedScopes[0] ?? "project";
  const [name, setName] = useState("");
  const [scope, setScope] = useState<APIKeyScope>(defaultScope);
  // The picked team / project. The form asks for a name, not a UUID; only the
  // id leaves this component.
  const [team, setTeam] = useState<TeamComboboxSelection | null>(null);
  const [project, setProject] = useState<ProjectComboboxSelection | null>(null);
  const teamId = team?.id ?? "";
  const projectId = project?.id ?? "";
  const userTeams = useAuthStore((state) => state.user?.teams) ?? [];
  // "" → never expires; otherwise the TTL in days. Kept as the raw <select>
  // string and parsed to a number only at submit.
  const [expiresInDays, setExpiresInDays] = useState("");
  // Read-only unless the person issuing says otherwise. Most keys are handed
  // to something that reads results, and the ones that need to start a scan
  // are worth choosing deliberately.
  const [breadth, setBreadth] = useState<APIKeyPermissionBreadth>("read_only");
  const [error, setError] = useState<string | null>(null);

  function reset() {
    setName("");
    setScope(defaultScope);
    setTeam(null);
    setProject(null);
    setExpiresInDays("");
    // Back to read-only with the rest. Leaving this one behind would mean a
    // form that looks blank while the field deciding whether the key can
    // change things still says read-write, which is the field to be wrong
    // about last.
    setBreadth("read_only");
    setError(null);
  }

  function handleOpenChange(next: boolean) {
    if (!next) reset();
    onOpenChange(next);
  }

  function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);

    if (!name.trim()) {
      setError(t("api_keys.errors.name_required"));
      return;
    }
    if (scope === "team" && !teamId.trim()) {
      setError(t("api_keys.errors.team_id_required"));
      return;
    }
    if (scope === "project" && !projectId.trim()) {
      setError(t("api_keys.errors.project_id_required"));
      return;
    }

    onSubmit({
      name: name.trim(),
      scope,
      team_id: scope === "team" ? teamId.trim() : null,
      project_id: scope === "project" ? projectId.trim() : null,
      permission_breadth: breadth,
      expires_in_days: expiresInDays ? Number(expiresInDays) : null,
    });
  }

  return (
    <PrimerDialog
      open={open}
      onOpenChange={handleOpenChange}
      title={t("api_keys.create_dialog.title")}
      description={t("api_keys.create_dialog.description")}
      width="medium"
      testId="integrations-create-dialog"
    >
      <form
        onSubmit={handleSubmit}
        className="space-y-4"
        data-testid="integrations-create-form"
        noValidate
      >
        <div className="space-y-1.5">
          <Label htmlFor="apikey-name">
            {t("api_keys.create_dialog.name_label")}
          </Label>
          <Input
            id="apikey-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("api_keys.create_dialog.name_placeholder")}
            data-testid="integrations-create-name"
            disabled={submitting}
            autoFocus
            required
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="apikey-scope">
            {t("api_keys.create_dialog.scope_label")}
          </Label>
          <Select block
            id="apikey-scope"
            value={scope}
            onChange={(e) => setScope(e.target.value as APIKeyScope)}
            data-testid="integrations-create-scope"
            disabled={submitting}
          >
            {allowedScopes.map((value) => (
              <option key={value} value={value}>
                {t(`api_keys.scope.${value}`)}
              </option>
            ))}
          </Select>
          <p className="text-xs text-muted-foreground">
            {scope === "org"
              ? t("api_keys.create_dialog.scope_help_org")
              : scope === "team"
                ? t("api_keys.create_dialog.scope_help_team")
                : t("api_keys.create_dialog.scope_help_project")}
          </p>
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="apikey-breadth">
            {t("api_keys.create_dialog.breadth_label")}
          </Label>
          <Select block
            id="apikey-breadth"
            value={breadth}
            onChange={(e) =>
              setBreadth(e.target.value as APIKeyPermissionBreadth)
            }
            data-testid="integrations-create-breadth"
            disabled={submitting}
          >
            {API_KEY_PERMISSION_BREADTHS.map((value) => (
              <option key={value} value={value}>
                {t(`api_keys.create_dialog.breadth_option.${value}`)}
              </option>
            ))}
          </Select>
          <p className="text-xs text-muted-foreground">
            {t("api_keys.create_dialog.breadth_help")}
          </p>
        </div>

        <div className="space-y-1.5">
          <Label htmlFor="apikey-expires">
            {t("api_keys.create_dialog.expires_label")}
          </Label>
          <Select block
            id="apikey-expires"
            value={expiresInDays}
            onChange={(e) => setExpiresInDays(e.target.value)}
            data-testid="integrations-create-expires"
            disabled={submitting}
          >
            <option value="">
              {t("api_keys.create_dialog.expires_never")}
            </option>
            <option value="30">
              {t("api_keys.create_dialog.expires_preset_30")}
            </option>
            <option value="90">
              {t("api_keys.create_dialog.expires_preset_90")}
            </option>
            <option value="180">
              {t("api_keys.create_dialog.expires_preset_180")}
            </option>
            <option value="365">
              {t("api_keys.create_dialog.expires_preset_365")}
            </option>
          </Select>
          <p className="text-xs text-muted-foreground">
            {t("api_keys.create_dialog.expires_help")}
          </p>
        </div>

        {scope === "team" ? (
          <div className="space-y-1.5">
            <Label htmlFor="apikey-team-id">
              {t("api_keys.create_dialog.team_id_label")}
            </Label>
            <TeamCombobox
              teams={userTeams}
              selected={team}
              onSelect={setTeam}
              placeholder={t("api_keys.create_dialog.team_placeholder")}
              triggerId="apikey-team-id"
            />
          </div>
        ) : null}

        {scope === "project" ? (
          <div className="space-y-1.5">
            <Label htmlFor="apikey-project-id">
              {t("api_keys.create_dialog.project_id_label")}
            </Label>
            <ProjectCombobox
              selected={project}
              onSelect={setProject}
              triggerId="apikey-project-id"
            />
          </div>
        ) : null}

        {error ? (
          <p
            className="text-xs text-destructive"
            role="alert"
            aria-live="polite"
            data-testid="integrations-create-error"
          >
            {error}
          </p>
        ) : null}

        <div className="flex justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            onClick={() => handleOpenChange(false)}
            disabled={submitting}
            data-testid="integrations-create-cancel"
          >
            {t("api_keys.create_dialog.cancel")}
          </Button>
          <Button
            type="submit"
            disabled={submitting}
            data-testid="integrations-create-submit"
          >
            {submitting
              ? t("api_keys.create_dialog.submitting")
              : t("api_keys.create_dialog.submit")}
          </Button>
        </div>
      </form>
    </PrimerDialog>
  );
}
