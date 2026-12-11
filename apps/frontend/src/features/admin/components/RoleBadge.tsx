// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * RoleBadge — neutral-palette badge that pairs the role label with an icon
 * so color is never the sole signal (CLAUDE.md "디자인 시스템" §accessibility).
 *
 * The admin domain has no severity — palette is neutral / blue / slate
 * instead of the risk colors.
 */
import {
  EyeIcon,
  PeopleIcon,
  PersonIcon,
  ShieldCheckIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/primer/badge";
import type { UserRole } from "@/features/admin/api/adminUsersApi";
import { cn } from "@/lib/utils";

interface RoleBadgeProps {
  role: UserRole;
  className?: string;
}

export function RoleBadge({ role, className }: RoleBadgeProps) {
  const { t } = useTranslation("admin");
  // Each grade gets its own mark: the badge pairs label with icon so colour
  // is never the sole signal, and two grades sharing an icon would undo that
  // for anyone reading the icon first.
  const Icon =
    role === "super_admin"
      ? ShieldCheckIcon
      : role === "group_admin"
        ? PeopleIcon
        : role === "viewer"
          ? EyeIcon
          : PersonIcon;
  const variantClass =
    role === "super_admin"
      ? "bg-foreground/10 text-foreground border-transparent"
      : role === "group_admin"
        ? "bg-brand-subtle text-brand border-transparent"
        : "bg-muted text-muted-foreground border-transparent";

  return (
    <Badge
      variant="outline"
      className={cn(variantClass, className)}
      data-testid="role-badge"
      data-role={role}
    >
      <Icon className="h-3 w-3" aria-hidden />
      <span>{t(`admin.users.role.${role}`)}</span>
    </Badge>
  );
}
