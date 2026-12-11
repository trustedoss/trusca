// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * BrandLockup: the full BomLens Portal logo, mark + "BomLens Portal"
 * wordmark.
 *
 * Used where there is vertical room (the auth gateway, brand showcase).
 * Tight surfaces (the global bar) use the mark alone next to the app name.
 *
 * There is no tagline line. The old one ("Trusted SCA") spelled out the
 * previous product name, and the new name needs no expansion.
 */
import { BrandMark } from "@/components/BrandMark";
import { BrandWordmark } from "@/components/BrandWordmark";
import { cn } from "@/lib/utils";

export function BrandLockup({
  onInk = false,
}: {
  /**
   * Render for the ink surface: take the mark's on-ink tile and the bar's
   * own foreground scale. The page's `--foreground` is near-black and would
   * be invisible here, which is the same reason the global bar carries its
   * own `--topbar-*` family.
   */
  onInk?: boolean;
} = {}) {
  return (
    <div className="flex items-center gap-3.5">
      <BrandMark size={48} onInk={onInk} />
      <span
        className={cn(
          "text-3xl font-extrabold leading-none tracking-tight",
          onInk && "text-topbar-foreground",
        )}
      >
        <BrandWordmark />
      </span>
    </div>
  );
}
