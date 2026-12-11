// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Locale-aware elapsed-time labels. Uses Intl unit formatting (narrow), so
 * English stays "5s" / "1m 30s" and Korean reads "5초" / "1분 30초".
 */
function unit(value: number, u: "second" | "minute", lang: string): string {
  return new Intl.NumberFormat(lang, {
    style: "unit",
    unit: u,
    unitDisplay: "narrow",
  }).format(value);
}

/** Seconds only, no roll-up ("125s" in English), as the scan tables show. */
export function formatSeconds(seconds: number, lang: string): string {
  return unit(seconds, "second", lang);
}

/** Seconds below a minute, otherwise "<m> <s>". */
export function formatElapsed(seconds: number, lang: string): string {
  if (seconds < 60) return unit(seconds, "second", lang);
  return `${unit(Math.floor(seconds / 60), "minute", lang)} ${unit(seconds % 60, "second", lang)}`;
}
