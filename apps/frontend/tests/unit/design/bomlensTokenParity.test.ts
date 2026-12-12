/**
 * BomLens Portal and BomLens share one neutral palette (2026-12).
 *
 * BomLens publishes its tokens as `docker/shared/bomlens-tokens.css`. The
 * portal keeps a byte-identical copy in `design-tokens/`, pinned to an
 * upstream commit by the sidecar `bomlens-tokens.provenance.json`, and this
 * test holds `src/index.css` to it. Two vocabularies holding the same values
 * is hardening rule 2: without a parity check each side stays green while
 * the pair drifts.
 *
 * Why a check and not an import. The shared file declares the same names the
 * portal does (`--background`, `--primary`, `--brand` ...) and some of them
 * mean something else there: `--primary` is BomLens's near-black fill, the
 * portal's is the navy CTA. Importing it would either be overridden by the
 * portal's own declarations or override them depending on order, and it
 * would ship about a hundred tokens nothing here reads. A same-name
 * reference (`--background: var(--background)`) is a cycle. So index.css
 * keeps its own declarations and this file proves the shared ones equal.
 *
 * Every token the two files both declare must be classified below, either
 * as agreeing or as a recorded gap. A re-pin that adds a colliding name, or
 * a gap that closes, fails here until someone decides what it means.
 */
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { parseDeclarations, parseRules } from "./helpers/cssRules";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.join(__dirname, "..", "..", "..");
const COPY_PATH = path.join(FRONTEND_ROOT, "design-tokens", "bomlens-tokens.css");
const SIDECAR_PATH = path.join(
  FRONTEND_ROOT,
  "design-tokens",
  "bomlens-tokens.provenance.json",
);
const PORTAL_PATH = path.join(FRONTEND_ROOT, "src", "index.css");

type Theme = "light" | "dark";
const SELECTOR: Record<Theme, string> = { light: ":root", dark: ".dark" };

// --- reading -------------------------------------------------------------

/** The declarations of the one block whose selector is exactly `selector`. */
function block(css: string, selector: string): Map<string, string> {
  const matches = parseRules(css).filter((r) => r.selector === selector);
  if (matches.length !== 1) {
    throw new Error(`expected one \`${selector}\` block, found ${matches.length}`);
  }
  const out = new Map<string, string>();
  for (const [name, value] of parseDeclarations(matches[0].body)) {
    if (name.startsWith("--")) out.set(name.slice(2), value);
  }
  return out;
}

function hslToHex(h: number, s: number, l: number): string {
  const sat = s / 100;
  const lig = l / 100;
  const k = (n: number) => (n + h / 30) % 12;
  const a = sat * Math.min(lig, 1 - lig);
  const f = (n: number) =>
    lig - a * Math.max(-1, Math.min(k(n) - 3, Math.min(9 - k(n), 1)));
  return `#${[f(0), f(8), f(4)]
    .map((x) => Math.round(255 * x).toString(16).padStart(2, "0"))
    .join("")}`;
}

/**
 * A colour as hex, from any of the three spellings the two files use: hex,
 * HSL channels (`216 28% 7%`, the shadcn base set in both files) and RGB
 * channels (`220 38 38`, BomLens's role and category families).
 */
function toHex(raw: string): string {
  const v = raw.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(v)) return v.toLowerCase();
  const hsl = v.match(/^([\d.]+)\s+([\d.]+)%\s+([\d.]+)%$/);
  if (hsl) return hslToHex(+hsl[1], +hsl[2], +hsl[3]);
  const rgb = v.match(/^(\d{1,3})\s+(\d{1,3})\s+(\d{1,3})$/);
  if (rgb) {
    return `#${[rgb[1], rgb[2], rgb[3]]
      .map((c) => Number(c).toString(16).padStart(2, "0"))
      .join("")}`;
  }
  throw new Error(`not a colour this test can read: ${raw}`);
}

const copyBytes = fs.readFileSync(COPY_PATH);
const copyCss = copyBytes.toString("utf8");
const portalCss = fs.readFileSync(PORTAL_PATH, "utf8");

const shared: Record<Theme, Map<string, string>> = {
  light: block(copyCss, SELECTOR.light),
  dark: block(copyCss, SELECTOR.dark),
};
const portal: Record<Theme, Map<string, string>> = {
  light: block(portalCss, SELECTOR.light),
  dark: block(portalCss, SELECTOR.dark),
};

/**
 * Dark inherits from `:root` for any name it does not redeclare, in both
 * files. The portal's risk fills are declared once for both themes; reading
 * dark without the fallback would call them missing.
 */
function lookup(side: Record<Theme, Map<string, string>>, theme: Theme, name: string): string {
  const value = side[theme].get(name) ?? side.light.get(name);
  if (value === undefined) throw new Error(`--${name} is not declared (${theme})`);
  return value;
}

// --- the table -----------------------------------------------------------

interface Pair {
  portal: string;
  shared: string;
  themes: readonly Theme[];
}

const BOTH = ["light", "dark"] as const;

/**
 * Tokens that must hold the same colour. The neutral set moved to BomLens's
 * values by decision (2026-12); the rest already agreed.
 */
const AGREE: readonly Pair[] = [
  ...[
    "background",
    "foreground",
    "card",
    "card-foreground",
    "popover",
    "popover-foreground",
    "muted",
    "muted-foreground",
    "border",
    "secondary",
    "secondary-foreground",
    "accent",
    "accent-foreground",
    "ring",
  ].map((name) => ({ portal: name, shared: name, themes: BOTH })),
  { portal: "destructive-foreground", shared: "destructive-foreground", themes: ["light"] },
  // Same name, same light value. Dark differs by name only; see GAPS.
  { portal: "brand", shared: "brand", themes: ["light"] },
  // The portal's --brand is the accent that also has to read as text. BomLens
  // splits that job: --brand is its fill, --brand-strong its text-capable
  // accent, and the portal's value is --brand-strong in both themes.
  { portal: "brand", shared: "brand-strong", themes: BOTH },
  // Severity, as BomLens maps it: critical danger, high severe, medium
  // attention, low low, info neutral. Emphasis is the fill, fg the text.
  { portal: "risk-critical", shared: "role-danger-emphasis", themes: ["light"] },
  { portal: "risk-high", shared: "role-severe-emphasis", themes: ["light"] },
  { portal: "risk-low", shared: "role-low-emphasis", themes: BOTH },
  { portal: "risk-info", shared: "role-neutral-emphasis", themes: ["light"] },
  { portal: "risk-critical-foreground", shared: "role-danger-fg", themes: ["light"] },
  { portal: "risk-high-foreground", shared: "role-severe-fg", themes: ["light"] },
  { portal: "risk-medium-foreground", shared: "role-attention-fg", themes: ["light"] },
  { portal: "risk-low-foreground", shared: "role-low-fg", themes: BOTH },
  // The global bar is spelled in hex (it is read as a complete colour), so
  // its tie to the neutral planes is checked here rather than by reference.
  { portal: "bar", shared: "card", themes: ["light"] },
  { portal: "bar", shared: "popover", themes: ["dark"] },
  { portal: "bar-foreground", shared: "foreground", themes: BOTH },
  { portal: "bar-muted-foreground", shared: "muted-foreground", themes: ["dark"] },
  { portal: "bar-border", shared: "border", themes: BOTH },
  { portal: "bar-accent", shared: "accent", themes: BOTH },
  { portal: "topbar", shared: "popover", themes: ["dark"] },
  { portal: "topbar-foreground", shared: "foreground", themes: ["dark"] },
  { portal: "topbar-muted-foreground", shared: "muted-foreground", themes: ["dark"] },
];

interface Gap extends Pair {
  portalHex: string;
  sharedHex: string;
  why: string;
}

/**
 * Where the portal keeps its own value, with both sides pinned. If either
 * side moves the pinned hex fails, and if they come to agree the
 * "still differs" assertion fails, so the entry has to move to AGREE.
 */
const GAPS: readonly Gap[] = [
  {
    portal: "primary", shared: "primary", themes: ["light"],
    portalHex: "#1d4ed8", sharedHex: "#18181b",
    why: "the portal's primary CTA is the navy accent; BomLens's is near-black",
  },
  {
    portal: "primary", shared: "primary", themes: ["dark"],
    portalHex: "#1d4ed8", sharedHex: "#fafafa",
    why: "the portal's CTA does not invert; BomLens's inverts to near-white",
  },
  {
    portal: "primary-foreground", shared: "primary-foreground", themes: ["light"],
    portalHex: "#ffffff", sharedHex: "#fafafa",
    why: "label on the navy fill",
  },
  {
    portal: "primary-foreground", shared: "primary-foreground", themes: ["dark"],
    portalHex: "#ffffff", sharedHex: "#18181b",
    why: "label on the navy fill",
  },
  {
    portal: "input", shared: "input", themes: ["light"],
    portalHex: "#85858e", sharedHex: "#e7e7e9",
    why: "control boundary owes 3:1 (WCAG 1.4.11); BomLens uses the divider colour",
  },
  {
    portal: "input", shared: "input", themes: ["dark"],
    portalHex: "#566b8f", sharedHex: "#3b3b40",
    why: "control boundary owes 3:1 (WCAG 1.4.11); BomLens uses the divider colour",
  },
  {
    portal: "destructive", shared: "destructive", themes: ["light"],
    portalHex: "#dc2626", sharedHex: "#dc2828",
    why: "the portal writes 50.6% so the fill is exactly --risk-critical; 51% renders #dc2828",
  },
  {
    portal: "destructive", shared: "destructive", themes: ["dark"],
    portalHex: "#f87171", sharedHex: "#dc2828",
    why: "the portal lightens it in dark so error text clears AA on a dark card",
  },
  {
    portal: "destructive-foreground", shared: "destructive-foreground", themes: ["dark"],
    portalHex: "#0d1117", sharedHex: "#fafafa",
    why: "a dark label on the portal's light red dark-theme fill",
  },
  {
    portal: "brand", shared: "brand", themes: ["dark"],
    portalHex: "#60a5fa", sharedHex: "#1d4ed8",
    why: "portal --brand is the text-capable accent (BomLens --brand-strong, in AGREE)",
  },
  {
    portal: "risk-medium", shared: "role-attention-emphasis", themes: ["light"],
    portalHex: "#ca8a04", sharedHex: "#be8103",
    why: "recorded severity hex; changes only by decision",
  },
  {
    portal: "risk-info-foreground", shared: "role-neutral-fg", themes: ["light"],
    portalHex: "#52525b", sharedHex: "#3f3f46",
    why: "Info text shade",
  },
  // Dark: the portal's severity fills are theme-independent; BomLens
  // lightens them. Low is the exception, and it agrees (AGREE).
  {
    portal: "risk-critical", shared: "role-danger-emphasis", themes: ["dark"],
    portalHex: "#dc2626", sharedHex: "#f87171",
    why: "portal severity fills do not change with the theme",
  },
  {
    portal: "risk-high", shared: "role-severe-emphasis", themes: ["dark"],
    portalHex: "#ea580c", sharedHex: "#fb923c",
    why: "portal severity fills do not change with the theme",
  },
  {
    portal: "risk-medium", shared: "role-attention-emphasis", themes: ["dark"],
    portalHex: "#ca8a04", sharedHex: "#cdaa46",
    why: "portal severity fills do not change with the theme",
  },
  {
    portal: "risk-info", shared: "role-neutral-emphasis", themes: ["dark"],
    portalHex: "#71717a", sharedHex: "#a1a1aa",
    why: "portal severity fills do not change with the theme",
  },
  {
    portal: "risk-critical-foreground", shared: "role-danger-fg", themes: ["dark"],
    portalHex: "#f87171", sharedHex: "#fca5a5",
    why: "dark severity text shade",
  },
  {
    portal: "risk-high-foreground", shared: "role-severe-fg", themes: ["dark"],
    portalHex: "#fb923c", sharedHex: "#fdba74",
    why: "dark severity text shade",
  },
  {
    portal: "risk-medium-foreground", shared: "role-attention-fg", themes: ["dark"],
    portalHex: "#facc15", sharedHex: "#e8c86e",
    why: "dark severity text shade",
  },
  {
    portal: "risk-info-foreground", shared: "role-neutral-fg", themes: ["dark"],
    portalHex: "#a1a1aa", sharedHex: "#d4d4d8",
    why: "dark severity text shade",
  },
];

const cases = <T extends Pair>(rows: readonly T[]) =>
  rows.flatMap((row) => row.themes.map((theme) => ({ ...row, theme })));

// --- tests ---------------------------------------------------------------

describe("pinned copy of the BomLens tokens", () => {
  const sidecar = JSON.parse(fs.readFileSync(SIDECAR_PATH, "utf8")) as Record<string, unknown>;

  it("names where the copy came from", () => {
    expect(sidecar.repository).toBe("https://github.com/sktelecom/bomlens");
    expect(sidecar.path).toBe("docker/shared/bomlens-tokens.css");
    expect(sidecar.commit).toMatch(/^[0-9a-f]{40}$/);
  });

  it("is the file the sidecar pinned, byte for byte", () => {
    // An edit to the copy without a re-pin fails here. Hashing the bytes as
    // read, not a normalised string, so a line-ending change fails too.
    const actual = createHash("sha256").update(copyBytes).digest("hex");
    expect(actual).toBe(sidecar.sha256);
  });

  it("keeps upstream's copyright and licence lines", () => {
    // The copy carries its own attribution; that is why it is not edited.
    expect(copyCss.startsWith("/* Copyright 2026 SK Telecom Co., Ltd. */\n")).toBe(true);
    expect(copyCss).toContain("/* SPDX-License-Identifier: Apache-2.0 */");
  });
});

describe("index.css agrees with the shared tokens", () => {
  it.each(cases(AGREE))(
    "--$portal equals BomLens --$shared ($theme)",
    ({ portal: p, shared: s, theme }) => {
      expect(toHex(lookup(portal, theme, p))).toBe(toHex(lookup(shared, theme, s)));
    },
  );

  it("writes the shared HSL tokens with BomLens's exact channels", () => {
    // Equal hex can hide different channels (51% and 50.6% are one rounding
    // apart in some hues). Where both files use HSL for the same name, the
    // text itself must match, so a re-pin diff reads as a value change.
    for (const { portal: p, shared: s, theme } of cases(AGREE)) {
      const a = lookup(portal, theme, p);
      const b = lookup(shared, theme, s);
      if (p === s && a.includes("%") && b.includes("%")) {
        expect(`${theme} --${p}: ${a}`).toBe(`${theme} --${p}: ${b}`);
      }
    }
  });
});

describe("recorded gaps from the shared tokens", () => {
  it.each(cases(GAPS))(
    "--$portal keeps the portal value against BomLens --$shared ($theme)",
    ({ portal: p, shared: s, theme, portalHex, sharedHex }) => {
      const mine = toHex(lookup(portal, theme, p));
      const theirs = toHex(lookup(shared, theme, s));
      expect({ portal: mine, shared: theirs }).toEqual({
        portal: portalHex,
        shared: sharedHex,
      });
      expect(mine).not.toBe(theirs);
    },
  );
});

describe("every token both files declare is classified", () => {
  it.each(BOTH)("no unreviewed name collision (%s)", (theme) => {
    // Names declared in both files for this theme (dark falling back to
    // :root on each side). Each must appear in AGREE or GAPS under the same
    // name, so a re-pin that adds `--sidebar` or `--overlay` upstream is a
    // decision, not a silent difference.
    const names = (side: Record<Theme, Map<string, string>>) =>
      new Set(theme === "light" ? side.light.keys() : [...side.light.keys(), ...side.dark.keys()]);
    const portalNames = names(portal);
    const colliding = [...names(shared)].filter((n) => portalNames.has(n));
    const classified = new Set(
      [...cases(AGREE), ...cases(GAPS)]
        .filter((c) => c.theme === theme && c.portal === c.shared)
        .map((c) => c.portal),
    );
    expect(colliding.sort()).toEqual([...classified].sort());
  });

  it("reads the files it claims to", () => {
    // Vacuous-pass guard: the collision check above is only meaningful if
    // both blocks were found and are non-trivial.
    for (const theme of BOTH) {
      expect(shared[theme].size).toBeGreaterThan(50);
      expect(portal[theme].size).toBeGreaterThan(30);
    }
  });
});
