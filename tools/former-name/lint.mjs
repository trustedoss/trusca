#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * former-name: keeps the product's former names out of the tree.
 *
 * The product was called TRUSCA up to 0.26.0, and TrustedOSS Portal before
 * that. Release 0.27.0 renamed everything a user sees and every operational
 * identifier. What is left on purpose is history (the changelog, past release
 * notes, applied migrations, recorded tool output) and the identifiers kept
 * so an upgraded installation still works (a fallback environment variable,
 * a label the reaper still reads, a storage key the browser still holds).
 * This check fails on any other occurrence, so the old name cannot drift back
 * in through a copied comment or a new example.
 *
 * Matched, case-insensitively: `trusca`, and `TrustedOSS Portal` with any
 * whitespace between the words. Not matched: `Trusted OSS`, `TrustedOSS`,
 * `trustedoss` on its own (the methodology name, the database user, the chart
 * directory, the demo domain), and `trustedoss-portal` (a compose project
 * prefix derived from the checkout directory).
 *
 * An occurrence passes when one of these holds:
 *   - allowed.json has an entry whose path list or glob covers the file and
 *     either lists no patterns (the whole file is history or a recording) or
 *     lists patterns that, removed from the line, leave no former name;
 *   - the line, or the line above it, carries
 *     `former-name-allow: <reason of four words or more>`;
 *   - the file is CHANGELOG.md and the line sits under a released version
 *     heading (`## [x.y.z]`), or the old name appears on it only inside code
 *     spans (an identifier the entry says was renamed).
 *
 * Usage:
 *   node tools/former-name/lint.mjs --all          # whole tree (what CI runs)
 *   node tools/former-name/lint.mjs                # added lines vs origin/main
 *   node tools/former-name/lint.mjs --base <ref>   # against another base
 *   node tools/former-name/lint.mjs --files a b    # whole files, every line
 *
 * `--all` also fails when an allowlist entry, path or line pattern no longer
 * allows anything: a stale exemption is a hole the next mistake walks through.
 *
 * Pure Node ESM, no dependencies, same shape as tools/em-dash/lint.mjs.
 */
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const REPO_ROOT = (() => {
  try {
    return execFileSync("git", ["rev-parse", "--show-toplevel"], {
      encoding: "utf8",
    }).trim();
  } catch {
    return path.resolve(__dirname, "..", "..");
  }
})();

/** The former names. Not global, so `test` keeps no state between calls. */
export const FORMER_NAME = /trusca|trustedoss\s+portal/i;

/** The same expression in the dialect `git grep -E` understands. */
const FORMER_NAME_GREP = "trusca|trustedoss[[:space:]]+portal";

/**
 * This tool's own directory. Its subject is the name: the expression above,
 * the allowlist patterns and the selftest fixtures all spell it. Exempting
 * the directory is the same trade tools/em-dash makes for itself.
 */
const SELF_PREFIX = "tools/former-name/";

export function mentionsFormerName(text) {
  return FORMER_NAME.test(text);
}

const ALLOW_MARKER = /former-name-allow:\s*(.+)$/;

/** The marker's reason, or null when there is no marker or the reason is a token. */
export function allowReason(line) {
  if (line == null) return null;
  const match = ALLOW_MARKER.exec(line);
  if (!match) return null;
  const reason = match[1]
    .replace(/\*\/\s*$/, "")
    .replace(/-->\s*$/, "")
    .trim();
  return reason.split(/\s+/).filter(Boolean).length >= 4 ? reason : null;
}

/**
 * Glob to RegExp. Supports `**` (any number of directories), `*` (within one
 * path segment), `?`, `[...]` and `{a,b}`. Anchored at both ends.
 */
export function globToRegExp(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i += 1) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i += 1;
        if (glob[i + 1] === "/") {
          i += 1;
          out += "(?:.*/)?";
        } else {
          out += ".*";
        }
      } else {
        out += "[^/]*";
      }
    } else if (c === "?") {
      out += "[^/]";
    } else if (c === "[") {
      const end = glob.indexOf("]", i);
      out += glob.slice(i, end + 1);
      i = end;
    } else if (c === "{") {
      const end = glob.indexOf("}", i);
      const alts = glob.slice(i + 1, end).split(",");
      out += `(?:${alts.map((a) => a.replace(/[.+^$()|\\]/g, "\\$&")).join("|")})`;
      i = end;
    } else {
      out += c.replace(/[.+^$()|\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${out}$`);
}

/**
 * Parse allowed.json into entries with compiled matchers. Every entry needs a
 * `$reason` and at least one of `paths` / `globs`; a malformed entry throws,
 * because an allowlist that silently drops an entry fails open.
 */
export function loadAllowlist(json) {
  const entries = [];
  for (const [name, raw] of Object.entries(json)) {
    if (name.startsWith("$")) continue;
    if (typeof raw.$reason !== "string" || raw.$reason.trim().split(/\s+/).length < 4) {
      throw new Error(`former-name: allowlist entry '${name}' needs a $reason`);
    }
    const paths = raw.paths ?? [];
    const globs = raw.globs ?? [];
    if (paths.length === 0 && globs.length === 0) {
      throw new Error(`former-name: allowlist entry '${name}' lists no paths or globs`);
    }
    entries.push({
      name,
      paths,
      globs: globs.map((g) => ({ glob: g, re: globToRegExp(g) })),
      patterns: (raw.patterns ?? []).map((p) => ({ pattern: p, re: new RegExp(p, "g") })),
    });
  }
  return entries;
}

export function readAllowlist(file = path.join(__dirname, "allowed.json")) {
  return loadAllowlist(JSON.parse(fs.readFileSync(file, "utf8")));
}

/**
 * Whether the allowlist covers this line.
 *
 * An entry without `patterns` covers whole files. An entry with `patterns`
 * covers occurrences, not lines: every match of every applicable pattern is
 * removed, and the line passes only if no former name is left. A line that
 * keeps a fallback identifier and also says "TRUSCA" in prose still fails.
 *
 * Records in `used` which entry, path or glob and pattern did the allowing,
 * for the stale-entry report.
 */
export function lineAllowed(entries, file, text, used = null) {
  const applicable = [];
  for (const entry of entries) {
    const key = entry.paths.includes(file)
      ? `path:${file}`
      : entry.globs.find((g) => g.re.test(file))
        ? `glob:${entry.globs.find((g) => g.re.test(file)).glob}`
        : null;
    if (key) applicable.push({ entry, key });
  }
  const whole = applicable.find((a) => a.entry.patterns.length === 0);
  if (whole) {
    if (used) used.add(whole.entry.name).add(`${whole.entry.name}|${whole.key}`);
    return true;
  }
  let residue = text;
  const contributions = [];
  for (const { entry, key } of applicable) {
    for (const p of entry.patterns) {
      p.re.lastIndex = 0;
      if (!p.re.test(residue)) continue;
      p.re.lastIndex = 0;
      residue = residue.replace(p.re, " ");
      contributions.push({ entry, key, pattern: p.pattern });
    }
  }
  if (contributions.length === 0 || mentionsFormerName(residue)) return false;
  if (used) {
    for (const c of contributions) {
      used
        .add(c.entry.name)
        .add(`${c.entry.name}|${c.key}`)
        .add(`${c.entry.name}|pattern:${c.pattern}`);
    }
  }
  return true;
}

/** Remove inline code spans (`...`) from a Markdown line. */
export function stripCodeSpans(text) {
  return text.replace(/`[^`]*`/g, "");
}

/**
 * CHANGELOG.md: the line number (1-based) of the first released version
 * heading. Everything from there down is history and stays as written.
 */
export function firstReleasedHeading(lines) {
  const i = lines.findIndex((l) => /^## \[\d+\.\d+\.\d+\]/.test(l));
  return i === -1 ? Infinity : i + 1;
}

export function changelogAllows(lineNo, text, releasedFrom) {
  if (lineNo >= releasedFrom) return true;
  return !mentionsFormerName(stripCodeSpans(text));
}

/**
 * Keep only the occurrences that break the rule.
 *
 * `candidates` are `{file, line, text}`. `context(c)` returns the file's
 * lines (for the marker on the line above and for the changelog headings).
 */
export function findings(candidates, entries, context, used = null) {
  const out = [];
  for (const c of candidates) {
    if (!mentionsFormerName(c.text)) continue;
    if (c.file.startsWith(SELF_PREFIX)) continue;
    if (allowReason(c.text)) continue;
    const lines = context ? context(c) : [];
    if (allowReason(lines[c.line - 2])) continue;
    if (c.file === "CHANGELOG.md" && changelogAllows(c.line, c.text, firstReleasedHeading(lines))) {
      continue;
    }
    if (lineAllowed(entries, c.file, c.text, used)) continue;
    out.push(c);
  }
  return out;
}

/** Allowlist keys that allowed nothing in a whole-tree run. */
export function staleEntries(entries, used, fileExists) {
  const stale = [];
  for (const entry of entries) {
    if (!used.has(entry.name)) {
      stale.push(`${entry.name}: allows nothing`);
      continue;
    }
    for (const p of entry.paths) {
      if (!fileExists(p)) stale.push(`${entry.name}: path ${p} does not exist`);
      else if (!used.has(`${entry.name}|path:${p}`)) stale.push(`${entry.name}: path ${p} allows nothing`);
    }
    for (const g of entry.globs) {
      if (!used.has(`${entry.name}|glob:${g.glob}`)) stale.push(`${entry.name}: glob ${g.glob} allows nothing`);
    }
    for (const p of entry.patterns) {
      if (!used.has(`${entry.name}|pattern:${p.pattern}`)) stale.push(`${entry.name}: pattern ${p.pattern} allows nothing`);
    }
  }
  return stale;
}

/** Added lines per file from a unified diff, as `{file, line, text}`. */
export function addedLines(diff) {
  const out = [];
  let file = null;
  let lineNo = 0;
  for (const raw of diff.split("\n")) {
    if (raw.startsWith("+++ ")) {
      file = raw.startsWith("+++ b/") ? raw.slice(6) : null;
      continue;
    }
    if (raw.startsWith("@@")) {
      const m = /\+(\d+)/.exec(raw);
      lineNo = m ? Number(m[1]) : 0;
      continue;
    }
    if (!file) continue;
    if (raw.startsWith("+")) {
      out.push({ file, line: lineNo, text: raw.slice(1) });
      lineNo += 1;
    } else if (!raw.startsWith("-") && !raw.startsWith("\\")) {
      lineNo += 1;
    }
  }
  return out;
}

/** `git grep -z -n` output to `{file, line, text}`. */
export function parseGrep(output) {
  const out = [];
  for (const record of output.split("\n")) {
    if (!record) continue;
    const [file, line, ...rest] = record.split("\0");
    out.push({ file, line: Number(line), text: rest.join("\0") });
  }
  return out;
}

function git(args, { allowExit1 = false } = {}) {
  try {
    return execFileSync("git", args, {
      cwd: REPO_ROOT,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    });
  } catch (err) {
    // git grep exits 1 when nothing matched, which is the clean result.
    if (allowExit1 && err.status === 1) return "";
    throw err;
  }
}

function resolveMergeBase(base) {
  try {
    git(["rev-parse", "--verify", `${base}^{commit}`]);
    return git(["merge-base", base, "HEAD"]).trim();
  } catch {
    console.error(
      `former-name: cannot compute a merge base with '${base}'.\n` +
        `A shallow checkout needs its history deepened first. Refusing to\n` +
        `report success on a diff that could not be computed.`,
    );
    return null;
  }
}

const fileCache = new Map();
function readLines(file) {
  if (!fileCache.has(file)) {
    const full = path.join(REPO_ROOT, file);
    fileCache.set(file, fs.existsSync(full) ? fs.readFileSync(full, "utf8").split("\n") : []);
  }
  return fileCache.get(file);
}

function isBinary(file) {
  const full = path.join(REPO_ROOT, file);
  if (!fs.existsSync(full)) return true;
  return fs.readFileSync(full).subarray(0, 8000).includes(0);
}

function parseArgs(argv) {
  const opts = { mode: "diff", base: "origin/main", files: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--all") opts.mode = "all";
    else if (arg === "--base") opts.base = argv[(i += 1)];
    else if (arg === "--files") {
      opts.mode = "files";
      while (argv[i + 1] && !argv[i + 1].startsWith("--")) opts.files.push(argv[(i += 1)]);
    }
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const entries = readAllowlist();
  const used = new Set();

  let candidates;
  if (opts.mode === "all") {
    candidates = parseGrep(
      git(["grep", "-I", "-n", "-z", "-i", "-E", FORMER_NAME_GREP], { allowExit1: true }),
    );
  } else if (opts.mode === "files") {
    candidates = opts.files.flatMap((file) =>
      readLines(file).map((text, i) => ({ file, line: i + 1, text })),
    );
  } else {
    const mergeBase = resolveMergeBase(opts.base);
    if (mergeBase === null) return 1;
    candidates = addedLines(git(["diff", mergeBase, "--unified=0", "--no-color"]));
    // git diff says nothing about a file it does not track yet.
    const untracked = git(["ls-files", "--others", "--exclude-standard", "-z"])
      .split("\0")
      .filter(Boolean);
    for (const file of untracked) {
      if (isBinary(file)) continue;
      readLines(file).forEach((text, i) => candidates.push({ file, line: i + 1, text }));
    }
  }

  const hits = findings(candidates, entries, (c) => readLines(c.file), used);
  const stale =
    opts.mode === "all"
      ? staleEntries(entries, used, (p) => fs.existsSync(path.join(REPO_ROOT, p)))
      : [];

  if (hits.length === 0 && stale.length === 0) {
    const scope =
      opts.mode === "all"
        ? "the tracked tree"
        : opts.mode === "files"
          ? `${opts.files.length} file(s)`
          : `changes since ${opts.base}`;
    console.log(`former-name: OK, no former product name in ${scope}.`);
    return 0;
  }

  if (hits.length > 0) {
    console.error(
      `former-name: ${hits.length} line(s) use the former product name. Write ` +
        `BomLens Portal, or the new identifier.\n`,
    );
    for (const hit of hits) {
      console.error(`  ${hit.file}:${hit.line}`);
      console.error(`    ${hit.text.trim().slice(0, 200)}`);
    }
    console.error(
      `\nIf the old name has to stay (a fallback, a recorded value, history), put ` +
        `\`former-name-allow: <reason of four words or more>\` on the line or the ` +
        `line above, or add an entry with a reason to tools/former-name/allowed.json.`,
    );
  }
  if (stale.length > 0) {
    console.error(`\nformer-name: ${stale.length} allowlist item(s) no longer allow anything:`);
    for (const s of stale) console.error(`  ${s}`);
    console.error(`Remove them from tools/former-name/allowed.json.`);
  }
  return 1;
}

/**
 * Run when invoked as a script. Compared by real path: on macOS the temporary
 * directory is a symlink, so the URL form of argv[1] does not equal
 * import.meta.url and a plain string comparison would skip main() and exit 0,
 * reporting success without checking anything.
 */
function invokedDirectly() {
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  process.exit(main());
}
