#!/usr/bin/env node
/**
 * release-refs: keeps every reference a reader executes pointed at a tag that
 * exists.
 *
 * The repository has been recreated twice, and each recreation dropped the
 * tags that came before it. The documentation did not move with them: the CI
 * integration guides, the Compose install page and the composite action's
 * README all pinned their copy-paste examples to `v0.10.0`, a tag that no
 * longer resolves. A reader following the GitHub Actions quickstart got
 * "unable to resolve action"; the GitLab include and the `curl` install both
 * fetched a 404. Twenty-eight places, all of them the first thing an
 * evaluator runs.
 *
 * Editing those twenty-eight values fixes today and nothing else, so this
 * check exists instead: the version lives in one place, and every reference
 * to it is derived rather than remembered.
 *
 * Source of truth: the newest stable section in CHANGELOG.md. Not a git tag
 * (the tag is created after the release commit merges, so the check would be
 * unrunnable exactly when it matters) and not a constant of its own (a second
 * place to forget).
 *
 * Two kinds of reference are checked:
 *
 *   1. Tag-shaped refs into this repository, found by pattern. A raw
 *      githubusercontent URL, a `blob`/`tree` URL, a `uses:` ref into
 *      actions/, a `git checkout`. `main` and full commit SHAs are fine;
 *      an angle-bracket placeholder is fine. A `vX.Y.Z` must be the current
 *      release. Nothing else has to be registered anywhere, so a reference
 *      added next year is covered the day it is written.
 *
 *   2. Bare version literals listed in pins.json, which no pattern can tell
 *      apart from any other number: the chart version, the image tag
 *      defaults, the README badge.
 *
 * Release notes and the changelog are excluded: their tag references are
 * history, and rewriting them would be a lie.
 *
 * Pure Node ESM, no dependencies, same shape as tools/em-dash/lint.mjs.
 *
 * Usage:
 *   node tools/release-refs/lint.mjs            # report drift, exit 1 if any
 *   node tools/release-refs/lint.mjs --fix      # rewrite to the current release
 *   node tools/release-refs/lint.mjs --version  # print the release it derived
 *   node tools/release-refs/lint.mjs --release vX.Y.Z
 *       # release gate: also fail unless the changelog's newest release is
 *       # X.Y.Z and no pin is still parked in `pending`
 *
 * Why `--release` exists: on a PR the check can only ask "do all references
 * agree with the changelog?". A tag pushed without the changelog bump leaves
 * every reference agreeing on the previous release, and a pin parked in
 * `pending` is not checked at all. v0.23.0 shipped through both gaps with a
 * fresh install still pulling 0.22.0 (.env.example) or 0.12.0 (the compose
 * fallback).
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
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return path.resolve(__dirname, "..", "..");
  }
})();

/** Text files worth scanning. Anything else cannot carry a reference a reader runs. */
const SCANNED_EXTENSIONS = new Set([
  ".md",
  ".mdx",
  ".yml",
  ".yaml",
  ".json",
  ".sh",
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".py",
  ".example",
  ".template",
]);

/**
 * Refs that are correct whatever the release is.
 *
 * `main` is a living branch, a full commit SHA is immutable, and an
 * angle-bracket placeholder is prose telling the reader to substitute
 * something. Each is a deliberate choice rather than a stale value.
 */
export function isVersionAgnosticRef(ref) {
  return ref === "main" || /^[0-9a-f]{40}$/.test(ref) || /^<.+>$/.test(ref);
}

/**
 * This repository's owner/name, as a regex fragment.
 *
 * The repository moved from `trustedoss/trusca` to `bomlens/bomlens-portal`.
 * GitHub redirects the old name, so a reference written against it still
 * resolves and can still go stale; both spellings are checked.
 */
const REPO = String.raw`(?:bomlens\/bomlens-portal|trustedoss\/trusca)`;

/**
 * Reference forms a reader executes. Group `ref` is the git ref each resolves.
 *
 * Deliberately narrow: prose like "v0.10.0 removed Dependency-Track" is
 * history and must not match, so nothing here fires on a bare version.
 */
export const REF_PATTERNS = [
  // The lookahead, rather than a literal `/`, is what makes a ref at the end
  // of a line count: `BASE=https://raw.githubusercontent.com/.../v0.10.0` has
  // no trailing slash and was missed until it did.
  {
    name: "raw-url",
    re: new RegExp(
      String.raw`raw\.githubusercontent\.com\/${REPO}\/(?<ref>[^/\s'"\`)]+)(?=[/\s'"\`)]|$)`,
      "g",
    ),
  },
  {
    name: "blob-url",
    re: new RegExp(
      String.raw`github\.com\/${REPO}\/(?:blob|tree|raw)\/(?<ref>[^/\s'"\`)]+)(?=[/\s'"\`)]|$)`,
      "g",
    ),
  },
  {
    name: "action-ref",
    re: new RegExp(String.raw`${REPO}\/actions\/[A-Za-z0-9._/-]+@(?<ref>[^\s'"\`)]+)`, "g"),
  },
  { name: "git-checkout", re: /git checkout (?<ref>v\d[^\s'"`)]*)/g },
  { name: "git-clone-branch", re: /git clone [^\n]*?-b (?<ref>v\d[^\s'"`)]*)/g },
];

/**
 * The newest released version in the changelog.
 *
 * `[Unreleased]` is skipped: it is a holding area, not a release, and pointing
 * an install command at it would send readers to a tag that does not exist.
 */
export function releaseVersionFrom(changelog) {
  for (const line of changelog.split("\n")) {
    const m = /^##\s+\[(\d+\.\d+\.\d+)(-[0-9A-Za-z.-]+)?\]/.exec(line);
    // A pre-release heading is skipped: install defaults never move to a
    // release candidate, and the pins only match a plain X.Y.Z, so --fix
    // writing one would leave every pin matching nothing.
    if (m && !m[2]) return m[1];
  }
  throw new Error("CHANGELOG.md has no released `## [X.Y.Z]` section");
}

/** True for a pre-release tag such as v0.24.0-rc.1. */
export function isPrerelease(tag) {
  return /^v?\d+\.\d+\.\d+-/.test(String(tag));
}

/**
 * What stops a release tag from being published, beyond ordinary drift.
 *
 * `tag` is the tag being released, with or without the leading `v`.
 * `changelogVersion` is releaseVersionFrom()'s answer, the newest stable
 * entry. Returns one message per problem; empty means the release may
 * proceed.
 */
export function releaseGateFindings(tag, changelogVersion, pending) {
  const out = [];
  const want = String(tag).replace(/^v/, "");
  // A pre-release ships images for testing, not a new install default, so
  // the defaults stay on the newest stable release and only the pending and
  // drift checks apply.
  if (!isPrerelease(want) && want !== changelogVersion) {
    out.push(
      `tag v${want} is not the newest CHANGELOG.md release (v${changelogVersion}); ` +
        `every install default would still name v${changelogVersion}`,
    );
  }
  for (const p of pending ?? []) {
    out.push(`pin not enrolled, so nothing checks it: ${p.file} (${p.blocked_by})`);
  }
  return out;
}

function isExcluded(relPath, exclude) {
  return exclude.some((e) => (e.endsWith("/") ? relPath.startsWith(e) : relPath === e));
}

/** Every tag-shaped ref in `text` that names a release other than `version`. */
export function refFindings(text, version) {
  const want = `v${version}`;
  const out = [];
  const lines = text.split("\n");
  lines.forEach((line, i) => {
    for (const { name, re } of REF_PATTERNS) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(line)) !== null) {
        const ref = m.groups.ref;
        if (isVersionAgnosticRef(ref) || ref === want) continue;
        out.push({ line: i + 1, kind: name, found: ref, want });
      }
    }
  });
  return out;
}

/** Every pinned literal in `text` that is not `version`. */
export function pinFindings(text, version, pattern) {
  const re = new RegExp(pattern, "gm");
  const out = [];
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[1] === version) continue;
    const line = text.slice(0, m.index).split("\n").length;
    out.push({ line, kind: "pin", found: m[1], want: version });
  }
  return out;
}

/**
 * Links into this repository's `main` branch, with the path each one names.
 *
 * A `main` ref is always the right ref, so the tag check above passes it. The
 * path is the part that rots: the repository's `docs/` directory was moved out
 * of the public tree, and seven links into it (an internal decision record,
 * the old glossary, a runbook) kept rendering on the published site and in the
 * chart README while every one of them returned 404.
 */
const MAIN_PATH_RE = new RegExp(
  String.raw`(?:github\.com\/${REPO}\/(?:blob|tree|raw)|raw\.githubusercontent\.com\/${REPO})\/main\/(?<path>[^\s'"\`)#?>\]]+)`,
  "g",
);

/**
 * Every `main`-branch link in `text` whose path is not in the repository.
 *
 * `exists(path)` answers for a tracked file or a directory holding one. A path
 * carrying a placeholder (`<...>`, `${...}`, `{...}`) is prose for the reader
 * to fill in and is skipped. Trailing sentence punctuation is not part of the
 * path.
 */
export function missingPathFindings(text, exists) {
  const out = [];
  text.split("\n").forEach((line, i) => {
    MAIN_PATH_RE.lastIndex = 0;
    let m;
    while ((m = MAIN_PATH_RE.exec(line)) !== null) {
      let p = m.groups.path.replace(/[.,;:]+$/, "").replace(/\/+$/, "");
      if (/[<{$*]/.test(p) || p === "") continue;
      try {
        p = decodeURIComponent(p);
      } catch {
        // Leave a malformed escape as written; it will not match a path.
      }
      if (!exists(p)) out.push({ line: i + 1, kind: "missing-path", found: p });
    }
  });
  return out;
}

/** `exists` for missingPathFindings over the tracked tree. */
export function trackedPathSet(files) {
  const paths = new Set();
  for (const f of files) {
    paths.add(f);
    const parts = f.split("/");
    for (let i = 1; i < parts.length; i += 1) paths.add(parts.slice(0, i).join("/"));
  }
  return (p) => paths.has(p);
}

function trackedFiles() {
  return execFileSync("git", ["ls-files"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
    .split("\n")
    .filter(Boolean);
}

/**
 * Rewrite one stale ref or literal in place, leaving everything else alone.
 *
 * Scoped to the finding's own line. A whole-file replace would also rewrite
 * the same digits where they mean something else, which is how a version
 * number in a narrative sentence gets silently rewritten into a lie.
 */
function applyFix(text, finding) {
  const lines = text.split("\n");
  const i = finding.line - 1;
  if (i < 0 || i >= lines.length) return text;
  lines[i] = lines[i].split(finding.found).join(finding.want);
  return lines.join("\n");
}

function main() {
  const args = process.argv.slice(2);
  const fix = args.includes("--fix");

  // Parsed before anything else runs, so a malformed release call cannot
  // fall through to --fix or a plain drift check and exit 0.
  const releaseAt = args.indexOf("--release");
  const releaseTag = releaseAt === -1 ? null : args[releaseAt + 1];
  if (releaseAt !== -1 && (!releaseTag || releaseTag.startsWith("--"))) {
    console.error("release-refs: --release needs the tag being released (vX.Y.Z)");
    return 2;
  }

  const config = JSON.parse(
    fs.readFileSync(path.join(__dirname, "pins.json"), "utf8"),
  );
  const version = releaseVersionFrom(
    fs.readFileSync(path.join(REPO_ROOT, "CHANGELOG.md"), "utf8"),
  );

  if (args.includes("--version")) {
    console.log(version);
    return 0;
  }

  const byFile = new Map();
  const add = (file, finding) => {
    if (!byFile.has(file)) byFile.set(file, []);
    byFile.get(file).push(finding);
  };

  const files = trackedFiles();
  const exists = trackedPathSet(files);
  const missing = [];
  for (const rel of files) {
    if (!SCANNED_EXTENSIONS.has(path.extname(rel)) && !rel.endsWith(".service")) continue;
    const abs = path.join(REPO_ROOT, rel);
    let text;
    try {
      text = fs.readFileSync(abs, "utf8");
    } catch {
      continue;
    }
    // A dead link is dead in the changelog and release notes too, so the
    // path check ignores the exclusion list that the tag check needs.
    if (rel !== "tools/release-refs/selftest.mjs") {
      for (const f of missingPathFindings(text, exists)) missing.push({ rel, ...f });
    }
    if (!SCANNED_EXTENSIONS.has(path.extname(rel))) continue;
    if (isExcluded(rel, config.exclude)) continue;
    for (const f of refFindings(text, version)) add(rel, f);
  }

  if (missing.length > 0) {
    console.error(`release-refs: ${missing.length} link(s) name a path that is not in the repository\n`);
    for (const f of missing) console.error(`  ${f.rel}:${f.line}  ${f.found}`);
    console.error(
      "\nPoint each at a page that exists (usually the published docs site), or drop the link.",
    );
  }

  for (const pin of config.pins) {
    const abs = path.join(REPO_ROOT, pin.file);
    if (!fs.existsSync(abs)) {
      add(pin.file, {
        line: 0,
        kind: "pin",
        found: "(file missing)",
        want: version,
        note: pin.note,
      });
      continue;
    }
    const text = fs.readFileSync(abs, "utf8");
    const found = pinFindings(text, version, pin.pattern);
    if (found.length === 0 && !new RegExp(pin.pattern, "m").test(text)) {
      add(pin.file, {
        line: 0,
        kind: "pin",
        found: "(pattern matched nothing)",
        want: version,
        note: pin.note,
      });
      continue;
    }
    for (const f of found) add(pin.file, { ...f, note: pin.note });
  }

  if (fix) {
    // --fix rewrites tags only; a missing path needs a human to pick the
    // replacement, so it still fails the run.
    for (const [rel, findings] of byFile) {
      const abs = path.join(REPO_ROOT, rel);
      if (!fs.existsSync(abs)) continue;
      let text = fs.readFileSync(abs, "utf8");
      for (const f of findings) {
        if (f.found.startsWith("(")) continue;
        text = applyFix(text, f);
      }
      fs.writeFileSync(abs, text);
      console.log(`fixed ${rel} (${findings.length})`);
    }
    return missing.length > 0 ? 1 : 0;
  }

  // Release gate. Checked before drift so a tag that skipped the changelog
  // bump is named as such, not as a list of references that look correct.
  let gate = [];
  if (releaseTag) {
    const tag = releaseTag;
    gate = releaseGateFindings(tag, version, config.pending);
    if (gate.length > 0) {
      console.error(`release-refs: release ${tag} blocked`);
      for (const g of gate) console.error(`  ${g}`);
      console.error("");
    }
  }

  const total = [...byFile.values()].reduce((n, f) => n + f.length, 0);
  if (total === 0 && missing.length > 0) return 1;
  if (total > 0) {
    console.error(`release-refs: ${total} reference(s) do not name v${version}\n`);
    for (const [rel, findings] of byFile) {
      for (const f of findings) {
        const where = f.line ? `${rel}:${f.line}` : rel;
        const why = f.note ? `  (${f.note})` : "";
        console.error(`  ${where}  ${f.kind}  ${f.found} -> ${f.want}${why}`);
      }
    }
    console.error(`\nRun \`node tools/release-refs/lint.mjs --fix\` to update them.`);
    return 1;
  }
  if (gate.length > 0) return 1;

  console.log(`release-refs: every reference names v${version}`);
  for (const p of config.pending ?? []) {
    console.log(`  not yet enrolled: ${p.file} (${p.blocked_by})`);
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exit(main());
}
