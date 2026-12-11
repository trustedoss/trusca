#!/usr/bin/env node
/**
 * em-dash: keeps the em dash (U+2014) out of newly written source text.
 *
 * House style forbids it in anything we author: comments, commit messages,
 * documentation, Korean product copy. Hyphens, commas, parentheses and full
 * stops carry the same meaning without the character.
 *
 * The check is diff-based rather than a per-file ratchet, because the rule is
 * about what gets ADDED. A ratchet would need a baseline listing 1,318 files
 * and 11,271 existing occurrences, and would still say nothing about the line
 * in front of you. Comparing against the merge base says exactly the thing
 * the rule says.
 *
 * Why a script at all, for one character: self-review missed it for eight
 * consecutive units of work. A machine reads punctuation better than an
 * author re-reading their own paragraph.
 *
 * Exempt, because neither is prose:
 *   - a string whose entire value is the character, used as the "no value"
 *     placeholder in tables (e.g. "no_detail": "—")
 *   - a line carrying an `em-dash-allow: <reason>` marker, on the line or the
 *     one above it, with a reason of four words or more
 *
 * Pure Node ESM, no dependencies, same shape as tools/ko-style/lint.mjs.
 *
 * Usage:
 *   node tools/em-dash/lint.mjs                     # added lines vs origin/main
 *   node tools/em-dash/lint.mjs --base <ref>        # against another base
 *   node tools/em-dash/lint.mjs --staged            # what is about to commit
 *   node tools/em-dash/lint.mjs --files a.ts b.py   # whole files, every line
 *   node tools/em-dash/lint.mjs --all               # repo-wide census (advisory)
 */
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
/**
 * The repository being checked, taken from the working directory rather than
 * from where this file happens to live.
 *
 * Both give the same answer in every real run, since the tool is invoked from
 * the repository it belongs to. The difference is that the script-relative
 * form cannot be pointed at anything else, which meant the collection logic
 * had no end-to-end test at all, and that is precisely where the untracked
 * file hole was. Falling back keeps it working if git is unavailable.
 */
export const REPO_ROOT = (() => {
  try {
    return execFileSync("git", ["rev-parse", "--show-toplevel"], {
      encoding: "utf8",
    }).trim();
  } catch {
    return path.resolve(__dirname, "..", "..");
  }
})();

export const EM_DASH = "—";

/**
 * Extensions whose contents we author as prose: code (comments), config
 * (comments), and the locale catalogues (product copy). Lock files, snapshots
 * and generated output are not in the list because nobody writes a sentence
 * in them.
 */
const WATCHED = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".py", ".sh", ".sql",
  ".yml", ".yaml", ".json", ".css", ".html",
  ".md", ".mdx",
]);

/** Paths that are someone else's text, or ours but frozen deliberately. */
const SKIP_PREFIXES = [
  "apps/frontend/tests/visual/visual.spec.ts-snapshots/",
  "docs-site/i18n/",
  "THIRD_PARTY_NOTICES",
  // Generated dumps of the live FastAPI schema (scripts/dump_openapi.py,
  // apps/backend/tests/unit/test_openapi_contract.py's REGEN_ mode). Every
  // line moves whenever the schema is regenerated regardless of what
  // changed, so the diff surfaces every em dash already sitting in a route
  // docstring anywhere in the API, not anything newly written here.
  "docs-site/static/openapi.json",
  "apps/backend/tests/unit/openapi_endpoints.json",
  // Same reasoning, one step removed: tools/postman derives this from the
  // OpenAPI spec above, so it inherits the same route docstrings verbatim.
  "docs-site/static/postman/bomlens-portal.postman_collection.json",
  // This tool. Its subject IS the character: the regexes match it, the
  // fixtures quote it, and the documentation shows what a placeholder looks
  // like. Sixteen allow-markers would say the same thing less clearly. The
  // trade is that prose inside this directory is unchecked, which is the
  // narrowest blind spot available and the one every self-referential linter
  // in this repository accepts.
  "tools/em-dash/",
  // Recorded scanner output. These are byte-for-byte what Trivy produced, and
  // the em dashes are inside CVE descriptions written by the advisory authors.
  // Editing them would make the file no longer a recording, which is the one
  // property it exists to have (see the directory's PROVENANCE.md).
  //
  // The reports only. That directory's PROVENANCE.md is prose somebody here
  // wrote, so it stays checked; skipping the whole directory would exempt it
  // along with them.
  "apps/backend/tests/fixtures/trivy/alpine-",
  "apps/backend/tests/fixtures/trivy/centos7-",
  "apps/backend/tests/fixtures/trivy/db-metadata-",
  "apps/backend/tests/fixtures/trivy/debian-",
  "apps/backend/tests/fixtures/trivy/hugo-",
  "apps/backend/tests/fixtures/trivy/npm-",
  "apps/backend/tests/fixtures/trivy/pip-",
  "apps/backend/tests/fixtures/trivy/rocky-",
  // Recorded BomLens engine output, same reasoning: the SBOMs repeat the
  // scanned fixture's own package.json description verbatim. The case
  // directories only; the PROVENANCE.md beside them stays checked.
  "apps/backend/tests/fixtures/bomlens/image-",
  "apps/backend/tests/fixtures/bomlens/source-",
];

export function isWatched(file) {
  if (SKIP_PREFIXES.some((p) => file.startsWith(p) || file.includes(`/${p}`))) {
    return false;
  }
  return WATCHED.has(path.extname(file));
}

/**
 * A value that is nothing but the character, with optional surrounding
 * quotes, is a placeholder glyph rather than punctuation inside a sentence.
 * `"no_error": "—"` is the shape; `"a — b"` is not.
 */
export function isPlaceholderOnly(line) {
  const stripped = line.trim();
  // JSON / JS property whose whole value is the character.
  if (/:\s*["'`]\s*—\s*["'`],?$/.test(stripped)) return true;
  // A bare quoted character on its own line (JSX prop, array member, …).
  if (/^["'`]\s*—\s*["'`],?$/.test(stripped)) return true;
  return false;
}

const ALLOW_MARKER = /em-dash-allow:\s*(.+)$/;

export function allowReason(line) {
  const match = ALLOW_MARKER.exec(line);
  if (!match) return null;
  const reason = match[1].replace(/\*\/\s*$/, "").trim();
  return reason.split(/\s+/).filter(Boolean).length >= 4 ? reason : null;
}

function git(args) {
  return execFileSync("git", args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });
}

/**
 * Refuse to run against a base the clone does not have.
 *
 * CI checks out shallow, so `origin/main` is often absent and `git diff` then
 * produces nothing. A diff-based gate that finds nothing to read reports
 * success, which is indistinguishable from a clean branch. This repository has
 * already shipped one gate that passed because it examined nothing (see the
 * ko-style step in ci.yml); the workflow fetches the base before calling this,
 * and if that ever stops working the run must fail rather than congratulate us.
 */
/** A file as it stands in the index, which is what a commit would record. */
function stagedLines(file) {
  try {
    return git(["show", `:${file}`]).split("\n");
  } catch {
    // Staged as a deletion, or a path git cannot resolve. No context to give.
    return [];
  }
}

/** Files present in the tree that git is not tracking yet. */
function untrackedFiles() {
  return git(["ls-files", "--others", "--exclude-standard", "-z"])
    .split("\0")
    .filter(Boolean);
}

function resolveMergeBase(base) {
  try {
    git(["rev-parse", "--verify", `${base}^{commit}`]);
  } catch {
    console.error(
      `em-dash: cannot resolve base ref '${base}'.\n` +
        `Refusing to report success on a diff of nothing.`,
    );
    return null;
  }
  try {
    return git(["merge-base", base, "HEAD"]).trim();
  } catch {
    // The ref resolving is not enough. A shallow clone can hold the base
    // branch and the branch under test with no commit in common, and then
    // merge-base fails even though both refs exist. Checking only the ref is
    // what this gate shipped with, and CI failed on exactly this.
    console.error(
      `em-dash: '${base}' and HEAD share no history in this clone.\n` +
        `A shallow checkout needs its history deepened first:\n` +
        `  git fetch --no-tags --unshallow origin || git fetch --no-tags --depth=200 origin\n` +
        `Refusing to report success on a diff that could not be computed.`,
    );
    return null;
  }
}

/**
 * Added lines per file, from a unified diff. Returns
 * `[{file, line, text}, …]` where `line` is the line number in the new file.
 */
export function addedLines(diff) {
  const out = [];
  let file = null;
  let lineNo = 0;
  for (const raw of diff.split("\n")) {
    if (raw.startsWith("+++ b/")) {
      file = raw.slice(6);
      continue;
    }
    if (raw.startsWith("@@")) {
      const m = /\+(\d+)/.exec(raw);
      lineNo = m ? Number(m[1]) : 0;
      continue;
    }
    if (!file) continue;
    if (raw.startsWith("+") && !raw.startsWith("+++")) {
      out.push({ file, line: lineNo, text: raw.slice(1) });
      lineNo += 1;
    } else if (!raw.startsWith("-") && !raw.startsWith("\\")) {
      lineNo += 1;
    }
  }
  return out;
}

/** Keep only the candidates that actually break the rule. */
export function findings(candidates, contextFor) {
  const out = [];
  for (const c of candidates) {
    if (!c.text.includes(EM_DASH)) continue;
    if (!isWatched(c.file)) continue;
    if (isPlaceholderOnly(c.text)) continue;
    if (allowReason(c.text)) continue;
    const above = contextFor ? contextFor(c) : null;
    if (above && allowReason(above)) continue;
    out.push(c);
  }
  return out;
}

function parseArgs(argv) {
  const opts = { mode: "diff", base: "origin/main", files: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--all") opts.mode = "all";
    else if (arg === "--staged") opts.mode = "staged";
    else if (arg === "--files") {
      opts.mode = "files";
      while (argv[i + 1] && !argv[i + 1].startsWith("--")) {
        opts.files.push(argv[(i += 1)]);
      }
    } else if (arg === "--base") opts.base = argv[(i += 1)];
  }
  return opts;
}

function readLines(file) {
  const full = path.join(REPO_ROOT, file);
  if (!fs.existsSync(full)) return [];
  return fs.readFileSync(full, "utf8").split("\n");
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.mode === "all") {
    // Census only. Prints what the repo still carries so the debt is visible
    // without blocking anything on it.
    const files = git(["ls-files", "-z"]).split("\0").filter(Boolean);
    let total = 0;
    let hitFiles = 0;
    for (const file of files) {
      if (!isWatched(file)) continue;
      const hits = readLines(file).filter(
        (l) => l.includes(EM_DASH) && !isPlaceholderOnly(l),
      ).length;
      if (hits) {
        total += hits;
        hitFiles += 1;
      }
    }
    console.log(
      `em-dash: census only, ${total} line(s) across ${hitFiles} file(s). ` +
        `Pre-existing text is not a gate; new lines are.`,
    );
    return 0;
  }

  let candidates;
  if (opts.mode === "files") {
    candidates = opts.files.flatMap((file) =>
      readLines(file).map((text, i) => ({ file, line: i + 1, text })),
    );
  } else if (opts.mode === "staged") {
    candidates = addedLines(
      git(["diff", "--cached", "--unified=0", "--no-color"]),
    );
  } else {
    // Merge base, then a two-dot diff against it, so the working tree counts.
    // `base...HEAD` reads committed history only, which means running this
    // before committing reports success on the very line you just typed. That
    // is the moment the check is most useful. (Verified by adding an em dash
    // to a comment and watching the three-dot form pass.)
    const mergeBase = resolveMergeBase(opts.base);
    if (mergeBase === null) return 1;
    candidates = addedLines(
      git(["diff", mergeBase, "--unified=0", "--no-color"]),
    );
    // Plus the files git does not know about yet. `git diff` reports nothing
    // for an untracked file, so a brand-new one passed this check right up
    // until it was committed, which is the moment the author is least likely
    // to run it again. The first new file written after this gate shipped
    // went through exactly that hole and was caught only in review.
    for (const file of untrackedFiles()) {
      if (!isWatched(file)) continue;
      readLines(file).forEach((text, i) => {
        candidates.push({ file, line: i + 1, text });
      });
    }
  }

  const hits = findings(candidates, (c) => {
    // The allow marker has to be read from the same snapshot the candidate
    // lines came from. In staged mode those come from the index, and reading
    // the working tree instead lets an unrelated marker on a line that only
    // exists on disk suppress a violation that is about to be committed, and
    // the reverse. Both were reproduced.
    const lines =
      opts.mode === "staged" ? stagedLines(c.file) : readLines(c.file);
    return lines[c.line - 2] ?? null;
  });

  if (hits.length === 0) {
    const scope =
      opts.mode === "files"
        ? `${opts.files.length} file(s)`
        : opts.mode === "staged"
          ? "staged changes"
          : `changes since ${opts.base}`;
    console.log(`em-dash: OK, no em dash added in ${scope}.`);
    return 0;
  }

  console.error(
    `em-dash: ${hits.length} line(s) use the em dash (U+2014). Use a hyphen, ` +
      `a comma, parentheses, or split the sentence.\n`,
  );
  for (const hit of hits) {
    console.error(`  ${hit.file}:${hit.line}`);
    console.error(`    ${hit.text.trim()}`);
  }
  console.error(
    `\nIf a line genuinely needs the character, put ` +
      `\`em-dash-allow: <reason of four words or more>\` on it or the line above.`,
  );
  return 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exit(main());
}
