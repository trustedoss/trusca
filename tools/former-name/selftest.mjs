#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * former-name self-test: the check's own contract, exercised on fixtures.
 *
 * The pure functions first, then the command end to end in a scratch
 * repository, because which lines a run collects is where diff-based gates
 * have failed before (see tools/em-dash/selftest.mjs).
 *
 *   node tools/former-name/selftest.mjs
 */
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import {
  addedLines,
  allowReason,
  changelogAllows,
  findings,
  firstReleasedHeading,
  globToRegExp,
  lineAllowed,
  loadAllowlist,
  mentionsFormerName,
  parseGrep,
  readAllowlist,
  staleEntries,
} from "./lint.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

let failures = 0;

function check(name, actual, expected) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (!ok) {
    failures += 1;
    console.error(`FAIL ${name}`);
    console.error(`  expected ${JSON.stringify(expected)}`);
    console.error(`  actual   ${JSON.stringify(actual)}`);
  } else {
    console.log(`ok   ${name}`);
  }
}

// --- what counts as the former name -----------------------------------------

check("matches the name in capitals", mentionsFormerName("Upload SARIF to TRUSCA"), true);
check("matches the name in lower case", mentionsFormerName("ghcr.io/x/trusca-backend"), true);
check("matches the name in mixed case", mentionsFormerName("Welcome to Trusca"), true);
check("matches the older name", mentionsFormerName("All changes to TrustedOSS Portal"), true);
check("matches the older name across a line wrap of spaces", mentionsFormerName("TrustedOSS   Portal"), true);
check("matches the older name in lower case", mentionsFormerName("trustedoss portal docs"), true);
check("does not match the methodology name", mentionsFormerName("the Trusted OSS methodology"), false);
check("does not match TrustedOSS on its own", mentionsFormerName("vendor: TrustedOSS"), false);
check("does not match the database user", mentionsFormerName("postgresql://trustedoss:pw@db/trustedoss"), false);
check("does not match the chart directory", mentionsFormerName("charts/trustedoss/values.yaml"), false);
check("does not match the demo domain", mentionsFormerName("admin@demo.trustedoss.dev"), false);
check("does not match the URN", mentionsFormerName("urn:trustedoss:scan"), false);
check("does not match the compose project prefix", mentionsFormerName("trustedoss-portal_scan-workspace"), false);

// --- the allow marker -------------------------------------------------------

check(
  "accepts a marker with a reason",
  allowReason("x = 'trusca/v1'  # former-name-allow: HKDF info string, renaming changes keys"),
  "HKDF info string, renaming changes keys",
);
check("rejects a marker without a reason", allowReason("# former-name-allow:"), null);
check("rejects a marker with a token reason", allowReason("# former-name-allow: legacy"), null);
check(
  "strips an HTML comment terminator from the reason",
  allowReason("<!-- former-name-allow: quoting the old release name here -->"),
  "quoting the old release name here",
);

// --- globs ------------------------------------------------------------------

check("** spans directories", globToRegExp("tests/verify-specs/**").test("tests/verify-specs/a/b.md"), true);
check("* stays in one segment", globToRegExp("templates/*").test("templates/a/b.yml"), false);
check("**/ matches zero directories", globToRegExp("a/**/b.md").test("a/b.md"), true);
check("[] is a character class", globToRegExp("v0.2[0-6].*.md").test("v0.26.0.md"), true);
check("[] excludes outside the class", globToRegExp("v0.2[0-6].*.md").test("v0.27.0.md"), false);
check("{} is an alternation", globToRegExp("{a,b}.md").test("b.md"), true);
check("a dot is literal", globToRegExp("a.md").test("aXmd"), false);

// --- the allowlist ----------------------------------------------------------

const ENTRIES = loadAllowlist({
  $comment: ["ignored"],
  history: { $reason: "past release notes stay as published", globs: ["notes/v0.2[0-6].*.md"] },
  fallback: {
    $reason: "the fallback variable is still read",
    paths: ["config.py"],
    patterns: ["OLD_TRUSCA_ID"],
  },
  label: {
    $reason: "old containers carry this label",
    paths: ["config.py"],
    patterns: ["trusca\\.instance"],
  },
});

check("a new hit outside the allowlist fails", lineAllowed(ENTRIES, "app.py", "# TRUSCA does this"), false);
check("a whole-file entry allows the file", lineAllowed(ENTRIES, "notes/v0.26.0.md", "TRUSCA 0.26"), true);
check(
  "a whole-file entry does not reach a later release",
  lineAllowed(ENTRIES, "notes/v0.27.0.md", "TRUSCA 0.27"),
  false,
);
check("a pattern allows its identifier", lineAllowed(ENTRIES, "config.py", 'getenv("OLD_TRUSCA_ID")'), true);
check(
  "a pattern does not allow prose on the same line",
  lineAllowed(ENTRIES, "config.py", 'getenv("OLD_TRUSCA_ID")  # TRUSCA reads this'),
  false,
);
check(
  "two entries together can cover one line",
  lineAllowed(ENTRIES, "config.py", "OLD_TRUSCA_ID names trusca.instance"),
  true,
);
check("a pattern is scoped to its paths", lineAllowed(ENTRIES, "other.py", 'getenv("OLD_TRUSCA_ID")'), false);

check(
  "an entry without a reason is refused",
  (() => {
    try {
      loadAllowlist({ x: { paths: ["a"] } });
      return "loaded";
    } catch {
      return "refused";
    }
  })(),
  "refused",
);
check(
  "an entry without paths or globs is refused",
  (() => {
    try {
      loadAllowlist({ x: { $reason: "a reason of four words", patterns: ["trusca"] } });
      return "loaded";
    } catch {
      return "refused";
    }
  })(),
  "refused",
);

{
  const used = new Set();
  lineAllowed(ENTRIES, "config.py", 'getenv("OLD_TRUSCA_ID")', used);
  check(
    "entries, paths and patterns that allowed nothing are reported",
    staleEntries(ENTRIES, used, () => true),
    ["history: allows nothing", "label: allows nothing"],
  );
  check(
    "a listed path that does not exist is reported",
    staleEntries(ENTRIES, used, (p) => p !== "config.py").includes(
      "fallback: path config.py does not exist",
    ),
    true,
  );
}

check("the committed allowlist loads", readAllowlist().length > 0, true);

// --- CHANGELOG.md -----------------------------------------------------------

const CHANGELOG = [
  "# Changelog",
  "",
  "## [Unreleased]",
  "",
  "- Series are named `bomlens_portal_*` (was `trusca_*`).",
  "- TRUSCA is now BomLens Portal.",
  "",
  "## [0.26.0] - 2026-12-11",
  "",
  "- TRUSCA gains a static demo.",
];
const released = firstReleasedHeading(CHANGELOG);
check("finds the first released heading", released, 8);
check("a released section is history", changelogAllows(10, CHANGELOG[9], released), true);
check("[Unreleased] allows the name inside a code span", changelogAllows(5, CHANGELOG[4], released), true);
check("[Unreleased] rejects the name in prose", changelogAllows(6, CHANGELOG[5], released), false);

// --- findings over candidates -----------------------------------------------

const CANDIDATES = [
  { file: "app.py", line: 1, text: "# TRUSCA wrote this" },
  { file: "app.py", line: 3, text: 'KEY = b"trusca/v1"' },
  { file: "app.py", line: 4, text: 'KEY = b"trusca/v2"  # former-name-allow: HKDF info string kept stable' },
  { file: "app.py", line: 5, text: 'KEY = b"trusca/v3"  # former-name-allow: kept' },
  { file: "notes/v0.26.0.md", line: 1, text: "TRUSCA 0.26" },
  { file: "app.py", line: 6, text: "# BomLens Portal, Trusted OSS" },
  { file: "tools/former-name/lint.mjs", line: 1, text: "TRUSCA" },
  { file: "CHANGELOG.md", line: 6, text: CHANGELOG[5] },
  { file: "CHANGELOG.md", line: 10, text: CHANGELOG[9] },
];
const APP = ["# TRUSCA wrote this", "# former-name-allow: HKDF info string kept stable", 'KEY = b"trusca/v1"'];
const context = (c) => (c.file === "CHANGELOG.md" ? CHANGELOG : c.file === "app.py" ? APP : []);
check(
  "reports exactly the lines that break the rule",
  findings(CANDIDATES, ENTRIES, context).map((f) => `${f.file}:${f.line}`),
  ["app.py:1", "app.py:5", "CHANGELOG.md:6"],
);

// --- parsing ----------------------------------------------------------------

check("reads git grep -z output", parseGrep("a.md\x0012\x00x: TRUSCA\n"), [
  { file: "a.md", line: 12, text: "x: TRUSCA" },
]);
check(
  "reads the added lines of a diff",
  addedLines(["+++ b/a.md", "@@ -1,0 +4,2 @@", "+one", "+two", "+++ /dev/null"].join("\n")),
  [
    { file: "a.md", line: 4, text: "one" },
    { file: "a.md", line: 5, text: "two" },
  ],
);

// --- end to end -------------------------------------------------------------
// A scratch repository with this tool and an allowlist copied in. Checks that
// --base reads committed, uncommitted and untracked additions but not lines
// that were already on the base, and that --all reads the whole tree.

function scratch() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "former-name-selftest-"));
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" });
  const run = (...args) => {
    try {
      execFileSync(process.execPath, [path.join(dir, "tools/former-name/lint.mjs"), ...args], {
        cwd: dir,
        encoding: "utf8",
        stdio: "pipe",
      });
      return 0;
    } catch (err) {
      return err.status ?? 1;
    }
  };
  const write = (file, text) => {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), text);
  };
  git("init", "-q");
  git("config", "user.email", "selftest@example.com");
  git("config", "user.name", "selftest");
  write("tools/former-name/lint.mjs", fs.readFileSync(path.join(__dirname, "lint.mjs"), "utf8"));
  write(
    "tools/former-name/allowed.json",
    JSON.stringify({ notes: { $reason: "past release notes stay as published", globs: ["notes/**"] } }),
  );
  write("notes/v0.26.0.md", "TRUSCA 0.26\n");
  write("old.md", "# TRUSCA, already on the base\n");
  git("add", ".");
  git("commit", "-qm", "seed");
  git("branch", "-M", "main");
  git("checkout", "-qb", "work");
  return { dir, git, run, write };
}

{
  const s = scratch();
  try {
    check("--base passes when nothing new names it", s.run("--base", "main"), 0);
    check("--all fails on a line that was already on the base", s.run("--all"), 1);
    s.write("old.md", "# BomLens Portal\n");
    check("--all passes once the tree is clean", s.run("--all"), 0);
    s.write("new.md", "Welcome to TrustedOSS Portal\n");
    check("--base catches a file git is not tracking yet", s.run("--base", "main"), 1);
    s.git("add", "new.md");
    check("--base catches an uncommitted change", s.run("--base", "main"), 1);
    s.git("commit", "-qm", "add");
    check("--base catches a committed change", s.run("--base", "main"), 1);
    check("--all catches it too", s.run("--all"), 1);
    s.write("new.md", "Welcome to BomLens Portal\n");
    s.git("commit", "-qam", "fix");
    check("--base passes after the fix", s.run("--base", "main"), 0);
    s.write("tools/former-name/allowed.json", JSON.stringify({
      notes: { $reason: "past release notes stay as published", globs: ["notes/**"] },
      gone: { $reason: "an entry whose file was removed", paths: ["gone.md"] },
    }));
    check("--all fails on a stale allowlist entry", s.run("--all"), 1);
    check("--base fails on a base it cannot resolve", s.run("--base", "no-such-ref"), 1);
  } finally {
    fs.rmSync(s.dir, { recursive: true, force: true });
  }
}

console.log(
  failures === 0 ? "\nformer-name selftest: OK" : `\nformer-name selftest: ${failures} failure(s)`,
);
process.exit(failures === 0 ? 0 : 1);
