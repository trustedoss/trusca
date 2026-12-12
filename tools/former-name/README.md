# former-name

Keeps the product's former names out of the tree.

```bash
node tools/former-name/lint.mjs --all              # whole tracked tree (what CI runs)
node tools/former-name/lint.mjs                    # lines added since origin/main
node tools/former-name/lint.mjs --base <ref>       # lines added since another base
node tools/former-name/lint.mjs --files a.md b.py  # every line of the named files
node tools/former-name/selftest.mjs                # the check's own contract
```

The product was called TRUSCA up to 0.26.0, and TrustedOSS Portal before
that. Release 0.27.0 renamed what users see and the operational identifiers.
This check fails on any occurrence of either name that is not allowed below,
so the old name does not come back through a copied comment or a new example.

## What matches

Case-insensitive `trusca`, and `TrustedOSS Portal` with any whitespace between
the words. These do not match: `Trusted OSS`, `TrustedOSS` or `trustedoss` on
its own (the methodology name, the database user, the chart directory, the
URN prefix, the demo domain), and `trustedoss-portal` (a compose project
prefix that comes from the checkout directory). File names are not checked.

## What may stay

An occurrence passes when one of these holds.

1. **An allowlist entry covers it.** `allowed.json` groups the kept
   occurrences by reason. An entry without `patterns` exempts whole files,
   which is only for history and recordings (past release notes, applied
   migrations, the verification specs, recorded engine runs). An entry with
   `patterns` exempts occurrences: each pattern match is removed from the line,
   and the line passes only if no former name is left. A line that keeps a
   fallback identifier and also says the old name in prose still fails.
2. **A marker on the line or the line above.**
   `former-name-allow: <reason of four words or more>`, in whatever comment
   syntax the file uses. Use it for a single line, such as a key derivation
   label that cannot change without invalidating stored data.
3. **`CHANGELOG.md`.** Everything from the first released heading
   (`## [x.y.z]`) down is history and is not checked. In the header and under
   `[Unreleased]`, the old name may appear only inside code spans, as the
   identifier an entry says was renamed (`` (was `trusca_*`) ``). Prose there is
   checked like any other file. Once the section is released, its entries
   become history with no change needed.

This directory is exempt from the check: its subject is the name.

## Stale entries

`--all` also fails when an entry, a listed path, a glob or a pattern no
longer allows anything. An exemption nobody needs is where the next mistake
passes unnoticed, so remove the entry in the change that removes its last
occurrence. Diff mode does not report stale entries, because it sees only a
few lines.

## Why `--all` in CI

The CI checkout is shallow, and a stale entry is only visible against the
whole tree. The tree has to be clean anyway, so a diff-only gate would add
nothing but a way to miss lines.
