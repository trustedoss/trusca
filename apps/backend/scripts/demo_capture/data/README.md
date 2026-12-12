# Static demo data

Real scan data the capture job adds to the demo seed before it captures the
static demo (`scripts/demo_capture/enrich.py`, which datasets go where is in
`scripts/demo_capture/datasets.py`). The bundle built from it is published,
so everything here was generated from public repositories and trimmed of
what the demo does not use.

## Repositories

| Project | Repository | Commit | License |
|---|---|---|---|
| `pygoat` | `github.com/adeyosemanputra/pygoat` | `2aa4cc14f251e4a780e94e200aed6b36a5b15c21` (2026-11-01, `master`) | MIT |
| `nodegoat` | `github.com/OWASP/NodeGoat` | `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` (2023-06-21, `master`) | Apache-2.0 |
| `hugo` | `github.com/gohugoio/hugo` | `792ef0f41a8217c90872b115ed8a41c213490284` (tag `v0.80.0`, 2020-12-31) | Apache-2.0 |

PyGoat and NodeGoat are deliberately vulnerable training applications. Hugo
is shown at a release from 2020, so its findings are those of an old
version, not of the current project.

The SBOMs list the dependencies the repository declares, with the license
each package's registry declares; no source code of the repositories is
included. The SARIF documents quote short lines of the repositories'
Dockerfiles and configuration files in their findings, as the scanner
printed them.

## How the files were made

Generated on 2026-12-11 with cdxgen 12.9.0 and Trivy 0.76.1 against a
shallow clone of each commit above.

```
FETCH_LICENSE=true cdxgen -t js --no-install-deps --no-babel --required-only --spec-version 1.6 -o nodegoat.cdx.json nodegoat
FETCH_LICENSE=true cdxgen -t python --no-install-deps --spec-version 1.6 -o pygoat.cdx.json pygoat
FETCH_LICENSE=true cdxgen -t go --no-install-deps --required-only --spec-version 1.6 -o hugo.cdx.json hugo
trivy fs --scanners secret --format sarif -o <name>-secret.sarif <name>
trivy fs --scanners misconfig --format sarif -o <name>-misconfig.sarif <name>
```

Each output was then passed through `python -m scripts.demo_capture.data_trim`
(`sbom` or `sarif`), which writes the files in `sbom/` and `sarif/`.

## Changes from the generated output

- SBOM components keep only type, bom-ref, group, name, version, purl, scope
  and declared licenses (SPDX id, name or expression). Removed: descriptions,
  hashes, external references, evidence, authors and every property, which
  held maintainer names and e-mail addresses, registry publishing statistics
  and paths of the machine that ran cdxgen.
- The SBOM subject (`metadata.component`) is renamed to the project name with
  the commit's version, since cdxgen reported `latest` or no version, and
  `metadata` keeps only the timestamp and the generator's name and version.
- SARIF documents lose `originalUriBaseIds`, the absolute path of the
  scanned folder, and any `snippet` or `contextRegion`, which copy source
  lines. Result paths are relative to the repository root. Trivy masks
  matched secret values with `*` itself; `data_trim` refuses a secret
  finding whose `Match:` line is not masked.

`data_trim` refuses to write a file that still holds an e-mail address, an
absolute path or a home folder anywhere in a string, or an access token of a
known issuer's shape. The capture's leak check (`leak_check.py`) checks the bundle
built from these files again.

The advisory links Trivy attaches to each finding are cut down at capture
time (`clean_references` in `plan.py`): only links to the hosts in
`REFERENCE_HOSTS` stay, and none that hold an e-mail address. Mailing list
archive URLs carry the list's address, and vendors' advisory pages carry
their product names, which the public demo does not show.

## Seeded projects

The seed's own five projects get their security check history from
`seed_demo` (`scripts/security_check_seed.py`), not from this step: real tool
output from `apps/backend/tests/fixtures/sarif/` (provenance in that folder's
README), sent through the upload's functions and dated back so the
DevSecOps matrix shows covered, stale, failed, never and not applicable
checks. A run uploaded here would be dated at capture time.

## Updating

The CVE matches come from the Trivy database at capture time, not from these
files, so they change between captures without any change here. To move a
project to a newer commit, regenerate its files with the commands above,
update the commit and release in `datasets.py` and this table, and run the
capture locally.
