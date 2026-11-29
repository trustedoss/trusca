# SARIF fixtures

Real tool output, captured on 2026-11-28 and 2026-11-29 from a throwaway sample
repository and image. Persist-boundary tests use these instead of hand-written
documents (testing guide, hardening rule 3).

| Files | Tool and version |
|---|---|
| `gitleaks-8.30.1_*` | Gitleaks 8.30.1, run with `--redact` (`git` = history scan, `dir` = file scan) |
| `semgrep-1.187.0_*` | Semgrep 1.187.0, not logged in, registry rule sets passed as files |
| `checkov-3.4.11_*` | Checkov 3.4.11 |
| `trivy-0.76.1_*` | Trivy 0.76.1 (`fs` and `image`) |
| `grype-0.121.0_*` | grype 0.121.0 (`dir` and image archive). A run with no results has no `tool.driver.rules` key |
| `zap-2.17.0_*` | ZAP 2.17.0, Automation Framework `sarif-json` report |

Scenario pairs used by the fingerprint tests:

- `line-shift`: lines were added above the findings.
- `value-swap`: one secret value was replaced by another on the same line.
- `pr-branch`, `main-after-squash`: the same secrets before and after a squash merge.
- `pr-branch-line-move`, `main-squash-line-move`: a secret whose line moved inside a pull request.

## Changes from the captured output

The repository is public, so these were edited before being committed:

- `originalUriBaseIds` is removed.
- Absolute paths of the scan machine (in grype messages and
  `logicalLocations[].fullyQualifiedName`) start with `/scan-root/` instead.
- Gitleaks `partialFingerprints` `email`, `author` and `commitMessage` hold
  placeholders. `date` is unchanged. Each commit id (in `commitSha` and in the
  message) is padded with 24 zeros to the 64-digit SHA-256 object id form:
  secret scanners report a bare 40-digit hex string in these files as a token.
- The two image outputs are trimmed to a subset of whole results, with several
  vulnerabilities per package, every secret result and every `UNKNOWN`
  severity kept. Rules that no kept result refers to are removed, and Trivy's
  `ruleIndex` values are renumbered to match.
- All files are re-serialized with one-space indentation. The U+2014 character
  in ZAP rule text is written as a JSON escape (same decoded document).

Gitleaks values are redacted by the tool, and Trivy masks matched secrets with
`*`. Do not add output that contains a real or realistic secret value.

Values no tool emits (`kind`, `baselineState`, `executionSuccessful: false`,
`originalUriBaseIds` resolution) are tested by modifying a real fixture inside
the test.
