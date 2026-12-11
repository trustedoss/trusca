// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The upload step per CI system (upload contract 7). The fields go with
 * `--form-string` and the file last; the server rejects a file part that
 * arrives before `check_type`. These are the short form of the upload step in
 * `templates/`; `uploadExamples.test.ts` holds the two together.
 */
export const CI_SYSTEMS = ["github", "gitlab", "jenkins"] as const;
export type CiSystem = (typeof CI_SYSTEMS)[number];

function curl(fields: [string, string][]): string {
  return [
    "gzip -c results.sarif > results.sarif.gz",
    // The key goes to curl on stdin, so it is not in the process arguments.
    "printf 'header = \"Authorization: Bearer %s\"\\n' \"$TRUSTEDOSS_API_KEY\" |",
    '  curl -q -K - --fail-with-body -sS -X POST \\',
    '  "$TRUSTEDOSS_API_URL/v1/projects/$TRUSTEDOSS_PROJECT_ID/security-checks/sarif" \\',
    ...fields.map(([name, value]) => `  --form-string ${name}=${value} \\`),
    '  -F "sarif=@results.sarif.gz;type=application/gzip"',
  ].join("\n");
}

const indent = (text: string, by: number) =>
  text
    .split("\n")
    .map((line) => " ".repeat(by) + line)
    .join("\n");

/** Inside a Groovy `'''` string a backslash is an escape. */
const groovy = (shell: string) => shell.replace(/\\/g, "\\\\");

export const UPLOAD_EXAMPLES: Record<CiSystem, string> = {
  github: `- name: Upload SARIF
  if: always()
  continue-on-error: true
  env:
    TRUSTEDOSS_API_URL: \${{ vars.TRUSTEDOSS_API_URL }}
    TRUSTEDOSS_PROJECT_ID: \${{ vars.TRUSTEDOSS_PROJECT_ID }}
    TRUSTEDOSS_API_KEY: \${{ secrets.TRUSTEDOSS_API_KEY }}
  run: |
${indent(
  curl([
    ["check_type", "sast"],
    ["commit_sha", '"${{ github.event.pull_request.head.sha || github.sha }}"'],
    ["trigger", "\"${{ github.event_name == 'pull_request' && 'pull_request' || 'push' }}\""],
    ["ref", '"$GITHUB_REF"'],
    ["run_key", '"$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-all-sast"'],
    ["ci_run_url", '"$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"'],
  ]),
  4,
)}`,
  gitlab: `upload_sarif:
  when: always
  allow_failure: true
  script:
    - |
${indent(
  curl([
    ["check_type", "sast"],
    ["commit_sha", '"${CI_MERGE_REQUEST_SOURCE_BRANCH_SHA:-$CI_COMMIT_SHA}"'],
    ["trigger", '"$([ -n "$CI_MERGE_REQUEST_IID" ] && echo pull_request || echo push)"'],
    ["ref", '"$CI_COMMIT_REF_NAME"'],
    ["run_key", '"$CI_PIPELINE_ID-$CI_JOB_ID-all-sast"'],
  ]),
  6,
)}`,
  jenkins: `post {
  always {
    sh '''
      set +x
${indent(
  groovy(curl([
    ["check_type", "sast"],
    ["commit_sha", '"$GIT_COMMIT"'],
    ["trigger", '"$([ -n "$CHANGE_ID" ] && echo pull_request || echo push)"'],
    ["ref", '"$BRANCH_NAME"'],
    ["run_key", '"$BUILD_TAG-all-sast"'],
  ])),
  6,
)} || true
    '''
  }
}`,
};
