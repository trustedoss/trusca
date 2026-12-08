/**
 * The upload step shown on the CI integration view and the one in `templates/`
 * are two copies of one request. The templates' copy is the one run against the
 * API (`apps/backend/tests/integration/test_sarif_upload_templates.py`), so
 * the screen is held to it here.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  CI_SYSTEMS,
  UPLOAD_EXAMPLES,
  type CiSystem,
} from "@/features/projects/devsecops/uploadExamples";

const templates = resolve(__dirname, "../../../../../../../templates");
const TEMPLATE_FILES: Record<CiSystem, string> = {
  github: "github-actions-sarif.yml.example",
  gitlab: "gitlab-ci.yml",
  jenkins: "Jenkinsfile.example",
};
const read = (name: string) => readFileSync(resolve(templates, name), "utf8");

const fields = (text: string) =>
  [...text.matchAll(/--form-string "?([a-z_]+)=/g)].map((m) => m[1]);

/** Where each CI keeps a value; the screen must read the same places. */
const CI_VARIABLES =
  /\b(GITHUB_[A-Z_]+|CI_[A-Z_]+|GIT_COMMIT|BRANCH_NAME|BUILD_TAG|CHANGE_ID)\b/g;

describe("upload examples and CI templates", () => {
  const shared = read("sarif-upload.sh");

  it.each(CI_SYSTEMS)("%s sends only fields the template sends", (system) => {
    const sent = fields(UPLOAD_EXAMPLES[system]);
    expect(sent).toContain("check_type");
    for (const field of sent) expect(fields(shared)).toContain(field);
  });

  it.each(CI_SYSTEMS)("%s reads the CI variables the template reads", (system) => {
    const template = read(TEMPLATE_FILES[system]);
    const used = UPLOAD_EXAMPLES[system].match(CI_VARIABLES) ?? [];
    expect(used.length).toBeGreaterThan(0);
    for (const name of used) expect(template).toContain(name);
  });

  it.each(CI_SYSTEMS)("%s posts to the same path with the key on stdin", (system) => {
    const example = UPLOAD_EXAMPLES[system];
    const path = "/v1/projects/$TRUSTEDOSS_PROJECT_ID/security-checks/sarif";
    expect(example).toContain(path);
    expect(shared).toContain(path);
    for (const text of [example, shared]) {
      expect(text).toContain('header = "Authorization: Bearer %s"');
      expect(text).toContain("curl -q -K -");
      expect(text).not.toMatch(/-H\s+"Authorization/);
      expect(text).toContain("type=application/gzip");
    }
    // The file part goes last, after every field.
    expect(example.lastIndexOf("--form-string")).toBeLessThan(example.indexOf('-F "sarif=@'));
  });

  it("turns tracing off before the Jenkins example reads the key", () => {
    expect(UPLOAD_EXAMPLES.jenkins).toMatch(/sh '''\n\s*set \+x\n/);
  });

  it("keeps the Jenkins backslashes through the Groovy string", () => {
    expect(UPLOAD_EXAMPLES.jenkins.replace(/\\\\/g, "")).not.toContain("\\");
  });
});
