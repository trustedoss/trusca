# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The static demo's workflows: one definition of the build, writes only where
a release is published, and a documentation deploy that cannot lose the demo
quietly.

A pull request runs static-demo-build.yml (through ci.yml) but never the
attach or the deploy, so the shape of those is held here. The decisions they
call are tested in test_static_demo_site.py.

Parsed as YAML: a workflow is structured data, and a pattern over its text
stops seeing a step the day it is written over several lines.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
BUILD = "static-demo-build.yml"
BUNDLE = "demo-bundle.yml"
BUILD_REF = f"./.github/workflows/{BUILD}"
BUNDLE_REF = f"./.github/workflows/{BUNDLE}"

#: Expressions whose value someone outside the workflow chooses (a dispatch
#: input, a ref name, another job's output computed from those). Inside a
#: `run:` script they are pasted in before the shell parses it.
UNTRUSTED_IN_RUN = re.compile(
    r"\$\{\{\s*(inputs\.|github\.event\.|github\.head_ref|needs\.|vars\.)"
)


def load(name: str) -> dict[str, Any]:
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    # YAML 1.1 reads the bare key `on` as true.
    if True in data:
        data["on"] = data.pop(True)
    return data


def steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps") or [])


def _script() -> Any:
    path = REPO_ROOT / "scripts" / "ci" / "static_demo_site.py"
    spec = importlib.util.spec_from_file_location("_static_demo_site_wf", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_the_capture_is_defined_once() -> None:
    """ci.yml and a release run the same steps: only static-demo-build.yml
    holds them, and both callers use it."""
    holders = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job_id, job in (load(path.name).get("jobs") or {}).items():
            for step in steps(job):
                if "scripts.demo_capture" in str(step.get("run", "")):
                    holders.append(f"{path.name}:{job_id}")
                    break
    assert holders == [f"{BUILD}:capture"]

    ci_job = load("ci.yml")["jobs"]["static-demo-capture"]
    assert ci_job["uses"] == BUILD_REF
    assert ci_job["name"] == "static-demo-capture"
    assert load(BUNDLE)["jobs"]["build"]["uses"] == BUILD_REF


def test_the_build_only_reads() -> None:
    build = load(BUILD)
    assert set(build["on"]) == {"workflow_call"}
    assert build["permissions"] == {"contents": "read"}
    for job in build["jobs"].values():
        assert job.get("permissions", {"contents": "read"}) == {"contents": "read"}
    # The ci.yml caller (pull requests, forks included) passes nothing more.
    assert load("ci.yml")["jobs"]["static-demo-capture"]["permissions"] == {"contents": "read"}


def test_the_build_walks_and_packs_what_it_uploads() -> None:
    job = load(BUILD)["jobs"]["capture"]
    names = [step.get("name") for step in steps(job)]
    walk = names.index("Walk the static build on the captured bundle")
    pack = names.index("Package the static demo")
    upload = names.index("Upload the static demo")
    assert walk < pack < upload
    walk_env = steps(job)[walk]["env"]
    assert walk_env["STATIC_DEMO_DATA_TAG"] == "${{ inputs.data_tag }}"
    pack_step = steps(job)[pack]
    assert pack_step["env"]["DATA_TAG"] == "${{ inputs.data_tag }}"
    assert '--tag "$DATA_TAG"' in pack_step["run"]
    assert "apps/frontend/tests/static-demo/.output/dist" in pack_step["run"]
    assert steps(job)[upload].get("if", "success()") == "success()"
    assert steps(job)[upload]["with"]["name"] == "${{ inputs.artifact }}"
    # A release build packs only at the commit the tag resolved to.
    assert pack_step["env"]["COMMIT"] == "${{ inputs.commit }}"
    assert '--commit "$COMMIT"' in pack_step["run"]
    # The run's own commit, never a ref chosen by an input: a checkout of an
    # input-named ref in a run that can write the default branch's cache is
    # what CodeQL's actions/cache-poisoning/poisonable-step reports.
    checkout = steps(job)[0]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"persist-credentials": False}
    assert "ref" not in load(BUILD)["on"]["workflow_call"]["inputs"]


def test_the_bundle_workflow_runs_on_releases_and_by_hand_only() -> None:
    bundle = load(BUNDLE)
    assert set(bundle["on"]) == {"workflow_call", "workflow_dispatch"}
    assert bundle["permissions"] == {"contents": "read"}


def test_only_the_attach_job_writes_and_only_for_a_published_tag() -> None:
    jobs = load(BUNDLE)["jobs"]
    writers = {
        job_id
        for job_id, job in jobs.items()
        if any(v == "write" for v in (job.get("permissions") or {}).values())
    }
    assert writers == {"attach"}
    attach = jobs["attach"]
    assert attach["permissions"] == {
        "contents": "write",
        "actions": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert set(attach["needs"]) == {"target", "build"}
    condition = attach["if"]
    assert "needs.target.outputs.attach == 'true'" in condition
    assert "startsWith(needs.target.outputs.data_tag, 'v')" in condition
    # Only a run on the tag itself, never one dispatched on a branch.
    assert "github.ref == format('refs/tags/{0}', needs.target.outputs.data_tag)" in condition
    # The build packs only at the tag's commit, not at whatever the name means.
    assert jobs["build"]["with"] == {
        "commit": "${{ needs.target.outputs.commit }}",
        "data_tag": "${{ needs.target.outputs.data_tag }}",
    }
    target = jobs["target"]
    assert set(target["outputs"]) == {"attach", "data_tag", "commit"}
    assert steps(target)[0]["with"]["persist-credentials"] is False
    target_run = steps(target)[-1]["run"]
    assert "static_demo_site.py target" in target_run
    assert '--run-ref "$GITHUB_REF"' in target_run


def test_the_attach_signs_uploads_then_redeploys_the_docs() -> None:
    attach = load(BUNDLE)["jobs"]["attach"]
    runs = [str(step.get("run", "")) for step in steps(attach)]
    uses = [str(step.get("uses", "")) for step in steps(attach)]
    check = next(i for i, run in enumerate(runs) if "sha256sum -c" in run)
    attest = next(i for i, u in enumerate(uses) if u.startswith("actions/attest-build-provenance@"))
    upload = next(i for i, run in enumerate(runs) if "gh release upload" in run)
    dispatch = next(i for i, run in enumerate(runs) if "gh workflow run docs.yml" in run)
    assert check < attest < upload < dispatch
    prefix = _script().ASSET_PREFIX
    subject = steps(attach)[attest]["with"]["subject-path"]
    assert subject.endswith(f"/{prefix}${{{{ needs.target.outputs.data_tag }}}}.tar.gz")
    # The asset names the deploy looks for.
    assert f'name="{prefix}${{TAG}}.tar.gz"' in runs[upload]
    # The old checksum goes first, then the archive, then its checksum: a
    # deploy in between sees an archive without one and skips it.
    script = runs[upload]
    delete = script.index('gh release delete-asset "$TAG" "$name.sha256"')
    tar = script.index('gh release upload "$TAG" "$name" --clobber')
    sha = script.index('gh release upload "$TAG" "$name.sha256" --clobber')
    assert delete < tar < sha
    download = steps(attach)[0]
    assert download["uses"].startswith("actions/download-artifact@")
    build_default = load(BUILD)["on"]["workflow_call"]["inputs"]["artifact"]["default"]
    assert download["with"]["name"] == build_default
    # Dispatch is what a GITHUB_TOKEN may still start.
    assert "workflow_dispatch" in load("docs.yml")["on"]


def test_the_release_builds_the_demo_after_the_reveal() -> None:
    release = load("release.yml")
    job = release["jobs"]["static-demo"]
    assert job["uses"] == BUNDLE_REF
    assert set(job["needs"]) == {"release", "release-gate"}
    assert job["with"] == {"ref": "${{ needs.release.outputs.tag }}"}
    # A reusable workflow gets no more than its caller grants.
    assert job["permissions"] == {
        "contents": "write",
        "actions": "write",
        "id-token": "write",
        "attestations": "write",
    }
    gate_runs = [str(step.get("run", "")) for step in steps(release["jobs"]["release-gate"])]
    assert any("gh release edit" in run and "--draft=false" in run for run in gate_runs)


def test_the_provenance_signer_is_the_workflow_the_deploy_verifies() -> None:
    """`gh attestation verify --signer-workflow` names the workflow whose job
    ran the attest step. Only demo-bundle.yml's attach job does, so a pull
    request (static-demo-build.yml through ci.yml) never signs anything."""
    signers = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job_id, job in (load(path.name).get("jobs") or {}).items():
            for step in steps(job):
                if str(step.get("uses", "")).startswith("actions/attest-build-provenance@"):
                    if "static-demo" in str(step.get("with", {}).get("subject-path", "")):
                        signers.append(f"{path.name}:{job_id}")
    assert signers == [f"{BUNDLE}:attach"]
    assert _script().SIGNER_WORKFLOW == f".github/workflows/{BUNDLE}"


def test_the_docs_deploy_adds_the_demo_between_build_and_upload() -> None:
    build = load("docs.yml")["jobs"]["build"]
    # Reading attestations is all the verify step adds to a read-only job.
    assert build["permissions"] == {"contents": "read", "attestations": "read"}
    assert steps(build)[0]["with"]["persist-credentials"] is False
    names = [step.get("name") or step.get("uses", "") for step in steps(build)]
    site = names.index("Build site")
    demo = names.index("Add the static demo from a release")
    upload = next(
        i for i, name in enumerate(names) if str(name).startswith("actions/upload-pages-artifact")
    )
    assert site < demo < upload
    step = steps(build)[demo]
    # A failed pick must not be waved through, and the pin comes from the
    # repository variable the runbook names.
    assert "continue-on-error" not in step
    assert step["env"]["DEMO_BUNDLE_TAG"] == "${{ vars.DEMO_BUNDLE_TAG }}"
    assert "static_demo_site.py install" in step["run"]
    assert "--build docs-site/build" in step["run"]
    assert "--docs-config docs-site/docusaurus.config.ts" in step["run"]


def test_no_chosen_value_is_pasted_into_a_script() -> None:
    """Inputs, refs and job outputs reach the shell as environment variables."""
    pasted = []
    for name in (BUILD, BUNDLE, "docs.yml", "release.yml"):
        for job_id, job in load(name)["jobs"].items():
            for step in steps(job):
                run = str(step.get("run", ""))
                if UNTRUSTED_IN_RUN.search(run):
                    pasted.append(f"{name}:{job_id}:{step.get('name')}")
    assert pasted == []
