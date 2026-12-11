"""Runs the SARIF upload step of each CI template the way its CI would.

The shell is taken out of the template files themselves, so what the tests
execute is what a user copies. The CI system around it (expressions, rules,
credentials) is not executed; the tests set the variables it would set.
"""

from __future__ import annotations

import os
import shutil
import stat
import textwrap
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]  # PyYAML ships no stubs

CI_SYSTEMS = ("github", "gitlab", "jenkins")
HEAD_SHA = "a" * 40
CREATED_AT = "2026-12-01T10:00:00Z"
CREATED_MS = "1796119200000"  # the same instant
BEGIN = "# >>> trusca-sarif-upload\n"
END = "# <<< trusca-sarif-upload\n"

#: The GitHub upload step's name, current first. Workflows copied before 0.27.0
#: name it after the old product, and the step is found by either.
UPLOAD_STEP_NAMES = ("Upload SARIF to BomLens Portal", "Upload SARIF to TRUSCA")

#: How each CI starts the step's shell.
SHELLS = {
    "github": ["bash", "-eo", "pipefail", "-c"],
    "gitlab": ["sh", "-e", "-c"],
    "jenkins": ["sh", "-xe", "-c"],
}


def repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "templates" / "sarif-upload.sh").is_file():
            return parent
    pytest.skip("repository root not reachable: backend-only checkout")


def read_template(name: str) -> str:
    return (repo_root() / "templates" / name).read_text(encoding="utf-8")


def jenkins_upload_block() -> str:
    """The raw Groovy string body of the upload step, indentation removed."""
    text = read_template("Jenkinsfile.example")
    start = text.index("sh '''\n", text.index("def upload = {")) + len("sh '''\n")
    return textwrap.dedent(text[start : text.index("'''", start)].rstrip(" "))


def upload_script(ci: str) -> str:
    if ci == "github":
        workflow = yaml.safe_load(read_template("github-actions-sarif.yml.example"))
        steps = workflow["jobs"]["security-checks"]["steps"]
        return str(upload_step(steps)["run"])
    if ci == "gitlab":
        return str(yaml.safe_load(read_template("gitlab-ci.yml"))[".trustedoss-sarif"]["script"][0])
    return jenkins_upload_block().replace("\\\\", "\\")


def upload_step(steps: list[dict[str, Any]]) -> dict[str, Any]:
    """The SARIF upload step of a GitHub job, under its current or old name."""
    return next(s for s in steps if s.get("name") in UPLOAD_STEP_NAMES)


def ci_environment(ci: str, *, pull_request: bool) -> dict[str, str]:
    """The variables the CI system and the template's own `env` would set."""
    if ci == "github":
        env = {
            "GITHUB_EVENT_NAME": "pull_request" if pull_request else "push",
            "GITHUB_SHA": "b" * 40 if pull_request else HEAD_SHA,
            "GITHUB_REF": "refs/pull/7/merge" if pull_request else "refs/heads/main",
            "GITHUB_RUN_ID": "11",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SERVER_URL": "https://github.example.com",
            "GITHUB_REPOSITORY": "acme/app",
            "TRUSTEDOSS_PR_HEAD_SHA": HEAD_SHA if pull_request else "",
            "TRUSTEDOSS_BASELINE_JOB": "false" if pull_request else "true",
        }
    elif ci == "gitlab":
        env = {
            "CI_PIPELINE_SOURCE": "merge_request_event" if pull_request else "push",
            "CI_COMMIT_SHA": HEAD_SHA,
            "CI_COMMIT_REF_NAME": "feature/x" if pull_request else "main",
            "CI_PIPELINE_ID": "11",
            "CI_JOB_ID": "22",
            "CI_JOB_URL": "https://gitlab.example.com/acme/app/-/jobs/22",
            "CI_PIPELINE_CREATED_AT": CREATED_AT,
            "TRUSTEDOSS_BASELINE_JOB": "" if pull_request else "true",
        }
    else:
        env = {
            "GIT_COMMIT": HEAD_SHA,
            "BRANCH_NAME": "PR-7" if pull_request else "main",
            "BUILD_TAG": "jenkins-app-11",
            "BUILD_URL": "https://jenkins.example.com/job/app/11/",
            "TRUSTEDOSS_BUILD_STARTED_MS": CREATED_MS,
            "TRUSTEDOSS_TIMER_BUILD": "false",
            "TRUSTEDOSS_BASELINE_JOB": "false" if pull_request else "true",
        }
        if pull_request:
            env["CHANGE_ID"] = "7"
    return env


def _executable(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def stub_tools(directory: Path) -> tuple[dict[str, str], Path]:
    """A `gh` that answers with the run's creation time, and a `curl` that
    writes its argument list down before running the real one."""
    bin_dir = directory / "bin"
    bin_dir.mkdir()
    argv_log = directory / "curl-argv"
    real_curl = shutil.which("curl")
    assert real_curl, "curl is required"
    _executable(bin_dir / "gh", f"echo {CREATED_AT}")
    _executable(bin_dir / "curl", f'printf "%s " "$@" >> "{argv_log}"\nexec "{real_curl}" "$@"')
    return {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}, argv_log


def step_environment(base: dict[str, str], **values: Any) -> dict[str, str]:
    """A clean environment: nothing of the test runner's own CI leaks in."""
    env = {"HOME": os.environ.get("HOME", "/tmp"), "PATH": os.environ["PATH"]}
    env.update(base)
    env.update({k: str(v) for k, v in values.items()})
    return env
