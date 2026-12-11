"""The SARIF upload step of the CI templates, against a scripted server.

What reaches the real API is covered by
``tests/integration/test_sarif_upload_templates.py``; here the server answers
what a test tells it to, so retries and refusals can be exercised.
"""

from __future__ import annotations

import re
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from tests._sarif_templates import (
    BEGIN,
    CI_SYSTEMS,
    END,
    SHELLS,
    UPLOAD_STEP_NAMES,
    ci_environment,
    jenkins_upload_block,
    read_template,
    repo_root,
    step_environment,
    stub_tools,
    upload_script,
    upload_step,
)

API_KEY = "tos_abc_ordinary-key"
BASELINE_KEY = "tos_def_baseline-key"


class Server:
    def __init__(self) -> None:
        self.answers: list[tuple[int, dict[str, str], str]] = []
        self.requests: list[tuple[str, dict[str, str], bytes]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests.append((self.path, dict(self.headers), body))
                status, headers, answer = (
                    outer.answers.pop(0) if outer.answers else (202, {}, '{"run_id":"r"}')
                )
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer.encode())

            def log_message(self, *args: Any) -> None:
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}/"


@pytest.fixture
def server() -> Iterator[Server]:
    instance = Server()
    thread = threading.Thread(target=instance.http.serve_forever, daemon=True)
    thread.start()
    yield instance
    instance.http.shutdown()


def run_step(
    ci: str,
    tmp_path: Path,
    server: Server | None,
    *,
    pull_request: bool = False,
    files: tuple[str, ...] = ("sast.sarif",),
    **overrides: str,
) -> tuple[subprocess.CompletedProcess[str], str]:
    work = tmp_path / "work"
    results = work / "trustedoss-sarif"
    results.mkdir(parents=True, exist_ok=True)
    for name in files:
        (results / name).write_text("{}", encoding="utf-8")
    tools, argv_log = stub_tools(tmp_path)
    values = {
        **ci_environment(ci, pull_request=pull_request),
        "TRUSTEDOSS_API_URL": server.url if server else "",
        "TRUSTEDOSS_PROJECT_ID": "p1",
        "TRUSTEDOSS_API_KEY": API_KEY,
        "TRUSTEDOSS_BASELINE_API_KEY": "" if pull_request else BASELINE_KEY,
        **overrides,
    }
    done = subprocess.run(
        [*SHELLS[ci], upload_script(ci)],
        cwd=work,
        env=step_environment(tools, **values),
        capture_output=True,
        text=True,
        timeout=60,
    )
    return done, argv_log.read_text() if argv_log.exists() else ""


def test_every_template_carries_the_same_upload_block() -> None:
    canonical = read_template("sarif-upload.sh")
    for ci in CI_SYSTEMS:
        script = upload_script(ci)
        block = script[script.index(BEGIN) + len(BEGIN) : script.index(END)]
        assert block == canonical, f"{ci} differs from templates/sarif-upload.sh"


@pytest.mark.parametrize("name", ["Upload SARIF to BomLens Portal", "Upload SARIF to TRUSCA"])
def test_the_upload_step_is_found_under_its_current_and_old_name(name: str) -> None:
    steps: list[dict[str, Any]] = [{"name": "Checkout"}, {"name": name, "run": "true"}]
    assert upload_step(steps)["name"] == name


def test_no_other_step_is_taken_for_the_upload() -> None:
    with pytest.raises(StopIteration):
        upload_step([{"name": "Upload SARIF to GitHub"}, {"name": "Upload SARIF"}])


def test_the_jenkins_string_has_no_unescaped_backslash() -> None:
    """A single backslash in a Groovy `'''` string is eaten before the shell."""
    assert "\\" not in jenkins_upload_block().replace("\\\\", "")


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_keys_are_not_in_the_arguments_or_the_log(ci: str, tmp_path: Path, server: Server) -> None:
    done, argv = run_step(ci, tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert server.requests[0][1]["Authorization"] == f"Bearer {BASELINE_KEY}"
    assert "check_type=sast" in argv, "the curl shim did not see the call"
    for secret in (API_KEY, BASELINE_KEY):
        assert secret not in argv
        assert secret not in done.stdout + done.stderr


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_a_pull_request_never_uses_the_baseline_key(
    ci: str, tmp_path: Path, server: Server
) -> None:
    """Even when the CI hands the pull request the baseline key."""
    done, _ = run_step(
        ci,
        tmp_path,
        server,
        pull_request=True,
        TRUSTEDOSS_BASELINE_JOB="true",
        TRUSTEDOSS_BASELINE_API_KEY=BASELINE_KEY,
    )

    assert done.returncode == 0, done.stderr
    assert server.requests[0][1]["Authorization"] == f"Bearer {API_KEY}"
    assert b"pull_request" in server.requests[0][2]


def test_capacity_answers_are_retried_three_times(tmp_path: Path, server: Server) -> None:
    server.answers = [(s, {"Retry-After": "0"}, "{}") for s in (429, 503, 408)]

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert len(server.requests) == 4
    assert "sast accepted (HTTP 202)" in done.stdout
    run_key = re.compile(rb'name="run_key"\r\n\r\n(.*)\r\n')
    run_keys = {m.group(1) for r in server.requests if (m := run_key.search(r[2]))}
    assert run_keys == {b"11-22-all-sast"}


def test_retries_stop(tmp_path: Path, server: Server) -> None:
    server.answers = [(503, {"Retry-After": "0"}, "{}")] * 9

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0
    assert len(server.requests) == 4
    assert "was not accepted (HTTP 503)" in done.stdout


@pytest.mark.parametrize("ci", CI_SYSTEMS)
def test_a_refusal_warns_with_the_problem_and_does_not_fail_the_job(
    ci: str, tmp_path: Path, server: Server
) -> None:
    problem = '{"type":"https://trustedoss.dev/problems/x","detail":"why"}'
    server.answers = [(409, {}, problem)]

    done, _ = run_step(ci, tmp_path, server, files=("sast.sarif", "iac.sarif"))

    assert done.returncode == 0, done.stderr
    assert "WARNING" in done.stdout
    assert problem in done.stdout
    assert len(server.requests) == 2, "the next file is still sent"


def test_an_unreachable_server_does_not_fail_the_job(tmp_path: Path) -> None:
    done, _ = run_step("gitlab", tmp_path, None, TRUSTEDOSS_API_URL="http://127.0.0.1:1")

    assert done.returncode == 0
    assert "was not accepted (HTTP 000)" in done.stdout


@pytest.mark.parametrize(
    "unset", ["TRUSTEDOSS_API_URL", "TRUSTEDOSS_PROJECT_ID", "TRUSTEDOSS_API_KEY"]
)
def test_nothing_is_sent_without_the_three_settings(
    unset: str, tmp_path: Path, server: Server
) -> None:
    done, _ = run_step("gitlab", tmp_path, server, **{unset: "", "TRUSTEDOSS_BASELINE_API_KEY": ""})

    assert done.returncode == 0
    assert "upload skipped" in done.stdout
    assert server.requests == []


def test_a_baseline_job_is_told_when_its_key_is_not_designated(
    tmp_path: Path, server: Server
) -> None:
    server.answers = [(202, {}, '{"run_id":"r","baseline_designated":false}')]

    done, _ = run_step("gitlab", tmp_path, server)

    assert "not a baseline upload key for sast" in done.stdout


def test_a_run_link_that_is_not_https_is_left_out(tmp_path: Path, server: Server) -> None:
    done, argv = run_step("jenkins", tmp_path, server, BUILD_URL="http://jenkins.local/1/")

    assert done.returncode == 0, done.stderr
    assert "--form-string ci_run_url= " in argv


def test_no_result_file_is_a_warning(tmp_path: Path, server: Server) -> None:
    done, _ = run_step("gitlab", tmp_path, server, files=())

    assert done.returncode == 0
    assert "no <check_type>.sarif file" in done.stdout
    assert server.requests == []


def baseline_job(gitlab: dict[str, Any]) -> dict[str, Any]:
    job: dict[str, Any] = gitlab[".trustedoss-sarif-baseline"]
    return job


def test_gitlab_does_not_upload_from_a_checkout(tmp_path: Path, server: Server) -> None:
    """A runner older than 17.3 ignores the empty strategy and checks out, so
    a committed result file would sit where the artifacts go."""
    (tmp_path / "work" / ".git").mkdir(parents=True)

    done, _ = run_step("gitlab", tmp_path, server)

    assert done.returncode == 0, done.stderr
    assert "upload skipped: the job has a checkout" in done.stdout
    assert server.requests == []


def test_waiting_stays_within_the_time_limit(tmp_path: Path, server: Server) -> None:
    server.answers = [(503, {"Retry-After": "100"}, "{}")] * 4

    done, _ = run_step("gitlab", tmp_path, server, TRUSTEDOSS_UPLOAD_TIME_LIMIT="20")

    assert done.returncode == 0, done.stderr
    assert len(server.requests) == 1
    assert "was not accepted (HTTP 503)" in done.stdout


def test_nothing_is_sent_after_the_time_limit(tmp_path: Path, server: Server) -> None:
    done, _ = run_step("gitlab", tmp_path, server, TRUSTEDOSS_UPLOAD_TIME_LIMIT="0")

    assert done.returncode == 0, done.stderr
    assert "time limit reached, sast was not sent" in done.stdout
    assert server.requests == []


def test_an_http_url_is_warned_about(tmp_path: Path, server: Server) -> None:
    done, argv = run_step("gitlab", tmp_path, server)

    assert "the API key travels unencrypted" in done.stdout
    # `-q` only works as the first argument: no curlrc can add to the call.
    assert argv.startswith("-q ")


@pytest.mark.parametrize(
    "locale_root",
    ["docs-site/docs", "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"],
)
def test_the_guide_gives_scanner_jobs_the_upload_jobs_rules(locale_root: str) -> None:
    """`.post` jobs alone create no pipeline."""
    guide = (repo_root() / locale_root / "ci-integration" / "sarif-upload.md").read_text(
        encoding="utf-8"
    )
    blocks = re.findall(r"```yaml\n(.*?)```", guide, re.DOTALL)
    example = yaml.safe_load(next(b for b in blocks if "trusca-sarif:" in b))
    gitlab = yaml.safe_load(read_template("gitlab-ci.yml"))
    wanted = {
        rule["if"]
        for name in (".trustedoss-sarif", ".trustedoss-sarif-baseline")
        for rule in gitlab[name]["rules"]
    }
    assert {rule["if"] for rule in example["sast"]["rules"]} == wanted


def test_the_check_types_are_the_server_vocabulary() -> None:
    from models.security_check_vocab import CHECK_TYPE_VALUES

    loop = re.search(r"for check in ([a-z_ ]+); do", read_template("sarif-upload.sh"))
    assert loop is not None
    assert set(loop.group(1).split()) == set(CHECK_TYPE_VALUES)


def test_ci_wiring_the_contract_requires() -> None:
    """The parts around the shell, which no test here can execute."""
    github_text = read_template("github-actions-sarif.yml.example")
    github = yaml.safe_load(github_text)
    assert github["concurrency"]["cancel-in-progress"] is False
    job = github["jobs"]["security-checks"]
    assert "'trusca-baseline' || 'trusca-upload'" in job["environment"]
    assert job["permissions"] == {"contents": "read", "actions": "read"}
    upload = upload_step(job["steps"])
    assert upload["name"] == UPLOAD_STEP_NAMES[0]
    assert upload["if"] == "always() && steps.prepare.outcome == 'success'"
    assert any(s.get("id") == "prepare" for s in job["steps"])
    assert upload["continue-on-error"] is True
    assert "pull_request" not in upload["env"]["TRUSTEDOSS_BASELINE_JOB"]
    # Only the upload step sees the keys.
    assert github_text.count("secrets.TRUSTEDOSS_") == 2
    for step in job["steps"]:
        if "uses" in step:
            assert re.search(r"@[0-9a-f]{40}$", step["uses"]), step["uses"]

    gitlab = yaml.safe_load(read_template("gitlab-ci.yml"))
    upload_job = gitlab[".trustedoss-sarif"]
    assert upload_job["stage"] == ".post"
    assert upload_job["allow_failure"] is True
    assert re.search(r":\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$", upload_job["image"])
    assert gitlab[".trustedoss-sca"]["image"] == upload_job["image"]
    # Only this pipeline's artifacts are in the directory.
    assert upload_job["variables"]["GIT_STRATEGY"] == "empty"
    assert upload_job["cache"] == []
    assert "variables" in baseline_job(gitlab)
    assert "GIT_STRATEGY" not in baseline_job(gitlab)["variables"]
    assert [r["when"] for r in upload_job["rules"]] == ["always"]
    baseline = gitlab[".trustedoss-sarif-baseline"]
    assert baseline["resource_group"]
    assert baseline["rules"] == [
        {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", "when": "always"}
    ]

    jenkins = read_template("Jenkinsfile.example")
    assert "disableConcurrentBuilds()" in jenkins
    assert (
        "!env.CHANGE_ID && !env.TAG_NAME && env.BRANCH_NAME == env.TRUSTEDOSS_DEFAULT_BRANCH"
        in jenkins
    )
    # The baseline credential is bound inside catchError, and a failure there
    # still leaves the ordinary upload.
    wrapped = jenkins[jenkins.index("catchError(buildResult: 'SUCCESS'") :]
    assert wrapped.index("withCredentials") < wrapped.index("if (!sent)")
    assert "currentBuild.timeInMillis" in jenkins
    # A reused workspace is cleared before anything may be uploaded from it.
    assert jenkins.index("rm -rf trustedoss-sarif") < jenkins.index(
        "env.TRUSTEDOSS_SARIF_READY = 'true'"
    )


@pytest.mark.parametrize(
    "locale_root",
    [
        "docs-site/docs",
        "docs-site/i18n/ko/docusaurus-plugin-content-docs/current",
    ],
)
def test_the_guide_names_every_variable_a_user_sets(locale_root: str) -> None:
    guide = (repo_root() / locale_root / "ci-integration" / "sarif-upload.md").read_text(
        encoding="utf-8"
    )
    for name in (
        "TRUSTEDOSS_API_URL",
        "TRUSTEDOSS_PROJECT_ID",
        "TRUSTEDOSS_API_KEY",
        "TRUSTEDOSS_BASELINE_API_KEY",
        "TRUSTEDOSS_BASELINE_CREDENTIAL",
        "TRUSTEDOSS_DEFAULT_BRANCH",
        "TRUSTEDOSS_SCAN_TARGET",
        "TRUSTEDOSS_UPLOAD_TIME_LIMIT",
    ):
        assert name in guide, name


#: GitLab environment each job that reads a key declares, and so the scope a
#: user gives the variable.
GITLAB_ENVIRONMENTS = {
    ".trustedoss-sca": "trusca-upload",
    ".trustedoss-sarif": "trusca-upload",
    ".trustedoss-sarif-baseline": "trusca-baseline",
}


def test_every_gitlab_job_that_reads_a_key_declares_its_environment() -> None:
    """A scoped variable reaches only jobs that declare the environment, so a
    job left without one stops receiving the key."""
    gitlab = yaml.safe_load(read_template("gitlab-ci.yml"))
    reading = set()
    for name, job in gitlab.items():
        parent = gitlab.get(job.get("extends", ""), {})
        if "TRUSTEDOSS_API_KEY" in str(job.get("script", parent.get("script", ""))):
            reading.add(name)
    assert reading == set(GITLAB_ENVIRONMENTS)
    for name, environment in GITLAB_ENVIRONMENTS.items():
        assert gitlab[name]["environment"] == {"name": environment, "action": "access"}, name


@pytest.mark.parametrize(
    "locale_root",
    ["docs-site/docs", "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"],
)
def test_the_guides_give_the_templates_environment_scopes(locale_root: str) -> None:
    root = repo_root() / locale_root / "ci-integration"
    sarif = (root / "sarif-upload.md").read_text(encoding="utf-8")
    for variable, job in (
        ("TRUSTEDOSS_API_KEY", ".trustedoss-sarif"),
        ("TRUSTEDOSS_BASELINE_API_KEY", ".trustedoss-sarif-baseline"),
    ):
        assert f"| `{variable}` | `{GITLAB_ENVIRONMENTS[job]}` |" in sarif, variable
    sca = (root / "gitlab-ci.md").read_text(encoding="utf-8")
    scope = GITLAB_ENVIRONMENTS[".trustedoss-sca"]
    assert re.search(rf"^- Environment scope: `{scope}`[,.] .*0\.25\.0", sca, re.MULTILINE)
    inline = next(b for b in re.findall(r"```yaml\n(.*?)```", sca, re.DOTALL) if "alpine" in b)
    assert f"name: {scope}\n    action: access\n" in inline
