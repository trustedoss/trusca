"""Runs the SCA scan steps of the GitLab and Jenkins templates against a stub.

The shell is taken out of the template files, so what runs here is what a user
copies. The Groovy around the Jenkins steps (including the gate verdict) is not
executed; for the gate step the test reads what the step hands back to it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import textwrap
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]  # PyYAML ships no stubs

from tests._sarif_templates import read_template, repo_root, step_environment

KEY = "tos_abc_S3cr3t-value.1"
STEPS = ("trigger", "status", "gate", "comment")


class Portal:
    """Answers each of the four calls; `answers` replaces one call's answers."""

    def __init__(self) -> None:
        self.url = ""
        self.requests: list[tuple[str, str]] = []  # step, Authorization
        self.answers: dict[str, list[tuple[int, str]]] = {}
        self.defaults = {
            "trigger": (202, '{"id":"scan-1"}'),
            "status": (200, '{"status":"succeeded"}'),
            "gate": (200, '{"gate":"pass"}'),
            "comment": (200, '{"status":"posted"}'),
        }

    def answer(self, step: str) -> tuple[int, str]:
        queued = self.answers.get(step)
        return queued.pop(0) if queued else self.defaults[step]


@pytest.fixture
def portal() -> Iterator[Portal]:
    stub = Portal()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path = self.path.split("?")[0]
            if path.endswith("/post-pr-comment"):
                step = "comment"
            elif path.endswith("/gate-result"):
                step = "gate"
            elif path.endswith("/scans"):
                step = "trigger"
            else:
                step = "status"
            stub.requests.append((step, self.headers.get("Authorization", "")))
            status, body = stub.answer(step)
            self.send_response(status)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

        do_GET = do_POST = _serve

        def log_message(self, *_: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    stub.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield stub
    server.shutdown()
    server.server_close()


def gitlab_script() -> str:
    """GitLab runs every `script` entry in one shell."""
    job = yaml.safe_load(read_template("gitlab-ci.yml"))[".trustedoss-sca"]
    return "\n".join(job["script"])


def jenkins_script(step: str) -> str:
    stage = {
        "preflight": "stage('Preflight')",
        "trigger": "stage('Trigger TrustedOSS scan')",
        "status": "stage('Wait for scan to finish')",
        "gate": "stage('Evaluate gate')",
        "comment": "stage('Post PR comment')",
    }[step]
    text = read_template("Jenkinsfile.example")
    start = text.index("'''\n", text.index(stage)) + len("'''\n")
    body = text[start : text.index("'''", start)].rstrip(" ")
    return textwrap.dedent(body).replace("\\\\", "\\")


def run(
    ci: str, step: str, tmp_path: Path, portal: Portal, **values: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """`step` picks the Jenkins stage; the GitLab job always runs whole."""
    if not shutil.which("jq"):
        pytest.skip("jq is required")
    real_curl = shutil.which("curl")
    assert real_curl, "curl is required"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    argv_log = tmp_path / "curl-argv"
    shim = bin_dir / "curl"
    # One NUL-ended record per call: `echo` would expand the `\\n` in `-w`.
    shim.write_text(f'#!/bin/sh\nprintf "%s\\0" "$*" >> "{argv_log}"\nexec "{real_curl}" "$@"\n')
    shim.chmod(0o755)

    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "TRUSTEDOSS_API_URL": portal.url,
        "TRUSTEDOSS_API_KEY": KEY,
        "TRUSTEDOSS_PROJECT_ID": "project-1",
        "TRUSTEDOSS_SCAN_KIND": "source",
        "TRUSTEDOSS_SCAN_ID": "scan-1",
        "TRUSTEDOSS_FAIL_ON_GATE": "true",
        "TRUSTEDOSS_POST_MR_COMMENT": "true",
        "TRUSTEDOSS_POLL_TIMEOUT": "60",
        "TRUSTEDOSS_POLL_INTERVAL": "0",
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_IID": "7",
        "CI_PROJECT_PATH": "acme/app",
        "CI_COMMIT_REF_NAME": "feature/x",
        "CHANGE_ID": "7",
        "CHANGE_URL": "https://github.example.com/acme/app/pull/7",
    }
    env.update(values)
    if env["CI_PROJECT_PATH"] == "":
        del env["CI_PROJECT_PATH"]  # unset, which `set -u` refuses
    # How each CI starts the shell. A Jenkins agent's `sh` may be dash, the
    # strictest of the usual ones, and Jenkins traces commands.
    shell = (
        ["bash", "-eo", "pipefail", "-c", gitlab_script()]
        if ci == "gitlab"
        else ["dash", "-xe", "-c", jenkins_script(step)]
    )
    done = subprocess.run(
        shell,
        cwd=tmp_path,
        env=step_environment(env),
        capture_output=True,
        text=True,
        timeout=60,
    )
    return done, argv_log.read_text().split("\0")[:-1] if argv_log.exists() else []


@pytest.mark.parametrize("ci", ["gitlab", "jenkins"])
def test_the_key_reaches_curl_on_stdin(ci: str, tmp_path: Path, portal: Portal) -> None:
    calls: list[str] = []
    output = ""
    for step in STEPS if ci == "jenkins" else ("trigger",):
        done, calls = run(ci, step, tmp_path, portal)
        assert done.returncode == 0, done.stdout + done.stderr
        output += done.stdout + done.stderr

    assert portal.requests == [(step, f"Bearer {KEY}") for step in STEPS]
    assert len(calls) == len(STEPS), "the curl shim did not see every call"
    # `-q` only works as the first argument: no curlrc can add to the call.
    assert all(call.startswith("-q -K - ") for call in calls), calls
    assert KEY not in "\n".join(calls)
    assert KEY not in output


@pytest.mark.parametrize("ci", ["gitlab", "jenkins"])
@pytest.mark.parametrize("key", ['tos_a"b', "tos_a\\b", "tos_a\nurl = http://x", "tos a"])
def test_a_key_with_other_characters_stops_the_build(
    ci: str, key: str, tmp_path: Path, portal: Portal
) -> None:
    done, calls = run(ci, "trigger", tmp_path, portal, TRUSTEDOSS_API_KEY=key)

    assert done.returncode == 1
    assert "FATAL: the API key has unexpected characters" in done.stdout + done.stderr
    assert calls == []
    assert portal.requests == []


def failing_gate(reason: str | None) -> list[tuple[int, str]]:
    return [(200, json.dumps({"gate": "fail", "reason": reason}))]


def server_reason() -> str:
    """The sentence the portal really sends: spaces, `;` and parentheses."""
    from services.policy_gate import _build_reason

    reason = _build_reason(2, 1, kev_gate_count=1)
    assert reason and ";" in reason and "(" in reason
    return reason


#: The ways through the MR comment step.
COMMENT_PATHS: dict[str, tuple[dict[str, str], list[tuple[int, str]]]] = {
    "posted": ({}, []),
    "push pipeline": ({"CI_PIPELINE_SOURCE": "push"}, []),
    "comment off": ({"TRUSTEDOSS_POST_MR_COMMENT": "false"}, []),
    "post refused": ({}, [(500, "{}")]),
    "not a 200": ({}, [(201, "{}")]),
    "unreadable answer": ({}, [(200, "<html>")]),
    "step breaks": ({"CI_PROJECT_PATH": ""}, []),
}


@pytest.mark.parametrize("path", COMMENT_PATHS)
@pytest.mark.parametrize("with_reason", [True, False], ids=["reason", "no reason"])
def test_gitlab_exit_code_for_a_failed_gate(
    path: str, with_reason: bool, tmp_path: Path, portal: Portal
) -> None:
    values, comment = COMMENT_PATHS[path]
    reason = server_reason() if with_reason else None
    portal.answers = {"gate": failing_gate(reason), "comment": list(comment)}

    done, _ = run("gitlab", "gate", tmp_path, portal, **values)

    assert done.returncode == 1, done.stdout + done.stderr
    assert "gate FAILED" in done.stdout
    assert f"Reason: {reason or '(none)'}" in done.stdout
    if with_reason:
        dotenv = (tmp_path / "trustedoss.env").read_text()
        assert f"TRUSTEDOSS_GATE_REASON={reason}\n" in dotenv


@pytest.mark.parametrize("path", COMMENT_PATHS)
def test_gitlab_advisory_mode(path: str, tmp_path: Path, portal: Portal) -> None:
    values, comment = COMMENT_PATHS[path]
    portal.answers = {"gate": failing_gate(server_reason()), "comment": list(comment)}

    done, _ = run("gitlab", "gate", tmp_path, portal, TRUSTEDOSS_FAIL_ON_GATE="false", **values)

    assert done.returncode == 0, done.stdout + done.stderr
    assert "continues with a failed gate" in done.stdout
    assert "gate passed" not in done.stdout


def test_gitlab_passes_a_passing_gate_on_a_push(tmp_path: Path, portal: Portal) -> None:
    done, _ = run("gitlab", "gate", tmp_path, portal, CI_PIPELINE_SOURCE="push")

    assert done.returncode == 0, done.stdout + done.stderr
    assert "gate passed" in done.stdout


#: Value of the setting, and the exit code of a failed gate with it.
FAIL_ON_GATE = [
    ("false", 0),
    ("False", 0),
    ("FALSE", 0),
    ("true", 1),
    ("True", 1),
    ("", 1),
    ("0", 1),
    ("no", 1),
    ("false ", 1),
]


@pytest.mark.parametrize(("value", "code"), FAIL_ON_GATE)
def test_gitlab_setting_values(value: str, code: int, tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"gate": failing_gate(server_reason())}

    done, _ = run("gitlab", "gate", tmp_path, portal, TRUSTEDOSS_FAIL_ON_GATE=value)

    assert done.returncode == code, done.stdout + done.stderr


def action_step(name: str) -> str:
    action = yaml.safe_load((repo_root() / "actions" / "scan" / "action.yml").read_text())
    return str(next(s for s in action["runs"]["steps"] if s.get("name", "") == name)["run"])


@pytest.mark.parametrize(("value", "code"), FAIL_ON_GATE)
def test_action_setting_values(value: str, code: int) -> None:
    done = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", action_step("Apply gate verdict")],
        env=step_environment({}, FAIL_ON_GATE=value, REASON="r", CRITICAL="1", FORBIDDEN="0"),
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert done.returncode == code, done.stdout + done.stderr
    assert "gate FAILED" in done.stdout
    assert ("continues with a failed gate" in done.stdout) == (code == 0)


@pytest.mark.parametrize(
    "answer", ['{"gate":"error"}', '{"gate":"FAIL"}', '{"gate":null}', "{}", '{"gate":"fail\\n"}']
)
@pytest.mark.parametrize("ci", ["gitlab", "jenkins", "action"])
def test_a_verdict_other_than_pass_or_fail_fails_the_run(
    ci: str, answer: str, tmp_path: Path, portal: Portal
) -> None:
    # `$(...)` drops a trailing newline, so the shells read this one as "fail".
    if ci != "jenkins" and answer.endswith('\\n"}'):
        pytest.skip("read as fail")
    portal.answers = {"gate": [(200, answer)]}

    if ci == "action":
        done = subprocess.run(
            ["bash", "-eo", "pipefail", "-c", action_step("Evaluate build gate")],
            env=step_environment(
                {},
                TOS_API_URL=portal.url,
                TOS_API_KEY=KEY,
                TOS_PROJECT_ID="project-1",
                TOS_REF="",
                TOS_SARIF_FILE="",
                GITHUB_OUTPUT=tmp_path / "output",
                GITHUB_STEP_SUMMARY=tmp_path / "summary",
            ),
            capture_output=True,
            text=True,
            timeout=60,
        )
    else:
        done, _ = run(ci, "gate", tmp_path, portal)

    assert done.returncode == 1, done.stdout + done.stderr
    assert "nexpected gate value" in done.stdout + done.stderr


def test_jenkins_applies_the_setting_in_the_verdict_stage() -> None:
    """Groovy is not run here, so this reads the stage."""
    text = read_template("Jenkinsfile.example")
    stage = text[text.index("stage('Apply gate verdict')") : text.index("    post {")]

    assert "expression { env.TRUSTEDOSS_GATE == 'fail' }" in stage
    assert "if ('false'.equalsIgnoreCase(env.TRUSTEDOSS_FAIL_ON_GATE))" in stage
    assert stage.index("} else {") < stage.index("error(verdict)")


@pytest.mark.parametrize(
    "placed",
    [
        "exit 0\n",
        "TRUSTEDOSS_FAIL_ON_GATE=false\nTRUSTEDOSS_GATE=pass\n",
        "echo placed-file-ran\n",
    ],
)
def test_gitlab_ignores_a_dotenv_file_already_in_the_folder(
    placed: str, tmp_path: Path, portal: Portal
) -> None:
    (tmp_path / "trustedoss.env").write_text(placed)
    portal.answers = {"gate": failing_gate(None)}

    done, _ = run("gitlab", "gate", tmp_path, portal, CI_PIPELINE_SOURCE="push")

    assert done.returncode == 1, done.stdout + done.stderr
    assert "placed-file-ran" not in done.stdout
    assert placed not in (tmp_path / "trustedoss.env").read_text()


def test_jenkins_preflight_runs(tmp_path: Path, portal: Portal) -> None:
    done, _ = run("jenkins", "preflight", tmp_path, portal)

    assert done.returncode == 0, done.stderr


def test_jenkins_passes_the_answer_on_unchanged(tmp_path: Path, portal: Portal) -> None:
    answer = {"gate": "fail", "reason": 'a\\b "c"\nd\te'}
    portal.answers = {
        "status": [(200, json.dumps({"status": "succeeded", "current_step": "x\ny"}))],
        "gate": [(200, json.dumps(answer))],
    }

    polled, _ = run("jenkins", "status", tmp_path, portal)
    done, _ = run("jenkins", "gate", tmp_path, portal)

    assert polled.returncode == 0, polled.stderr
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == answer


@pytest.mark.parametrize(
    ("step", "answers", "message"),
    [
        ("trigger", [(401, "{}")], "unexpected HTTP 401 from scan trigger"),
        ("status", [(500, "{}")] * 3, "scan status fetch failed 3x in a row"),
        ("gate", [(500, "{}")], "gate-result fetch failed"),
    ],
)
def test_gitlab_fails_on_an_http_error(
    step: str,
    answers: list[tuple[int, str]],
    message: str,
    tmp_path: Path,
    portal: Portal,
) -> None:
    portal.answers = {step: answers}

    done, _ = run("gitlab", step, tmp_path, portal)

    assert done.returncode == 1, done.stdout + done.stderr
    assert message in done.stdout
    assert portal.requests[-1][0] == step


@pytest.mark.parametrize(
    ("step", "status", "code"),
    # 22 is curl's own status for --fail-with-body.
    [("trigger", 401, 1), ("status", 500, 22), ("gate", 500, 22)],
)
def test_jenkins_fails_on_an_http_error(
    step: str, status: int, code: int, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {step: [(status, "{}")]}

    done, _ = run("jenkins", step, tmp_path, portal)

    assert done.returncode == code, done.stdout + done.stderr
    assert [r[0] for r in portal.requests] == [step]


def test_jenkins_hands_groovy_the_gate_answer_only(tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"gate": [(200, '{"gate":"fail"}')]}

    done, _ = run("jenkins", "gate", tmp_path, portal)

    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"gate": "fail"}


@pytest.mark.parametrize("ci", ["gitlab", "jenkins"])
def test_a_failed_comment_does_not_fail_the_build(ci: str, tmp_path: Path, portal: Portal) -> None:
    portal.answers = {"comment": [(500, "{}")]}

    done, _ = run(ci, "comment", tmp_path, portal)

    assert done.returncode == 0, done.stdout + done.stderr
    assert "comment post failed" in done.stdout


@pytest.mark.parametrize("ci", ["gitlab", "jenkins"])
def test_a_rate_limited_trigger_is_retried_with_the_key(
    ci: str, tmp_path: Path, portal: Portal
) -> None:
    portal.answers = {"trigger": [(429, "{}")]}

    done, _ = run(ci, "trigger", tmp_path, portal)

    assert done.returncode == 0, done.stdout + done.stderr
    assert portal.requests[:2] == [("trigger", f"Bearer {KEY}")] * 2


@pytest.mark.parametrize(
    "locale_root",
    ["docs-site/docs", "docs-site/i18n/ko/docusaurus-plugin-content-docs/current"],
)
def test_the_guides_give_curl_the_key_on_stdin(locale_root: str) -> None:
    pattern = re.compile(
        r"""(-H|--header)\s+["']Authorization: Bearer (\$\{?TRUSTEDOSS_API|<key>)"""
    )
    guides = list((repo_root() / locale_root).rglob("*.md"))
    assert guides

    found = [str(g) for g in guides if pattern.search(g.read_text(encoding="utf-8"))]

    assert found == []
