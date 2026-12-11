"""LocalDockerExecutor — Android sidecar routing, fallback, cleanup.

No real Docker is spawned: ``run_with_line_streaming`` and ``subprocess.run`` are
stubbed. The actual 0→67-component Android gap was verified end-to-end on Colima
during increment-3 pre-verification; these tests pin the routing, the docker
command construction, and the force-remove cleanup.
"""

from __future__ import annotations

import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

from integrations import cdxgen as cdxgen_adapter
from integrations.scan_executor._docker_volume import DockerVolumeError
from integrations.scan_executor.base import SbomGenRequest
from integrations.scan_executor.local_docker import LocalDockerExecutor

_MOD = "integrations.scan_executor.local_docker"


def _request(tmp_path: Path, *, detected_env: str, **overrides: Any) -> SbomGenRequest:
    src = tmp_path / "source"
    src.mkdir(exist_ok=True)
    # A gradle file so android_compile_sdk resolves a real API for android cases.
    (src / "build.gradle").write_text(
        "android { compileSdk 33 }", encoding="utf-8"
    )
    kwargs: dict[str, Any] = {
        "scan_uuid": uuid.uuid4(),
        "source_dir": src,
        "output_dir": tmp_path / "cdxgen",
        "detected_env": detected_env,
    }
    kwargs.update(overrides)
    return SbomGenRequest(**kwargs)


@pytest.fixture
def _docker_present(monkeypatch: pytest.MonkeyPatch) -> None:
    # A minimal *hardened* working config: docker available, named volume set
    # (secure default), and unpinned :latest allowed (dev-style).
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: "/usr/bin/docker")
    monkeypatch.delenv("SCAN_DOCKER_VOLUME_STRATEGY", raising=False)  # default named
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "scan-workspace")
    monkeypatch.setenv("SCAN_WORKSPACE_MOUNT", "/tmp/trustedoss")
    monkeypatch.setenv("SCAN_ALLOW_UNPINNED_IMAGE", "1")
    monkeypatch.delenv("SCAN_SIDECAR_MEMORY", raising=False)
    monkeypatch.delenv("SCAN_SIDECAR_CPUS", raising=False)
    monkeypatch.delenv("SCAN_SIDECAR_NETWORK", raising=False)


def _stub_sidecar(
    monkeypatch: pytest.MonkeyPatch, *, returncode: int = 0, write_sbom: bool = True
) -> dict[str, Any]:
    """Stub run_with_line_streaming + subprocess.run; capture both."""
    captured: dict[str, Any] = {}

    def _fake_run_streaming(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured["cmd"] = cmd
        if write_sbom:
            # The SBOM path is the last-but-three argv element (… out spec).
            out = Path(cmd[-2])
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                '{"bomFormat":"CycloneDX","components":[{"name":"androidx.appcompat"}]}',
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(cmd, returncode, b"out", b"err")

    def _fake_subprocess_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured.setdefault("rm_calls", []).append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(f"{_MOD}.run_with_line_streaming", _fake_run_streaming)
    monkeypatch.setattr(f"{_MOD}.subprocess.run", _fake_subprocess_run)
    return captured


# --------------------------------------------------------------------------- #
# Fallback paths
# --------------------------------------------------------------------------- #


def test_non_android_falls_back_to_inprocess(
    scan_backend_mock: None, tmp_path: Path
) -> None:
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="python"))
    assert res.executor == "inprocess"


def test_mock_backend_falls_back_even_for_android(
    scan_backend_mock: None, tmp_path: Path
) -> None:
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "inprocess"


def test_android_without_docker_cli_falls_back(
    scan_backend_mock: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # mock backend short-circuits to the in-process fallback before the docker
    # check; force real mode so we exercise the missing-docker-CLI branch, while
    # the cdxgen adapter still resolves the mock fixture SBOM.
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: None)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "inprocess"


# --------------------------------------------------------------------------- #
# Android sidecar happy path + command construction
# --------------------------------------------------------------------------- #


def test_android_routes_to_sidecar(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))

    assert res.executor == "local_docker"
    assert res.detected_env == "android"
    # compileSdk 33 → API-tagged android image, latest tag.
    assert res.image == "ghcr.io/sktelecom/sbom-scanner-android-sdk33:latest"
    assert res.sbom["components"][0]["name"] == "androidx.appcompat"


def test_android_docker_command_shape(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    captured = _stub_sidecar(monkeypatch)
    req = _request(tmp_path, detected_env="android")
    LocalDockerExecutor().generate_sbom(req)

    cmd = captured["cmd"]
    assert cmd[:3] == ["docker", "run", "--rm"]
    # Secure default: named workspace mount only, NOT --volumes-from.
    assert "--volumes-from" not in cmd
    assert "-v" in cmd and "scan-workspace:/tmp/trustedoss" in cmd
    assert "--security-opt" in cmd and "no-new-privileges" in cmd
    assert f"bomlens-portal-scan-{req.scan_uuid.hex}" in cmd
    assert "ghcr.io/sktelecom/sbom-scanner-android-sdk33:latest" in cmd
    # Inline build-prep: the gradle script body is passed via `sh -c <script>`.
    assert cmd[cmd.index("-c") + 1].lstrip().startswith("#!/bin/sh")
    # argv tail: build-prep <src> <out> <spec>
    assert str(req.source_dir) in cmd
    assert cmd[-1] == req.spec_version


def test_android_command_is_capability_hardened(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """Drops ALL caps and restores only the minimal build set (no privesc)."""
    monkeypatch.delenv("SCAN_SIDECAR_CAP_DROP", raising=False)
    monkeypatch.delenv("SCAN_SIDECAR_CAP_ADD", raising=False)
    captured = _stub_sidecar(monkeypatch)
    LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))

    cmd = captured["cmd"]
    assert "no-new-privileges" in cmd
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    added = {cmd[i + 1] for i, a in enumerate(cmd) if a == "--cap-add"}
    assert {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"} <= added
    # The dangerous Docker defaults a scan never needs must NOT be re-added.
    assert not ({"NET_RAW", "SYS_ADMIN", "MKNOD", "NET_BIND_SERVICE"} & added)


def test_sidecar_env_never_forwards_worker_secrets(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """Worker secrets must never reach the untrusted-build sidecar's -e flags."""
    secrets = {
        "SECRET_KEY": "supersecret-key-value",
        "DATABASE_URL": "postgresql://u:p@db/trusted",
        "SLACK_WEBHOOK_URL": "https://hooks.slack.com/leak",
        "TEAMS_WEBHOOK_URL": "https://teams/leak",
        "JIRA_TOKEN": "jira-token-leak",
    }
    for k, v in secrets.items():
        monkeypatch.setenv(k, v)

    captured = _stub_sidecar(monkeypatch)
    LocalDockerExecutor().generate_sbom(
        _request(tmp_path, detected_env="android", fetch_license=True, verbose=True)
    )

    blob = "\x00".join(captured["cmd"])
    for name, value in secrets.items():
        assert name not in blob, f"secret name {name} leaked into sidecar command"
        assert value not in blob, f"secret value for {name} leaked into sidecar command"
    # Only the three curated, benign vars are forwarded.
    e_values = [captured["cmd"][i + 1] for i, a in enumerate(captured["cmd"]) if a == "-e"]
    assert e_values == ["HOME=/tmp/sbomhome", "FETCH_LICENSE=true", "CDXGEN_DEBUG_MODE=debug"]


def test_force_remove_runs_on_success(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    captured = _stub_sidecar(monkeypatch)
    req = _request(tmp_path, detected_env="android")
    LocalDockerExecutor().generate_sbom(req)
    rm_calls = captured.get("rm_calls", [])
    assert ["docker", "rm", "-f", f"bomlens-portal-scan-{req.scan_uuid.hex}"] in rm_calls


# --------------------------------------------------------------------------- #
# Android sidecar failure modes
# --------------------------------------------------------------------------- #


def test_sidecar_nonzero_raises_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    captured = _stub_sidecar(monkeypatch, returncode=1, write_sbom=False)
    req = _request(tmp_path, detected_env="android")
    with pytest.raises(cdxgen_adapter.CdxgenFailed):
        LocalDockerExecutor().generate_sbom(req)
    # finally still force-removes the container.
    assert captured.get("rm_calls")


def test_sidecar_missing_sbom_raises(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    _stub_sidecar(monkeypatch, returncode=0, write_sbom=False)
    with pytest.raises(cdxgen_adapter.CdxgenFailed):
        LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))


def test_sidecar_timeout_raises_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    captured: dict[str, Any] = {}

    def _raise_timeout(cmd: list[str], **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd, 1)

    def _fake_rm(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured.setdefault("rm_calls", []).append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(f"{_MOD}.run_with_line_streaming", _raise_timeout)
    monkeypatch.setattr(f"{_MOD}.subprocess.run", _fake_rm)

    with pytest.raises(cdxgen_adapter.CdxgenTimeout):
        LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert captured.get("rm_calls"), "timeout path must still force-remove the container"


def test_volume_unresolved_falls_back(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """A volume-resolution error degrades to in-process rather than failing."""
    # LocalDocker proceeds to the android path (sees "real"), while the cdxgen
    # adapter used by the in-process fallback resolves the mock fixture SBOM.
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "mock")

    def _boom() -> list[str]:
        raise DockerVolumeError("no volume")

    monkeypatch.setattr(f"{_MOD}.volume_run_args", _boom)

    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "inprocess"


def test_unpinned_image_falls_back_to_inprocess(
    scan_backend_mock: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An unpinned :latest image is refused (rule #9) → in-process fallback."""
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: "/usr/bin/docker")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "scan-workspace")
    monkeypatch.delenv("SCAN_ALLOW_UNPINNED_IMAGE", raising=False)  # default: refuse
    monkeypatch.setenv("SCAN_ANDROID_IMAGE_TAG", "latest")

    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "inprocess"


def test_pinned_image_tag_routes_to_sidecar(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """A semver-pinned tag (not :latest) is accepted even without the dev override."""
    monkeypatch.delenv("SCAN_ALLOW_UNPINNED_IMAGE", raising=False)
    monkeypatch.setenv("SCAN_ANDROID_IMAGE_TAG", "v1.2.3")
    captured = _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "local_docker"
    assert "ghcr.io/sktelecom/sbom-scanner-android-sdk33:v1.2.3" in captured["cmd"]


@pytest.mark.parametrize("bad", ["4g --privileged", "-x", "a b", "\t2"])
def test_unsafe_env_value_falls_back(
    scan_backend_mock: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad: str
) -> None:
    """A flag-smuggling env value is rejected (no token splitting) → fallback."""
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: "/usr/bin/docker")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "scan-workspace")
    monkeypatch.setenv("SCAN_ALLOW_UNPINNED_IMAGE", "1")
    monkeypatch.setenv("SCAN_SIDECAR_MEMORY", bad)

    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "inprocess"


def test_command_never_emits_dangerous_flags(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """The create payload we build must never grant a host-escape (review #3)."""
    captured = _stub_sidecar(monkeypatch)
    LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))

    tokens = captured["cmd"]
    joined = " ".join(tokens)
    assert "--privileged" not in tokens
    assert "--ipc" not in tokens
    assert "--device" not in tokens
    # --pid=host / --pid host (but --pids-limit is fine).
    assert not any(t == "--pid" or t.startswith("--pid=") for t in tokens)
    assert "SYS_ADMIN" not in joined
    assert "unconfined" not in joined  # no seccomp/apparmor=unconfined
    # No host root bind mount.
    assert not any(t.startswith("/:") or ":/host" in t for t in tokens)


def test_resource_bounds_default_on(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    captured = _stub_sidecar(monkeypatch)
    LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    cmd = captured["cmd"]
    assert cmd[cmd.index("--memory") + 1] == "4g"
    assert cmd[cmd.index("--cpus") + 1] == "2"


def test_sidecar_is_labelled_for_reaping(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    captured = _stub_sidecar(monkeypatch)
    req = _request(tmp_path, detected_env="android")
    LocalDockerExecutor().generate_sbom(req)
    labels = {captured["cmd"][i + 1] for i, a in enumerate(captured["cmd"]) if a == "--label"}
    assert "bomlens_portal.role=scan-sidecar" in labels
    assert f"bomlens_portal.scan={req.scan_uuid.hex}" in labels


# --------------------------------------------------------------------------- #
# Generalized language routing (increment 5)
# --------------------------------------------------------------------------- #


def test_default_routes_android_only(
    scan_backend_mock: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """node has detection parity in-worker, so it is NOT routed by default."""
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: "/usr/bin/docker")
    monkeypatch.delenv("SCAN_LOCAL_DOCKER_ENVS", raising=False)  # default "android"
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="node"))
    assert res.executor == "inprocess"


def test_widened_set_routes_node_to_cdxgen_image(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """SCAN_LOCAL_DOCKER_ENVS can opt a language into sidecar routing."""
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "android,node")
    monkeypatch.delenv("CDXGEN_IMAGE_TAG", raising=False)
    captured = _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="node"))

    assert res.executor == "local_docker"
    assert res.detected_env == "node"
    # cdxgen language image, pinned by the v12 tag (no SCAN_ALLOW_UNPINNED needed).
    assert res.image == "ghcr.io/cyclonedx/cdxgen-node20:v12"
    assert "ghcr.io/cyclonedx/cdxgen-node20:v12" in captured["cmd"]


def test_all_sentinel_routes_an_unlisted_environment(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """SCAN_LOCAL_DOCKER_ENVS=all routes everything, not just an enumerated set.

    self-resource-validation-plan-2026-08-30.md §6-3: scanning source that
    isn't trusted (e.g. a public-repo cohort) needs every ecosystem isolated,
    and a hand-written list is one missed language away from an unsandboxed
    build. python is a stand-in for "some language the operator forgot to
    list", and it is deliberately not one of the languages named in the other
    SCAN_LOCAL_DOCKER_ENVS examples in this file.
    """
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "all")
    monkeypatch.delenv("CDXGEN_IMAGE_TAG", raising=False)
    captured = _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="python"))

    assert res.executor == "local_docker"
    assert res.image == "ghcr.io/cyclonedx/cdxgen-python312:v12"
    assert "ghcr.io/cyclonedx/cdxgen-python312:v12" in captured["cmd"]


def test_all_sentinel_is_case_insensitive(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "ALL")
    _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="ruby"))
    assert res.executor == "local_docker"


def test_all_combined_with_other_tokens_still_routes_everything(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """security review finding: "all" only matched the whole trimmed string,
    so a natural-looking value like "android,all" (combining the two forms
    the docs show side by side) fell through to the per-token branch and
    produced {"android", "all"} -- functionally identical to "android" alone,
    since no detected_env is ever literally "all". python here stands in for
    any environment that isn't android, to prove the combined form still
    isolates it rather than silently degrading to android-only coverage."""
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "android,all")
    _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="python"))
    assert res.executor == "local_docker"


def test_blank_value_falls_back_to_default_instead_of_routing_nothing(
    scan_backend_mock: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """security review finding: os.getenv(name, default) only substitutes the
    default when the variable is unset, not when it is set to blank, so an
    explicitly empty SCAN_LOCAL_DOCKER_ENVS would otherwise parse to an empty
    set (route nothing) -- dropping even the default's Android isolation
    rather than falling back to it.

    scan_backend_mock keeps the inprocess fallback from spawning a real
    cdxgen subprocess; the scan_backend_mode override is local_docker's own
    top-level mock-mode short-circuit, which must stay off here so the
    routing decision this test is about actually runs (matching
    test_default_routes_android_only's pattern)."""
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "")
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: "/usr/bin/docker")
    # node still falls back to inprocess (blank resolved to the "android"-only
    # default, not to routing everything).
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="node"))
    assert res.executor == "inprocess"


def test_whitespace_only_value_falls_back_to_default(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "   ")
    _stub_sidecar(monkeypatch)
    # android is still routed (the fallback default), proving the blank value
    # did not silently disable isolation altogether.
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="android"))
    assert res.executor == "local_docker"


def test_routed_envs_returns_none_for_all_sentinel(monkeypatch: pytest.MonkeyPatch) -> None:
    """Direct unit test on the sentinel contract, so a future refactor that
    changes what "route everything" is represented by (e.g. frozenset({"*"}))
    is caught here rather than only via _is_routed's behavior."""
    from integrations.scan_executor.local_docker import _routed_envs

    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "all")
    assert _routed_envs() is None

    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "android")
    assert _routed_envs() == frozenset({"android"})


def test_all_sentinel_routes_the_allinone_fallback_environments(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """cpp/mixed/unknown have no per-language image and fall back to the
    all-in-one image; the all-in-one image is pinned by default, so this
    needs no SCAN_ALLOW_UNPINNED_IMAGE override to route."""
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "all")
    monkeypatch.delenv("SCAN_ALLOW_UNPINNED_IMAGE", raising=False)
    captured = _stub_sidecar(monkeypatch)
    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="unknown"))

    assert res.executor == "local_docker"
    assert res.image == "ghcr.io/cyclonedx/cdxgen:v12.5.0"
    assert "ghcr.io/cyclonedx/cdxgen:v12.5.0" in captured["cmd"]


def test_language_image_is_pinned_without_allow_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A cdxgen language image (:v12) is pinned, so it routes even with the dev
    override OFF (only android's :latest needs the override)."""
    monkeypatch.setattr(f"{_MOD}.scan_backend_mode", lambda: "real")
    monkeypatch.setattr(f"{_MOD}.shutil.which", lambda _n: "/usr/bin/docker")
    monkeypatch.setenv("SCAN_WORKSPACE_VOLUME", "scan-workspace")
    monkeypatch.setenv("SCAN_LOCAL_DOCKER_ENVS", "go")
    monkeypatch.delenv("SCAN_ALLOW_UNPINNED_IMAGE", raising=False)  # OFF
    monkeypatch.delenv("CDXGEN_IMAGE_TAG", raising=False)
    captured = _stub_sidecar(monkeypatch)

    res = LocalDockerExecutor().generate_sbom(_request(tmp_path, detected_env="go"))
    assert res.executor == "local_docker"
    assert "ghcr.io/cyclonedx/cdxgen-debian-golang124:v12" in captured["cmd"]


def test_git_scan_targets_resolved_project_root_not_outer_source_dir(
    monkeypatch: pytest.MonkeyPatch, _docker_present: None, tmp_path: Path
) -> None:
    """K-f2: for a git scan the clone lands a level below source_dir, so the
    gradle files (and the sidecar's single-dir scan) must use the resolved
    project_root — detection is non-recursive and the sidecar does not `-r`.

    Here the OUTER source_dir has no gradle; the INNER project_root declares
    compileSdk 34. The sidecar must (a) resolve the sdk34 image from the inner
    root, and (b) pass the inner root as the scan target — never the outer dir.
    """
    captured = _stub_sidecar(monkeypatch)
    outer = tmp_path / "source"
    outer.mkdir()
    inner = outer / "repo"
    inner.mkdir()
    # gradle only in the inner clone root, with a DIFFERENT api than the helper's.
    (inner / "build.gradle").write_text(
        "android { compileSdk 34 }", encoding="utf-8"
    )

    req = SbomGenRequest(
        scan_uuid=uuid.uuid4(),
        source_dir=outer,
        output_dir=tmp_path / "cdxgen",
        detected_env="android",
        project_root=inner,
    )
    res = LocalDockerExecutor().generate_sbom(req)

    cmd = captured["cmd"]
    # (a) compileSdk read from the inner root → sdk34 image, not the default.
    assert res.image == "ghcr.io/sktelecom/sbom-scanner-android-sdk34:latest"
    assert "ghcr.io/sktelecom/sbom-scanner-android-sdk34:latest" in cmd
    # (b) the sidecar scans the inner root, and the outer dir is NOT the target.
    assert str(inner) in cmd
    assert str(outer) not in cmd


def test_effective_root_defaults_to_source_dir_when_project_root_unset() -> None:
    # Non-git / zip-upload case: the two coincide, so effective_root is source_dir.
    req = SbomGenRequest(
        scan_uuid=uuid.uuid4(),
        source_dir=Path("/w/source"),
        output_dir=Path("/w/out"),
    )
    assert req.effective_root == Path("/w/source")
    req2 = SbomGenRequest(
        scan_uuid=uuid.uuid4(),
        source_dir=Path("/w/source"),
        output_dir=Path("/w/out"),
        project_root=Path("/w/source/repo"),
    )
    assert req2.effective_root == Path("/w/source/repo")
