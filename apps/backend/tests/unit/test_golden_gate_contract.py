"""The golden gate's three vocabularies must agree.

The nightly workflow (``.github/workflows/golden-nightly.yml``), the committed
baselines and the in-repo fixtures each carry the list of golden fixture names.
The nightly runs only in CI, so a name that drifts between them would show up
as a skipped case or a green run that compared nothing, and nothing in the PR
run would say so.
"""

from __future__ import annotations

import io
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[4]
GOLDEN = REPO / "apps/backend/tests/e2e/golden"
WORKFLOW = REPO / ".github/workflows/golden-nightly.yml"

sys.path.insert(0, str(GOLDEN))
import check_trivy_db  # noqa: E402
import run_golden as rg  # noqa: E402


def _shards() -> list[dict]:
    workflow = yaml.safe_load(WORKFLOW.read_text())
    shards: list[dict] = workflow["jobs"]["golden"]["strategy"]["matrix"]["include"]
    return shards


def _shard_names() -> list[str]:
    return [n for shard in _shards() for n in shard["names"].split()]


def _baselines() -> set[str]:
    return {p.stem for p in rg.BASELINE_DIR.glob("*.json")}


def _fixtures() -> set[str]:
    root = GOLDEN / "fixtures"
    return {p.name for p in root.iterdir() if p.is_dir()}


def test_every_shard_name_has_a_baseline_and_a_fixture() -> None:
    names = _shard_names()
    assert names, "the nightly has no shard names, so it compares nothing"
    assert set(names) <= _baselines(), sorted(set(names) - _baselines())
    assert set(names) <= _fixtures(), sorted(set(names) - _fixtures())


def test_no_name_is_owned_by_two_shards() -> None:
    names = _shard_names()
    assert len(names) == len(set(names)), sorted(n for n in set(names) if names.count(n) > 1)


def test_every_baseline_belongs_to_a_shard() -> None:
    # A baseline outside every shard is never compared, and the nightly stays
    # green. Either side drifting fails here, not in CI.
    assert _baselines() == set(_shard_names())


def test_bomlens_baselines_cover_the_same_names() -> None:
    folder = rg.baseline_dir("bomlens")
    assert {p.stem for p in folder.glob("*.json")} == set(_shard_names())


@pytest.mark.parametrize(
    "path", sorted(rg.baseline_dir("bomlens").glob("*.json")), ids=lambda p: p.stem
)
def test_a_bomlens_baseline_was_recorded_on_bomlens(path: Path) -> None:
    # Without the engine record, a run dispatched in-process could match it.
    assert json.loads(path.read_text())["engine"] == "bomlens"


def test_an_in_process_baseline_has_no_engine_record() -> None:
    for path in rg.baseline_dir("inprocess").glob("*.json"):
        assert "engine" not in json.loads(path.read_text()), path.name


def test_an_unknown_engine_is_an_error() -> None:
    with pytest.raises(ValueError, match="bomlen"):
        rg.baseline_dir("bomlen")


def test_engine_fields_record_the_engine_that_ran() -> None:
    row = {
        "metadata": {
            "scan_engine": {"name": "bomlens"},
            "stage_outcomes": {"scancode": {"reason": "timeout"}},
        }
    }
    assert rg.engine_fields(row) == {
        "engine": "bomlens",
        "stage_outcomes": {"scancode": "timeout"},
    }
    assert rg.engine_fields({"metadata": {}}) == {}


def test_the_two_schedules_pick_their_engine() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text())
    triggers = workflow.get("on", workflow.get(True))
    daily, weekly = [s["cron"] for s in triggers["schedule"]]
    assert daily == "0 18 * * *"
    engine = workflow["jobs"]["golden"]["env"]["GOLDEN_ENGINE"]
    # The in-process choice is keyed on the weekly cron's exact text; any
    # other schedule falls through to bomlens.
    assert f"github.event.schedule == '{weekly}'" in engine
    assert daily not in engine
    assert engine.endswith("&& 'inprocess' || 'bomlens' }}")
    assert triggers["workflow_dispatch"]["inputs"]["engine"]["default"] == "bomlens"
    alert = workflow["jobs"]["nightly-alert"]["steps"][-1]["with"]
    for key in ("label", "title"):
        assert f"github.event.schedule == '{weekly}'" in alert[key]


def test_the_engine_is_switched_before_the_gate_compares() -> None:
    names = [s.get("name", "") for s in _golden_job()["steps"]]
    switch = names.index("Switch the stack to the BomLens engine")
    assert names.index("Shadow pass 1: in-process engine") < switch
    assert switch < names.index("Golden drift gate (real engine)")
    assert switch < names.index("Regenerate baselines (review the diff before committing)")
    assert switch < names.index("Shadow pass 2: BomLens engine")


def test_container_images_stay_out_of_the_gate_and_its_names() -> None:
    # The engine comparison run's images (job golden-containers) have no
    # baseline and no shard; their captures land in the same folders as the
    # source fixtures', so a shared name would overwrite one with the other.
    images = {i["name"] for i in rg.load_images()}
    assert images
    assert not images & (_baselines() | _fixtures() | set(_shard_names()))
    workflow = yaml.safe_load(WORKFLOW.read_text())
    assert "containers" not in {s["shard"] for s in _shards()}
    assert workflow["jobs"]["golden-containers"]["env"]["GOLDEN_SHARD"] == "containers"


def test_the_nightly_is_strict_and_scheduled() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text())
    # PyYAML reads the bare key `on` as the boolean True.
    triggers = workflow.get("on", workflow.get(True))
    assert "schedule" in triggers, "a workflow nobody triggers is what was deleted in 7c98b8a"
    steps = workflow["jobs"]["golden"]["steps"]
    gate_step = next(s for s in steps if s.get("name", "").startswith("Golden drift gate"))
    assert gate_step["env"]["GOLDEN_STRICT"] == "1"


def test_the_stack_the_nightly_boots_runs_scancode() -> None:
    # docker-compose.dev.yml gives celery-worker SCANCODE_MAX_FILES "0", which
    # makes every scan skip licence detection. The nightly layers an override
    # over it; if the override, the service name or the COMPOSE_FILE wiring
    # drifts, baselines silently lose their detected licences.
    workflow = yaml.safe_load(WORKFLOW.read_text())
    compose_files = workflow["jobs"]["golden"]["env"]["COMPOSE_FILE"].split(":")
    assert compose_files[0] == "docker-compose.dev.yml"
    override_path = REPO / compose_files[1]
    assert override_path == GOLDEN / "compose.scancode.yml"

    dev = yaml.safe_load((REPO / "docker-compose.dev.yml").read_text())
    override = yaml.safe_load(override_path.read_text())
    assert set(override["services"]) <= set(dev["services"])
    value = override["services"]["celery-worker"]["environment"]["SCANCODE_MAX_FILES"]
    assert value.endswith(":-20000}"), value

    # The override is only needed while the dev file still zeroes the ceiling.
    # If that line goes away, delete the override and this test with it.
    assert dev["services"]["celery-worker"]["environment"]["SCANCODE_MAX_FILES"] == "0"


LOCK = GOLDEN / "trivy-db.lock.json"
TRIVY_DB_OVERRIDE = GOLDEN / "compose.trivy-db.yml"


def _golden_job() -> dict:
    job: dict = yaml.safe_load(WORKFLOW.read_text())["jobs"]["golden"]
    return job


class TestPinnedTrivyDatabase:
    """Issue #549: the gate must not read the live advisory database.

    The python-pip baseline flipped to a failing gate the night a critical
    advisory was published against its certifi pin. The nightly now seeds a
    database fixed by sha256 from the Actions cache and keeps the worker from
    downloading another, so each link of that chain is asserted here.
    """

    def test_the_lock_fixes_the_database_bytes_and_their_source(self) -> None:
        lock = json.loads(LOCK.read_text())
        assert re.fullmatch(r"[0-9a-f]{64}", lock["sha256"]), lock
        # A tag moves; a reseed can only reproduce the bytes from a digest.
        assert re.fullmatch(r"ghcr\.io/aquasecurity/trivy-db@sha256:[0-9a-f]{64}", lock["source"])

    def test_a_cache_miss_fails_instead_of_reading_the_live_database(self) -> None:
        steps = _golden_job()["steps"]
        by_name = {s.get("name"): s for s in steps}
        restore = by_name["Restore the pinned Trivy database"]
        assert restore["uses"].startswith("actions/cache/restore@")
        # An exact key only: a restore-keys prefix would accept another database.
        assert set(restore["with"]) == {"path", "key"}
        assert restore["with"]["key"] == "golden-trivy-db-${{ steps.trivydb.outputs.sha256 }}"
        verify = by_name["Verify the pinned Trivy database"]["run"]
        assert 'if [ "$CACHE_HIT" != "true" ]; then' in verify
        assert "sha256sum" in verify
        # Nothing in the shard downloads a database itself.
        assert not any("oras" in (s.get("run") or "") for s in steps)

    def test_the_worker_does_not_download_a_database_outside_a_shadow_run(self) -> None:
        job = _golden_job()
        compose_files = job["env"]["COMPOSE_FILE"].split(":")
        assert (REPO / compose_files[-1]) == TRIVY_DB_OVERRIDE
        override = yaml.safe_load(TRIVY_DB_OVERRIDE.read_text())
        value = override["services"]["celery-worker"]["environment"][
            "TRIVY_DB_BOOTSTRAP_ON_START"
        ]
        # Unset means pinned: the gate never depends on the flag being passed.
        assert value == "${GOLDEN_LIVE_TRIVY_DB:-false}"
        live = job["env"]["GOLDEN_LIVE_TRIVY_DB"]
        assert live == "${{ github.event.inputs.shadow == 'true' && 'true' || 'false' }}"

    def test_the_pinned_database_is_seeded_before_the_worker_starts(self) -> None:
        steps = _golden_job()["steps"]
        names = [s.get("name", "") for s in steps]
        resolve = names.index("Resolve the pinned Trivy database")
        restore = names.index("Restore the pinned Trivy database")
        verify = names.index("Verify the pinned Trivy database")
        seed = names.index("Seed the worker's Trivy cache")
        start = names.index("Bring up backend + worker")
        assert resolve < restore < verify < seed < start
        for i in (resolve, restore, verify, seed):
            assert steps[i]["if"] == "env.SHADOW != 'true'"
        assert "$TRIVY_DB_LOCK" in steps[resolve]["run"]
        workflow_env = yaml.safe_load(WORKFLOW.read_text())["env"]
        assert REPO / workflow_env["TRIVY_DB_LOCK"] == LOCK
        assert "/var/lib/trivy/db" in steps[seed]["run"]

    def test_the_shard_fails_when_the_worker_read_another_database(self) -> None:
        steps = {s.get("name"): s for s in _golden_job()["steps"]}
        step = steps["Trivy database the scans read"]
        assert "steps.trivydb-verify.outcome == 'success'" in step["if"]
        assert step["env"]["PINNED_UPDATED_AT"] == "${{ steps.trivydb-seed.outputs.updated_at }}"
        seed = steps["Seed the worker's Trivy cache"]
        # The seed step restamps UpdatedAt for BomLens only, from the verified value.
        assert seed["env"]["PINNED_UPDATED_AT"] == "${{ steps.trivydb-verify.outputs.updated_at }}"
        assert 'if [ "$GOLDEN_ENGINE" = "bomlens" ]; then' in seed["run"]
        assert 'echo "updated_at=$updated"' in seed["run"]
        check = [ln for ln in step["run"].splitlines() if "check_trivy_db.py" in ln]
        # Its exit status must reach the step: no `|| true` swallowing it.
        assert check and not any("||" in ln for ln in check), check
        assert "pipefail" in step["run"]
        verify = steps["Verify the pinned Trivy database"]["run"]
        assert ".db_updated_at" in verify

    def test_the_lock_records_the_updated_at_the_check_compares(self) -> None:
        lock = json.loads(LOCK.read_text())
        metadata = json.dumps({"Version": 2, "UpdatedAt": lock["db_updated_at"]})
        assert check_trivy_db.mismatch(metadata, lock["db_updated_at"]) is None

    def test_a_refresh_regenerates_baselines(self) -> None:
        # A new database with the old baselines is a red nightly the next
        # day; the refresh dispatch therefore always re-records them.
        update = _golden_job()["env"]["UPDATE_BASELINES"]
        assert "refresh_trivy_db == 'true'" in update
        assert "update_baselines == 'true'" in update


def _component(finding: str) -> str:
    """The component name a finding (``id|name@version|severity``) is reported on."""
    return finding.split("|", 2)[1].split("@", 1)[0]


class TestFindingsAreGated:
    """The baselines carry the findings, so the matcher is under the gate."""

    def test_baselines_carry_findings(self) -> None:
        # python-pip pins requests 2.28.0 and urllib3 1.26.20 on purpose; an
        # empty list there means the capture read nothing, not a clean tree.
        baseline = json.loads((rg.BASELINE_DIR / "python-pip.json").read_text())
        found = baseline["vulnerabilities"]
        assert any("|requests@2.28.0|" in f for f in found), found
        assert baseline["vulnerabilities_count"] == len(found)

    @pytest.mark.parametrize("name", sorted(p.stem for p in rg.BASELINE_DIR.glob("*.json")))
    def test_dropping_one_component_findings_is_drift(self, name: str) -> None:
        want = json.loads((rg.BASELINE_DIR / f"{name}.json").read_text())
        found = want.get("vulnerabilities")
        assert isinstance(found, list), "baseline predates the findings capture"
        if not found:
            pytest.skip(f"{name} has no findings under the pinned database")
        # A matcher regression for one package: its findings vanish.
        target = _component(found[0])
        got = dict(want, vulnerabilities=[f for f in found if _component(f) != target])
        assert "vulnerabilities" in rg.drift(got, want)

    def test_a_count_alone_is_drift(self) -> None:
        want = json.loads((rg.BASELINE_DIR / "python-pip.json").read_text())
        got = dict(want, vulnerabilities_count=want["vulnerabilities_count"] + 1)
        assert rg.drift(got, want) == ["vulnerabilities_count"]

    def test_identical_captures_do_not_drift(self) -> None:
        want = json.loads((rg.BASELINE_DIR / "python-pip.json").read_text())
        assert rg.drift(json.loads(json.dumps(want)), want) == []


class TestVulnerabilityFindings:
    def test_unreadable_rows_stay_none(self) -> None:
        assert rg.vulnerability_findings(None) is None

    def test_rows_normalise_sorted_with_severity(self) -> None:
        rows = [
            {"cve_id": "CVE-2", "affected_component_name": "b",
             "affected_component_version": "2", "severity": "high"},
            {"cve_id": "CVE-1", "affected_component_name": "a",
             "affected_component_version": "1", "severity": "critical"},
        ]
        assert rg.vulnerability_findings(rows) == ["CVE-1|a@1|critical", "CVE-2|b@2|high"]


class TestCheckTrivyDb:
    """check_trivy_db is what makes the pin fail a shard instead of only print."""

    # metadata.json as the seeded worker reports it (gate run 39972233108).
    PINNED = (
        '{"Version":2,"NextUpdate":"2026-10-24T13:13:41.529244154Z",'
        '"UpdatedAt":"2026-10-23T13:13:41.529244645Z",'
        '"DownloadedAt":"0001-01-01T00:00:00Z"}'
    )
    LOCKED = "2026-10-23T13:13:41.529244645Z"

    def test_the_seeded_database_passes(self) -> None:
        assert check_trivy_db.mismatch(self.PINNED, self.LOCKED) is None

    def test_a_live_download_fails(self) -> None:
        # What the worker holds after downloading the next day's database.
        live = self.PINNED.replace("2026-10-23T13:13:41.529244645Z", "2026-10-24T13:02:11.1Z")
        reason = check_trivy_db.mismatch(live, self.LOCKED)
        assert reason is not None and "2026-10-24T13:02:11.1Z" in reason

    @pytest.mark.parametrize("text", ["", "not json", "[]", '{"Version":2}'])
    def test_unreadable_metadata_fails(self, text: str) -> None:
        assert check_trivy_db.mismatch(text, self.LOCKED) is not None

    def test_an_empty_expectation_fails(self) -> None:
        assert check_trivy_db.mismatch(self.PINNED, "") is not None

    def test_main_exit_codes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(self.PINNED))
        assert check_trivy_db.main(["x", self.LOCKED]) == 0
        monkeypatch.setattr(sys, "stdin", io.StringIO(self.PINNED))
        assert check_trivy_db.main(["x", "2026-10-24T00:00:00Z"]) == 1
        assert check_trivy_db.main(["x"]) == 2


class TestParseNames:
    AVAILABLE = ["node", "maven", "go"]

    def test_empty_means_every_baseline(self) -> None:
        assert rg.parse_names("", self.AVAILABLE) == self.AVAILABLE

    def test_space_and_comma_separators(self) -> None:
        assert rg.parse_names("node, go maven", self.AVAILABLE) == ["node", "go", "maven"]

    def test_unknown_name_is_an_error_not_a_smaller_run(self) -> None:
        with pytest.raises(ValueError, match="nod"):
            rg.parse_names("nod", self.AVAILABLE)


class TestStrict:
    @pytest.mark.parametrize("value", ["1", "true", "yes"])
    def test_on(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv("GOLDEN_STRICT", value)
        assert rg.strict_from_env() is True

    @pytest.mark.parametrize("value", ["", "0", "false"])
    def test_off(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv("GOLDEN_STRICT", value)
        assert rg.strict_from_env() is False

    def test_unset_is_off(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("GOLDEN_STRICT", raising=False)
        assert rg.strict_from_env() is False
