#!/usr/bin/env python3
"""Golden-fixture scan harness — Tier 1 of the test-hardening plan.

Drives each baseline-scan fixture through the REAL portal pipeline (cdxgen → scancode
→ Trivy → preserve) over the live HTTP API, captures a *normalised* snapshot of
the scan output (components incl. transitive, license categories, source-tree,
NOTICE/SBOM/PDF availability), and diffs it against a committed baseline.

Why this exists: the fixtures e2e session proved that mocked unit/integration
tests pass while real-tool output drifts (spurious ``pkg:nix`` components,
compound-SPDX mis-classification). Asserting on *normalised output content*
against a baseline catches exactly that drift.

stdlib only (urllib / zipfile / json) so it runs on the host, in the backend
container, or in CI with no extra deps.

Usage:
  python run_golden.py --api http://localhost:8000 --fixtures <dir> \
      --names scancode-mixed-policy gradle maven ...
  python run_golden.py ... --update      # (re)write baselines instead of diffing
  python run_golden.py ... --shadow-out <dir>   # record for shadow_report.py
  python run_golden.py --api ... --images container_images.json --shadow-out <dir>
      # engine comparison run only: scan the listed container images

Exit code 0 = all match (or baselines written); 1 = drift / error.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

DEFAULT_API = os.getenv("GOLDEN_API", "http://localhost:8000")
DEFAULT_EMAIL = os.getenv("GOLDEN_EMAIL", "e2e-admin@trustedoss.dev")
DEFAULT_PASSWORD = os.getenv("GOLDEN_PASSWORD", "E2eAdminPass2026")
DEFAULT_TEAM = os.getenv("GOLDEN_TEAM", "")

#: Baseline folder per scan engine. The engines report different things, so
#: each is compared only with its own output.
BASELINE_FOLDERS = {"inprocess": "baselines", "bomlens": "baselines-bomlens"}


def baseline_dir(engine: str) -> Path:
    """The baseline folder of ``engine``; an unknown engine is an error."""
    if engine not in BASELINE_FOLDERS:
        raise ValueError(f"GOLDEN_ENGINE={engine!r}: use one of {sorted(BASELINE_FOLDERS)}")
    return Path(__file__).resolve().parent / BASELINE_FOLDERS[engine]


BASELINE_DIR = baseline_dir(os.getenv("GOLDEN_ENGINE") or "inprocess")
POLL_TIMEOUT_S = int(os.getenv("GOLDEN_POLL_TIMEOUT", "240"))


def parse_names(raw: str, available: list[str]) -> list[str]:
    """Resolve ``GOLDEN_NAMES`` (space or comma separated) against the baselines.

    Empty means every baseline. A name with no baseline is an error rather than
    a silently smaller run: a typo in a workflow shard would otherwise shrink
    the gate to nothing and still report green.
    """
    wanted = [n for n in raw.replace(",", " ").split() if n]
    if not wanted:
        return list(available)
    unknown = sorted(set(wanted) - set(available))
    if unknown:
        raise ValueError(f"GOLDEN_NAMES has no baseline for: {', '.join(unknown)}")
    return wanted


def strict_from_env() -> bool:
    """``GOLDEN_STRICT=1``: an unreachable stack or missing fixture fails the case.

    The default (skip) suits a developer without the stack. In the nightly
    workflow a skip is a hole: the run is green and nothing was compared.
    """
    return os.getenv("GOLDEN_STRICT", "") not in ("", "0", "false")


# ---------------------------------------------------------------------------
# Tiny stdlib HTTP helpers
# ---------------------------------------------------------------------------
def _req(method, url, *, token=None, json_body=None, raw_body=None, ctype=None):
    headers = {}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif raw_body is not None:
        data = raw_body
        if ctype:
            headers["Content-Type"] = ctype
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def _multipart_zip(field, filename, zbytes):
    boundary = f"----golden{uuid.uuid4().hex}"
    body = io.BytesIO()
    body.write(f"--{boundary}\r\n".encode())
    body.write(
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'.encode()
    )
    body.write(b"Content-Type: application/zip\r\n\r\n")
    body.write(zbytes)
    body.write(f"\r\n--{boundary}--\r\n".encode())
    return body.getvalue(), f"multipart/form-data; boundary={boundary}"


def _zip_dir(src: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(src).as_posix())
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Pipeline drive + normalised capture
# ---------------------------------------------------------------------------
def login(api):
    s, b, _ = _req("POST", f"{api}/auth/login",
                   json_body={"email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD})
    if s != 200:
        raise RuntimeError(f"login failed {s}: {b[:120]!r}")
    return json.loads(b)["access_token"]


def _team(api, token):
    if DEFAULT_TEAM:
        return DEFAULT_TEAM
    s, b, _ = _req("GET", f"{api}/v1/admin/teams?size=1", token=token)
    if s == 200:
        items = json.loads(b).get("items") or []
        if items:
            return items[0]["id"]
    raise RuntimeError("no team available (set GOLDEN_TEAM)")


def _create_project(api, token, team, name) -> str:
    slug = f"golden-{name}-{uuid.uuid4().hex[:8]}"
    s, b, _ = _req("POST", f"{api}/v1/projects", token=token,
                   json_body={"team_id": team, "name": f"golden:{name}",
                              "slug": slug, "visibility": "team"})
    if s != 201 and s != 200:
        raise RuntimeError(f"create project failed {s}: {b[:160]!r}")
    return str(json.loads(b)["id"])


def _run_scan(api, token, pid, body: dict) -> tuple[str, str, dict, float]:
    """Trigger one scan and poll it to an end.

    Returns ``(scan id, status, scan row, start time)``.
    """
    s, b, _ = _req("POST", f"{api}/v1/projects/{pid}/scans", token=token, json_body=body)
    if s not in (200, 201, 202):
        raise RuntimeError(f"trigger failed {s}: {b[:160]!r}")
    sid = json.loads(b)["id"]
    started = time.time()
    deadline = started + POLL_TIMEOUT_S
    status = "?"
    scan: dict = {}
    while time.time() < deadline:
        s, b, _ = _req("GET", f"{api}/v1/scans/{sid}", token=token)
        scan = json.loads(b)
        status = scan.get("status", "?")
        if status in ("succeeded", "failed", "cancelled", "completed"):
            break
        time.sleep(5)
    return sid, status, scan, started


def scan_fixture(api, token, team, name, src: Path, *, shadow: bool = False) -> dict:
    pid = _create_project(api, token, team, name)
    body, ctype = _multipart_zip("upload", f"{name}.zip", _zip_dir(src))
    s, b, _ = _req("POST", f"{api}/v1/projects/{pid}/source-archive",
                   token=token, raw_body=body, ctype=ctype)
    if s != 200 and s != 201:
        raise RuntimeError(f"upload failed {s}: {b[:160]!r}")
    aid = json.loads(b)["archive_id"]
    sid, status, scan, started = _run_scan(
        api, token, pid,
        {"kind": "source", "metadata": {"source_type": "upload", "archive_id": aid}},
    )
    got = _capture(api, token, pid, sid, status)
    if shadow:
        # Shadow runs only: the baseline diff never sees this key.
        got["shadow"] = _shadow_capture(api, token, pid, scan, time.time() - started)
    else:
        got.update(engine_fields(scan))
    return got


def engine_fields(scan: dict) -> dict:
    """The engine that ran and the stages it degraded, for the baseline diff.

    The in-process pipeline writes no engine record and adds nothing, so a
    BomLens run that was in fact dispatched in-process differs from its
    baseline on ``engine`` even where both engines find the same packages.
    """
    meta = _as_dict(scan.get("metadata"))
    name = _as_dict(meta.get("scan_engine")).get("name")
    if not name:
        return {}
    return {"engine": name, "stage_outcomes": _stage_reasons(meta)}


def _stage_reasons(meta: dict) -> dict:
    return {
        str(k): (v.get("reason") if isinstance(v, dict) else v)
        for k, v in sorted(_as_dict(meta.get("stage_outcomes")).items())
    }


def scan_image(api, token, team, name, image_ref: str) -> dict:
    """Scan one container image through the API, for the engine comparison run.

    The same capture as a source fixture: a container scan is triggered with
    ``kind: container`` and ``metadata.image_ref``, polled to an end and read
    back through the same endpoints. There is no baseline for an image; this
    is called by :func:`shadow_main` only.
    """
    pid = _create_project(api, token, team, name)
    sid, status, scan, started = _run_scan(
        api, token, pid, {"kind": "container", "metadata": {"image_ref": image_ref}},
    )
    got = _capture(api, token, pid, sid, status)
    got["shadow"] = _shadow_capture(api, token, pid, scan, time.time() - started)
    return got


def _capture(api, token, pid, sid, status) -> dict:
    def g(path):
        s, b, h = _req("GET", f"{api}{path}", token=token)
        return s, b, h

    s, b, _ = g(f"/v1/projects/{pid}/components?size=500")
    comp = json.loads(b) if s == 200 else {"items": [], "total": 0}
    purls = sorted((c.get("purl") or "") for c in comp.get("items", []))
    s, b, _ = g(f"/v1/projects/{pid}/licenses")
    lic = json.loads(b).get("items", []) if s == 200 else []
    licenses = sorted(
        {f"{x.get('spdx_id')}|{x.get('category')}|{x.get('kind')}" for x in lic}
    )
    s, b, _ = g(f"/v1/projects/{pid}/vulnerabilities")
    vc = (json.loads(b).get("total") if s == 200 else None)
    # Exact findings, not only their count: the nightly reads a Trivy database
    # fixed by sha256 (trivy-db.lock.json), so the set is deterministic and a
    # matcher that stops reporting an ecosystem changes it.
    findings = vulnerability_findings(_vulnerability_rows(api, token, pid))
    s, b, _ = g(f"/v1/projects/{pid}/source-tree?scan_id={sid}")
    st_entries = len(json.loads(b).get("entries", [])) if s == 200 else -1
    nt = g(f"/v1/projects/{pid}/notice?format=text")[0]
    nh_s, _, nh_h = g(f"/v1/projects/{pid}/notice?format=html")
    csp = "content-security-policy" in {k.lower() for k in nh_h}
    sbom = {}
    for fmt in ("cyclonedx-json", "cyclonedx-xml", "spdx-json", "spdx-tv"):
        sbom[fmt] = g(f"/v1/projects/{pid}/sbom?format={fmt}")[0] == 200
    ps, pbytes, _ = g(f"/v1/projects/{pid}/vulnerability-report.pdf")
    pdf_ok = ps == 200 and pbytes[:5] == b"%PDF-"
    # Tier H — governance enforcement end-to-end: a real scan with a forbidden
    # license / critical CVE must drive gate=fail. Captured + baselined so a
    # regression that lets a forbidden license PASS the gate is caught.
    gs, gb, _ = g(f"/v1/projects/{pid}/gate-result")
    gate: dict[str, object] = {}
    if gs == 200:
        gd = json.loads(gb)
        gate = {
            "gate": gd.get("gate"),
            "critical_cve": gd.get("critical_cve_count"),
            "forbidden_license": gd.get("forbidden_license_count"),
        }
    return {
        "scan_status": status,
        "components": {"count": comp.get("total"), "purls": purls,
                       "nix_spurious": sum(1 for p in purls if "pkg:nix" in p)},
        "licenses": licenses,
        "vulnerabilities_count": vc,
        "vulnerabilities": findings,
        "source_tree_root_entries": st_entries,
        "notice": {"text_ok": nt == 200, "html_ok": nh_s == 200, "csp": csp},
        "sbom": sbom,
        "report_pdf_ok": pdf_ok,
        "gate": gate,
    }


#: Longest error message kept in a shadow capture.
_SHADOW_TEXT_MAX = 300


def _vulnerability_rows(api, token, pid) -> list[dict] | None:
    """Every vulnerability row of the project's latest scan, page by page."""
    rows: list[dict] = []
    offset = 0
    while True:
        s, b, _ = _req("GET", f"{api}/v1/projects/{pid}/vulnerabilities"
                       f"?limit=500&offset={offset}", token=token)
        if s != 200:
            return None
        page = json.loads(b)
        items = page.get("items") or []
        rows.extend(items)
        offset += len(items)
        if not items or offset >= int(page.get("total") or 0):
            return rows


def vulnerability_findings(rows: list[dict] | None) -> list[str] | None:
    """``id|component@version|severity`` per finding, sorted; None if unreadable."""
    if rows is None:
        return None
    return sorted(
        f"{r.get('cve_id')}|{r.get('affected_component_name')}"
        f"@{r.get('affected_component_version')}|{r.get('severity')}"
        for r in rows
    )


def drift(got: dict, want: dict) -> list[str]:
    """The top-level keys whose values differ between a capture and its baseline.

    Every key is compared, the vulnerability findings and their count included.
    They used to be left out because the worker downloaded the live Trivy
    database, which gains advisories every day; the nightly now seeds a
    database fixed by sha256 instead (see the workflow and trivy-db.lock.json).
    """
    return sorted(k for k in set(got) | set(want) if got.get(k) != want.get(k))


def _as_dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def shadow_fields(scan: dict, rows: list[dict] | None, wall_seconds: float) -> dict:
    """What a shadow run records beyond the baseline capture.

    Both engines read the same Trivy database in a shadow run, so the
    vulnerability identifiers are comparable there. A shadow run reads the
    live database rather than the gate's pinned snapshot, because the BomLens
    engine refuses a database older than its age limit. The scan row
    adds the engine that ran, the stages that degraded and the time it took,
    with the per-stage windows as the scan row stores them
    (``scan_metadata.stage_timings``, written by both engines) and the scan id
    that the engine worker's log lines carry.
    """
    if rows is None:
        ids = findings = None
    else:
        ids = sorted({str(r.get("cve_id") or "") for r in rows})
        findings = sorted(
            f"{r.get('cve_id')}|{r.get('affected_component_name')}"
            f"@{r.get('affected_component_version')}"
            for r in rows
        )
    meta = _as_dict(scan.get("metadata"))
    engine = _as_dict(meta.get("scan_engine"))
    error = scan.get("error_message")
    timings = meta.get("stage_timings")
    return {
        "vulnerability_ids": ids,
        "vulnerability_findings": findings,
        "scan": {
            "id": scan.get("id"),
            "kind": scan.get("kind"),
            "status": scan.get("status"),
            # The in-process pipeline writes no engine record.
            "engine": engine.get("name") or "inprocess",
            "engine_run_status": engine.get("run_status"),
            "engine_image_digest": engine.get("image_digest"),
            "started_at": scan.get("started_at"),
            "completed_at": scan.get("completed_at"),
            "stage_outcomes": _stage_reasons(meta),
            "scancode_skipped": meta.get("scancode_skipped"),
            # As stored: {stage: {"started_at", "ended_at"}}.
            "stage_timings": timings if isinstance(timings, dict) else None,
            "error_message": error[:_SHADOW_TEXT_MAX] if isinstance(error, str) else None,
        },
        "wall_seconds": round(wall_seconds, 1),
    }


def _shadow_capture(api, token, pid, scan: dict, wall_seconds: float) -> dict:
    return shadow_fields(scan, _vulnerability_rows(api, token, pid), wall_seconds)


def write_shadow(out_dir: Path, name: str, record: dict) -> Path:
    """Write one shadow capture as ``<out_dir>/<name>.json``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.json"
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default=DEFAULT_API)
    ap.add_argument("--fixtures")
    ap.add_argument("--names", nargs="+")
    ap.add_argument("--update", action="store_true")
    ap.add_argument(
        "--shadow-out",
        help="shadow run: write each capture, with vulnerability ids and the scan "
        "row, to this folder instead of diffing; a difference never fails it",
    )
    ap.add_argument(
        "--images",
        help="with --shadow-out: scan the container images in this list file "
        "(container_images.json) instead of source fixtures; --names picks a subset",
    )
    args = ap.parse_args()
    if args.shadow_out and args.update:
        ap.error("--shadow-out and --update are exclusive")
    if args.images:
        # Images have no baseline: the gate and --update never see them.
        if not args.shadow_out or args.fixtures:
            ap.error("--images needs --shadow-out and takes no --fixtures")
        images = select_images(load_images(Path(args.images)), args.names or [])
        return image_main(args.api, images, Path(args.shadow_out))
    if not args.fixtures or not args.names:
        ap.error("--fixtures and --names are required")
    if args.shadow_out:
        return shadow_main(args.api, Path(args.fixtures), args.names, Path(args.shadow_out))

    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    token = login(args.api)
    team = _team(args.api, token)
    drifted = 0
    for name in args.names:
        src = Path(args.fixtures) / name
        if not src.is_dir():
            print(f"MISSING {name}")
            drifted += 1
            continue
        try:
            got = scan_fixture(args.api, token, team, name, src)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR {name}: {exc}")
            drifted += 1
            continue
        bl = BASELINE_DIR / f"{name}.json"
        if args.update:
            bl.write_text(json.dumps(got, indent=2, sort_keys=True) + "\n")
            print(f"WROTE {name}: comps={got['components']['count']} "
                  f"nix={got['components']['nix_spurious']} lic={len(got['licenses'])}")
            continue
        if not bl.exists():
            print(f"NO BASELINE {name} (run --update)")
            drifted += 1
            continue
        want = json.loads(bl.read_text())
        keys = drift(got, want)
        if not keys:
            print(f"OK {name}")
        else:
            drifted += 1
            print(f"DRIFT {name}:")
            for k in keys:
                print(f"   {k}: baseline={want.get(k)} got={got.get(k)}")
    print(f"=== golden: {'updated' if args.update else 'checked'} "
          f"{len(args.names)} fixtures, drift={drifted} ===")
    return 1 if (drifted and not args.update) else 0


def shadow_main(api: str, fixtures: Path, names: list[str], out_dir: Path) -> int:
    """Scan each fixture once and record it for the shadow comparison.

    A failed scan or a missing fixture is recorded, not raised: the report
    shows it beside the other engine's result. Only a stack that cannot be
    logged into stops the run, since then nothing was measured at all.
    """
    token = login(api)
    team = _team(api, token)
    for name in names:
        src = fixtures / name
        record: dict
        if not src.is_dir():
            record = {"error": "fixture missing"}
        else:
            try:
                record = scan_fixture(api, token, team, name, src, shadow=True)
            except Exception as exc:  # noqa: BLE001
                record = {"error": f"{type(exc).__name__}: {str(exc)[:_SHADOW_TEXT_MAX]}"}
        record["input"] = {"kind": "source"}
        write_shadow(out_dir, name, record)
        print(f"SHADOW {name}: {record.get('scan_status') or record.get('error')}")
    return 0


#: The container image list of the engine comparison run.
IMAGE_LIST = Path(__file__).resolve().parent / "container_images.json"

_DIGEST_SUFFIX = re.compile(r"@sha256:[0-9a-f]{64}$")


def load_images(path: Path = IMAGE_LIST) -> list[dict]:
    """The ``images`` of a list file, each with a unique ``name`` and a pinned ``ref``.

    A reference without a digest is refused: a tag can move between the two
    passes of one run, and then the engines scan different images.
    """
    images = json.loads(path.read_text()).get("images")
    if not isinstance(images, list) or not images:
        raise ValueError(f"{path.name} lists no images")
    names: set[str] = set()
    for image in images:
        name, ref = image.get("name"), image.get("ref")
        if not isinstance(name, str) or not name or name in names:
            raise ValueError(f"{path.name}: missing or repeated name {name!r}")
        if not isinstance(ref, str) or not _DIGEST_SUFFIX.search(ref):
            raise ValueError(f"{path.name}: {name} is not pinned to a sha256 digest")
        names.add(name)
    return images


def select_images(images: list[dict], names: list[str]) -> list[dict]:
    """``names`` from ``images`` (every image when empty); an unknown name is an error."""
    wanted = parse_names(" ".join(names), [i["name"] for i in images])
    by_name = {i["name"]: i for i in images}
    return [by_name[n] for n in wanted]


def image_main(api: str, images: list[dict], out_dir: Path) -> int:
    """Scan each container image once and record it, as :func:`shadow_main` does."""
    token = login(api)
    team = _team(api, token)
    for image in images:
        name, ref = image["name"], image["ref"]
        record: dict
        try:
            record = scan_image(api, token, team, name, ref)
        except Exception as exc:  # noqa: BLE001
            record = {"error": f"{type(exc).__name__}: {str(exc)[:_SHADOW_TEXT_MAX]}"}
        record["input"] = {"kind": "container", "image_ref": ref}
        write_shadow(out_dir, name, record)
        print(f"IMAGE {name}: {record.get('scan_status') or record.get('error')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
